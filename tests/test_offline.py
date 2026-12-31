"""Offline contract tests: no carrier requests, no credentials required."""
from __future__ import annotations

import base64
import binascii
import json
import asyncio
from types import SimpleNamespace

import aiohttp
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.cmcc_app import (
    CmccAppClient,
    HOST_BIZ,
    LOGIN_IV,
    LOGIN_REQ_KEY,
    PATHS,
    biz_envelope,
    parse_credential,
    signed_headers,
)
from app.crypto import (
    FP_HEADER_NAME,
    LRSBHBG8_VALUE,
    WX_AES_IV,
    WX_AES_KEY,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    decrypt_payload,
    gen_fingerprint,
)
from app.mobile import (
    AuthExpired,
    Maintenance,
    MobileClient,
    NATIVE_IV,
    NATIVE_REQ_KEY,
    NativeClient,
    NetworkError,
    ProtocolDrift,
    classify,
    parse_cookie_header,
)
from app.store import Store
from app.accounts import AccountService
from app.carriers.unicom import UnicomClient, parse_app_credential
from app.main import CredentialImportIn, api_import_credential
from app.insights import account_insights
from app.notifications import notify_account, valid_webhook
from tools.auto_login_capture import (
    LOGIN_HOST, LOGIN_PATH, extract_auto_login, extract_unicom_login,
)


def encrypt(text: str, encoding: str = "hex") -> str:
    padder = padding.PKCS7(128).padder()
    raw = padder.update(text.encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(WX_AES_KEY), modes.CBC(WX_AES_IV)).encryptor()
    blob = enc.update(raw) + enc.finalize()
    if encoding == "hex":
        return binascii.hexlify(blob).decode()
    return base64.b64encode(blob).decode()


def test_mobile_transport_retries_business_but_not_login(monkeypatch):
    class Headers:
        def getall(self, *_):
            return []

    class Response:
        def __init__(self, text):
            self._text = text
            self.headers = Headers()

        async def text(self):
            return self._text

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

    class Session:
        def __init__(self, failures):
            self.failures = failures
            self.calls = 0

        def post(self, *_args, **_kwargs):
            self.calls += 1
            if self.calls <= self.failures:
                raise aiohttp.ClientConnectionError("tls handshake failure")
            return Response("{}")

    async def no_sleep(*_args):
        return None

    monkeypatch.setattr("app.cmcc_app.asyncio.sleep", no_sleep)
    client = CmccAppClient('{"tel":"13800138000","xk":"test"}')
    business = Session(2)
    asyncio.run(client._post(business, HOST_BIZ, "/query", {}, "{}", attempts=3))
    assert business.calls == 3

    login = Session(10)
    with pytest.raises(NetworkError):
        asyncio.run(client._post(login, "client.app.coc.10086.cn", "/autoLogin", {}, "{}"))
    assert login.calls == 1


def test_auto_capture_accepts_mobile_login_domains():
    credential = "A" * 256
    assert extract_auto_login(LOGIN_HOST, LOGIN_PATH, credential.encode()) == credential
    assert extract_auto_login(LOGIN_HOST, LOGIN_PATH + "?v=1", credential.encode()) == credential
    # 不同版本 App 会换用 client.app.10086.cn 等域名，同属 10086.cn 都要能抓
    assert extract_auto_login("client.app.10086.cn", LOGIN_PATH, credential.encode()) == credential
    assert extract_auto_login("lep-asc.app.10086.cn", LOGIN_PATH, credential.encode()) == credential
    # 非 10086.cn 域一律拒绝，避免抓到无关凭证
    assert extract_auto_login("evil.example.com", LOGIN_PATH, credential.encode()) is None
    assert extract_auto_login("not10086.cn", LOGIN_PATH, credential.encode()) is None
    # 新版 App（12.6+）的 LN 登录接口同样要能抓
    assert extract_auto_login(LOGIN_HOST, "/biz-orange/LN/uamstatelogin/login",
                              credential.encode()) == credential
    assert extract_auto_login(LOGIN_HOST, "/biz-orange/LN/uamthreenetworklogin/login",
                              credential.encode()) == credential
    # 发短信接口不是凭证，不能误当登录体导入
    assert extract_auto_login(LOGIN_HOST, "/biz-orange/LN/uamrandcode/sendMsgLoginNew",
                              credential.encode()) is None
    # 路径不含登录标识的请求不当作登录凭证
    assert extract_auto_login(LOGIN_HOST, "/other", credential.encode()) is None
    assert extract_auto_login(LOGIN_HOST, LOGIN_PATH, b"") is None
    assert extract_auto_login(LOGIN_HOST, LOGIN_PATH, b"short") is None


def test_unicom_app_credential_parse_and_validate():
    raw = json.dumps({"token_online": "session", "appId": "app-1",
                      "deviceId": "device-1", "desmobile": "13000000000",
                      "cookies": {"a": "1", "b": "2"}})
    parsed = parse_app_credential(raw)
    assert parsed["token_online"] == "session"
    assert parsed["appId"] == "app-1"
    assert parsed["cookies"] == "a=1; b=2"
    assert parse_app_credential("raw-token")["token_online"] == "raw-token"
    assert parse_app_credential("a=1; b=2")["cookies"] == "a=1; b=2"
    with pytest.raises(ValueError):
        parse_app_credential("not a credential")
    with pytest.raises(ValueError):
        parse_app_credential('{"token_online":"x","desmobile":"123"}')


def test_unicom_app_import_updates_and_clears_old_token(tmp_path, monkeypatch):
    import app.main as main

    key = Fernet.generate_key().decode()
    store = Store(tmp_path / "state.json", key)
    account = store.add_account(name="旧联通", carrier="unicom", phone="13000000000",
                                password="secret")
    store.set_account_token(account, "stale-token")
    account["app_id"] = "stale-app"
    monkeypatch.setattr(main, "store", store, raising=False)
    scheduled = []
    async def fake_refresh(account_id, force=False):
        scheduled.append(account_id)
    monkeypatch.setattr(main, "refresh_account", fake_refresh)
    # 导入后是延迟查询：把延迟设为 0，验证任务最终确实会查一次。
    monkeypatch.setattr(main, "settings", SimpleNamespace(import_query_delay=0), raising=False)

    async def go():
        res = await api_import_credential(CredentialImportIn(
            carrier="unicom", phone="13000000000",
            credential='{"token_online":"fresh","appId":"new-app"}'), _token=None)
        await asyncio.sleep(0.05)  # 让延迟查询任务执行完
        return res

    result = asyncio.run(go())
    assert result["phone"] == "13000000000"
    assert result["query_delay_seconds"] == 0
    assert len(store.accounts()) == 1
    assert store.account_token(account) == ""
    assert account["app_id"] == ""
    assert account["status"] == "pending"
    assert parse_app_credential(store.account_credential(account))["token_online"] == "fresh"
    assert str(account["credential"]).startswith("enc:")
    assert scheduled == [account["id"]]


def test_unicom_capture_requires_successful_identified_login():
    class Headers:
        def __init__(self, values=None):
            self.values = values or {}
        def get(self, key, default=""):
            return self.values.get(key, default)
        def get_all(self, key):
            return self.values.get(key, [])

    class Request:
        host = "m.client.10010.com"
        path = "/mobileService/login.htm"
        headers = Headers({"content-type": "application/x-www-form-urlencoded"})
        content = b"appId=captured-app&mobile=encrypted"
    class Response:
        status_code = 200
        headers = Headers({"set-cookie": ["a=1; Path=/", "b=2; Path=/"]})
        content = b'{"code":"0","token_online":"captured-token","desmobile":"13000000000"}'
    class Flow:
        request = Request()
        response = Response()

    parsed = extract_unicom_login(Flow())
    assert parsed["token_online"] == "captured-token"
    assert parsed["appId"] == "captured-app"
    assert parsed["cookies"] == "a=1; b=2"
    Response.content = b'{"code":"2","dsc":"wrong password"}'
    assert extract_unicom_login(Flow()) is None
    Response.content = b'{"code":"0","token_online":"captured-token"}'
    assert extract_unicom_login(Flow()) is None


def test_unicom_capture_supports_newer_online_host():
    class Headers:
        def get(self, key, default=""):
            return {"content-type": "application/x-www-form-urlencoded"}.get(key, default)
        def get_all(self, key):
            return ["c_mobile=13000000000; Domain=.10010.com; Path=/"] if key == "set-cookie" else []
    class Request:
        host = "loginxx.10010.com"
        path = "/mobileService/onLine.htm"
        headers = Headers()
        content = b"token_online=captured-token&appId=new-app"
    class Response:
        status_code = 200
        headers = Headers()
        content = b'{"code":"0","desmobile":"enc_abcdefghijklmnopqrstuvwxyz1234"}'
    class Flow:
        request = Request()
        response = Response()

    parsed = extract_unicom_login(Flow())
    assert parsed["token_online"] == "captured-token"
    assert parsed["appId"] == "new-app"
    assert parsed["phone"] == "13000000000"
    assert parsed["cookies"] == "c_mobile=13000000000"


def test_unicom_app_credential_can_query_without_password(tmp_path, monkeypatch):
    store = Store(tmp_path / "state.json")
    account = store.add_account(name="联通", carrier="unicom", phone="13000000000",
                                credential='{"token_online":"imported","appId":"app"}')
    captured = {}
    class FakeUnicomClient:
        def __init__(self, _session, data):
            captured.update(data)
        async def async_fetch(self):
            return {"balance": 10.0}
        def export_credentials(self):
            return {"token": "renewed", "app_id": "app", "cookies": "a=1"}
    monkeypatch.setattr("app.accounts.UnicomClient", FakeUnicomClient)
    result = asyncio.run(AccountService(store, 25).fetch(account))
    assert result["balance"] == 10.0
    assert captured["token"] == "imported"
    assert captured["password"] == ""
    assert parse_app_credential(store.account_credential(account))["token_online"] == "renewed"


def test_decrypt_hex_and_base64():
    payload = '{"data":{"realFeeQryRsp":{"curFeeTotal":"12.34"}}}'
    assert decrypt_payload(encrypt(payload)) == payload
    assert decrypt_payload(encrypt(payload, "base64")) == payload
    assert decrypt_payload("not encrypted") == "not encrypted"


def test_fingerprint_format():
    value = gen_fingerprint()
    assert len(value.split("-")) == 5
    assert value.split("-")[2]  # UA hash
    assert FP_HEADER_NAME.startswith("e76")
    assert LRSBHBG8_VALUE


@pytest.mark.parametrize("status,body,expected", [
    (200, "<html>系统升级公告</html>", Maintenance),
    (302, "<html>login.htm</html>", AuthExpired),
    (401, "", AuthExpired),
    (404, "", ProtocolDrift),
    (503, "", NetworkError),
])
def test_classify(status, body, expected):
    with pytest.raises(expected):
        classify(status, body)


def test_cookie_merge_keeps_uuid_clock():
    client = MobileClient("uuid=abc; d.sid=old")
    client._merge_cookies({"d.sid": "new", "JSESSIONID": "x"})
    assert client.cookie_header() == "uuid=abc; d.sid=new; JSESSIONID=x"
    assert client.last_cookie_change > 0
    assert parse_cookie_header("a=1; b=2") == {"a": "1", "b": "2"}


def test_margin_parser():
    payload = {"data": {"resultData": {
        "planRemainFlowInfo": {
            "planRemain": {"usedNum": "1024", "sumNum": "2048",
                           "remainNum": "1024", "unit": "03"},
        },
        "planRemainVoiceInfo": {
            "planRemain": {"usedNum": "30", "sumNum": "100",
                           "remainNum": "70", "unit": "04"},
        },
    }}}
    result: dict = {}
    MobileClient._parse_margin(payload, result)
    assert result["flow_general"] == {"used": 1.0, "total": 2.0, "remaining": 1.0}
    assert result["voice"]["remaining"] == 70


def test_store_encrypted_cookie(tmp_path):
    key = Fernet.generate_key().decode()
    store = Store(tmp_path / "state.json", key)
    store.set_cookie("uuid=secret; d.sid=token")
    assert store.data["cookie"].startswith("enc:")
    assert store.cookie() == "uuid=secret; d.sid=token"
    assert store.update_cookie_silent("uuid=secret; d.sid=new")
    assert store.cookie() == "uuid=secret; d.sid=new"
    assert store.data["cookie_set_at"]


def test_multi_account_store_encrypts_and_redacts(tmp_path):
    key = Fernet.generate_key().decode()
    store = Store(tmp_path / "state.json", key)
    mobile = store.add_account(name="移动", carrier="mobile", phone="13800138000",
                               credential='{"tel":"13800138000"}')
    unicom = store.add_account(name="联通", carrier="unicom", phone="13900139000",
                               password="secret-password")
    assert mobile["credential"].startswith("enc:")
    assert unicom["password"].startswith("enc:")
    assert store.account_credential(mobile) == '{"tel":"13800138000"}'
    assert store.account_password(unicom) == "secret-password"
    view = store.account_view(unicom)
    assert "secret-password" not in json.dumps(view, ensure_ascii=False)
    assert view["has_password"] is True
    store.set_account_token(unicom, "session-token")
    assert unicom["token"].startswith("enc:")
    assert store.account_token(unicom) == "session-token"
    reloaded = Store(tmp_path / "state.json", key)
    assert len(reloaded.accounts()) == 2


def test_legacy_encrypted_state_migrates_once(tmp_path):
    key = Fernet.generate_key().decode()
    path = tmp_path / "state.json"
    legacy = Store(path, key)
    legacy.set_cookie('{"tel":"13800138000"}')
    migrated = Store(path, key)
    assert len(migrated.accounts()) == 1
    assert migrated.account_credential(migrated.accounts()[0]) == '{"tel":"13800138000"}'
    again = Store(path, key)
    assert len(again.accounts()) == 1


def test_multi_account_interval_floor(tmp_path):
    store = Store(tmp_path / "state.json")
    account = store.add_account(name="联通", carrier="unicom", phone="13900139000",
                                password="x", interval_minutes=5)
    assert account["interval_minutes"] == 30


def test_native_aes_roundtrip():
    plain = '{"tel":"13800138000","reqBody":{}}'
    blob = aes_cbc_encrypt(NATIVE_REQ_KEY, NATIVE_IV, plain)
    assert aes_cbc_decrypt(NATIVE_REQ_KEY, NATIVE_IV, blob) == plain
    assert NativeClient._enc(NATIVE_REQ_KEY, plain)


def test_app_credential_parse_and_headers():
    envelope = json.dumps(
        {"tel": "13800138000", "xk": "test-xk", "cv": "12.5.9"},
        separators=(",", ":"),
    )
    captured = base64.b64encode(
        aes_cbc_encrypt(LOGIN_REQ_KEY, LOGIN_IV, envelope)
    ).decode()
    parsed, phone = parse_credential(captured)
    assert parsed == envelope
    assert phone == "13800138000"
    assert parse_credential(envelope) == (envelope, phone)
    biz = biz_envelope(envelope)
    assert json.loads(biz)["reqBody"]["cellNum"] == phone
    headers = signed_headers(
        HOST_BIZ, PATHS["fee"], biz, "sid", "2", now="123", nonce="456"
    )
    assert headers["x-time"] == "123"
    assert headers["x-nonce"] == "456"
    assert len(headers["x-token"]) > 16
    assert len(headers["xs"]) == 32
    assert len(headers["x-sign"]) == 32


def test_app_credential_rejects_garbage():
    with pytest.raises(AuthExpired):
        parse_credential("not-a-valid-credential")


def test_native_plan_parser():
    payload = {"rspBody": {"newPlanRemainQryRes": {
        "planRemianFlowListRes": {"planRemianFlowRes": [
            {"flowUsdNum": "1", "flowSumNum": "10", "flowRemainNum": "9",
             "unit": "04", "mealTypeDesc": "通用流量"},
            {"flowUsdNum": "2", "flowSumNum": "20", "flowRemainNum": "18",
             "unit": "04", "mealTypeDesc": "定向流量"},
        ]},
        "planRemianVoiceListRes": {"planRemianVoiceInfoRes": [
            {"voiceUsdNum": "30", "voiceSumNum": "100", "voiceRemainNum": "70"},
        ]},
    }}}
    result: dict = {}
    NativeClient._parse_native_plan(payload, result)
    assert result["flow_general"] == {"used": 1.0, "total": 10.0, "remaining": 9.0}
    assert result["flow_directed"] == {"used": 2.0, "total": 20.0, "remaining": 18.0}
    assert result["flow_total"] == {"used": 3.0, "total": 30.0, "remaining": 27.0}
    assert result["voice"] == {"used": 30, "total": 100, "remaining": 70}


def test_telecom_sms_state_and_login_are_persisted_encrypted(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode()
    store = Store(tmp_path / "state.json", key)
    account = store.add_account(name="电信", carrier="telecom", phone="17300002827")
    account["auth_mode"] = ""
    calls = []

    class FakeTelecomClient:
        def __init__(self, _session, data):
            self.data = data
            calls.append(("init", data["auth_mode"]))

        def import_sms_state(self, state):
            calls.append(("import", state))

        async def async_login_sms_send(self):
            calls.append(("send", None))

        def export_sms_state(self):
            return {"uid": "device-uid", "key": "slider-key", "isct": "1"}

        async def async_login_sms_submit(self, code):
            calls.append(("submit", code))
            return {"token": "telecom-token", "province_code": "19",
                    "city_code": "1900", "auth_mode": "sms"}

    monkeypatch.setattr("app.accounts.TelecomClient", FakeTelecomClient)
    service = AccountService(store, 25)

    async def run():
        sent = await service.send_telecom_sms(account)
        assert "已发送" in sent["message"]
        assert account["sms_state"].startswith("enc:")
        assert store.account_sms_state(account)["key"] == "slider-key"
        assert ("import", {}) in calls
        result = await service.login_telecom_sms(account, "123456")
        assert ("import", {"uid": "device-uid", "key": "slider-key", "isct": "1"}) in calls
        assert "成功" in result["message"]
        assert store.account_token(account) == "telecom-token"
        assert account["auth_mode"] == "sms"
        assert account["province_code"] == "19"
        assert store.account_sms_state(account) == {}
        reloaded = Store(tmp_path / "state.json", key)
        saved = reloaded.account(account["id"])
        assert reloaded.account_token(saved) == "telecom-token"
        assert saved["auth_mode"] == "sms"

    asyncio.run(run())
    assert ("submit", "123456") in calls


def test_account_profile_and_balance_forecast(tmp_path):
    store = Store(tmp_path / "state.json")
    account = store.add_account(name="A01", carrier="telecom", phone="17300002827",
                                owner_name="张三", monthly_fee=59)
    account["snapshot"] = {"balance": 92.44}
    account["status"] = "healthy"
    insight = account_insights(account, warning_months=1)
    assert insight["owner_name"] == "张三"
    assert insight["monthly_fee"] == 59
    assert insight["full_months"] == 1
    assert insight["months_left"] == 1.57
    assert insight["available_until"].endswith("月")
    assert insight["low_balance"] is True
    account["status"] = "auth_expired"
    assert account_insights(account)["offline"] is True
    assert account_insights(account)["alert_level"] == "danger"


def test_wecom_webhook_validation_and_notification_dedup(tmp_path, monkeypatch):
    assert valid_webhook("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc")
    assert not valid_webhook("https://example.com/cgi-bin/webhook/send?key=abc")
    store = Store(tmp_path / "state.json")
    store.set_wecom_webhook("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc")
    store.data["wecom_enabled"] = True
    account = store.add_account(name="B01", carrier="unicom", phone="13900000001",
                                monthly_fee=50)
    account.update(status="healthy", snapshot={"balance": 20})
    sent = []

    async def fake_send(_webhook, content):
        sent.append(content)

    monkeypatch.setattr("app.notifications.send_wecom", fake_send)

    async def run():
        await notify_account(store, account)
        await notify_account(store, account)

    asyncio.run(run())
    assert len(sent) == 1
    assert "余额不足" in sent[0]
    assert "B01" in sent[0]


def test_wecom_app_formats_and_commands():
    from app.wecom_app import (
        allowed_user, command_for_content, format_balances, format_low_balances,
    )
    accounts = [
        {"name": "A01", "phone": "13000000001", "status": "healthy", "snapshot": {"balance": 8.2}},
        {"name": "B02", "phone": "13000000002", "status": "healthy", "snapshot": {"balance": 10}},
        {"name": "C03", "phone": "13000000003", "status": "auth_expired", "snapshot": None},
    ]
    text = format_balances(accounts)
    assert "【A01】13000000001，余额：8.20元" in text
    assert "【B02】13000000002，余额：10.00元" in text
    assert "【C03】13000000003，余额：暂无（查询异常）" in text
    low = format_low_balances(accounts)
    assert "【A01】，手机号：13000000001，余额：8.20元" in low
    assert "B02" not in low and "C03" not in low
    assert format_low_balances([]) == "暂无余额不足10元的手机号。"
    assert command_for_content(" 一键查询 ") == "balances"
    assert command_for_content("余额不足查询") == "low"
    assert command_for_content("你好") == ""
    assert allowed_user({"allowed_users": "zhangsan,lisi"}, "zhangsan")
    assert not allowed_user({"allowed_users": "zhangsan"}, "wangwu")
    assert allowed_user({"allowed_users": ""}, "anyone")


def test_wecom_app_menu_buttons_and_click_events(monkeypatch):
    from app.wecom_app import (
        command_for_key, create_app_menu, menu_payload,
    )
    assert command_for_key("BALANCE_ALL") == "balances"
    assert command_for_key("BALANCE_LOW") == "low"
    assert command_for_key("一键查询") == "balances"
    assert command_for_key("unknown") == ""
    payload = menu_payload()
    assert [b["name"] for b in payload["button"]] == ["一键查询", "余额不足"]
    assert all(len(b["name"].encode()) <= 16 for b in payload["button"])
    assert all(b["type"] == "click" for b in payload["button"])

    calls = []

    async def fake_api(cfg, path, body):
        calls.append((path, body))
        if path.startswith("/cgi-bin/gettoken"):
            return {"errcode": 0, "access_token": "tok", "expires_in": 7200}
        return {"errcode": 0}

    monkeypatch.setattr("app.wecom_app._api_post", fake_api)
    monkeypatch.setattr("app.wecom_app._TOKEN_CACHE", {})
    cfg = {"corp_id": "ww-test", "secret": "s", "agent_id": "1000002"}

    async def run():
        info = await create_app_menu(cfg)
        assert info["ok"] is True
        assert info["buttons"] == ["一键查询", "余额不足"]

    asyncio.run(run())
    menu_calls = [c for c in calls if c[0].startswith("/cgi-bin/menu/create")]
    assert len(menu_calls) == 1
    path, body = menu_calls[0]
    assert "agentid=1000002" in path and "access_token=tok" in path
    assert [b["key"] for b in body["button"]] == ["BALANCE_ALL", "BALANCE_LOW"]


def test_wecom_callback_signature_and_encryption():
    import os
    from app.wecom_app import (
        decrypt_message, encrypt_message, parse_callback_xml,
        verify_signature,
    )
    key = base64.b64encode(os.urandom(32)).decode().rstrip("=")
    cfg = {"token": "callback-token"}
    plain = "<xml><ToUserName>corp</ToUserName><FromUserName>zhangsan</FromUserName><MsgType>text</MsgType><Content>一键查询</Content></xml>"
    encrypted = encrypt_message(key, plain)
    assert decrypt_message(key, encrypted).decode() == plain
    fields = parse_callback_xml(decrypt_message(key, encrypted))
    assert fields["Content"] == "一键查询"
    signature = verify_signature(cfg, "bad", "123", "nonce", encrypted)
    assert signature is False
    import hashlib
    expected = hashlib.sha1("".join(sorted(["callback-token", "123", "nonce", encrypted])).encode()).hexdigest()
    assert verify_signature(cfg, expected, "123", "nonce", encrypted)
    with pytest.raises(ValueError):
        decrypt_message(key, "not-base64")


def test_wecom_decrypt_accepts_32byte_block_padding():
    """企业微信按 32 字节块做 PKCS7 填充，填充值 17~32 也必须能解。"""
    import os
    import secrets
    import struct
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from app.wecom_app import decrypt_message, encrypt_message

    key = base64.b64encode(os.urandom(32)).decode().rstrip("=")
    raw_key = base64.b64decode(key + "=")

    def wecom_encrypt(text: str) -> str:
        raw = text.encode()
        framed = secrets.token_bytes(16) + struct.pack("!I", len(raw)) + raw + b"wxcorpid"
        pad = 32 - (len(framed) % 32)
        framed += bytes([pad]) * pad
        cipher = Cipher(algorithms.AES(raw_key), modes.CBC(raw_key[:16])).encryptor()
        return base64.b64encode(cipher.update(framed) + cipher.finalize()).decode()

    hit_big_pad = False
    for n in range(1, 40):
        plain = "<xml><Content>" + ("测" * n) + "</Content></xml>"
        enc = wecom_encrypt(plain)
        padded_len = (len(plain.encode()) + 20 + len(b"wxcorpid"))
        pad = 32 - (padded_len % 32)
        if pad > 16:
            hit_big_pad = True
        assert decrypt_message(key, enc).decode() == plain
    assert hit_big_pad
    # 自己实现的加密同样能被解开（往返）
    assert decrypt_message(key, encrypt_message(key, plain)).decode() == plain


def test_wecom_app_secret_encrypted_and_access_token_cached(tmp_path, monkeypatch):
    from app.wecom_app import get_access_token
    key = Fernet.generate_key().decode()
    store = Store(tmp_path / "state.json", key)
    store.set_wecom_app_secret("app-secret")
    store.data["wecom_corp_id"] = "ww-test"
    store.save()
    reloaded = Store(tmp_path / "state.json", key)
    assert reloaded.data["wecom_app_secret"].startswith("enc:")
    assert reloaded.wecom_app_secret() == "app-secret"
    calls = []

    async def fake_api(cfg, path, payload):
        calls.append((path, payload))
        return {"errcode": 0, "access_token": "cached-token", "expires_in": 7200}

    monkeypatch.setattr("app.wecom_app._api_post", fake_api)
    monkeypatch.setattr("app.wecom_app._TOKEN_CACHE", {})

    async def run():
        cfg = {"corp_id": "ww-test", "secret": "app-secret"}
        assert await get_access_token(cfg) == "cached-token"
        assert await get_access_token(cfg) == "cached-token"

    asyncio.run(run())
    assert len(calls) == 1


def test_wecom_relay_api_base_and_ip_denied_hint():
    from app.wecom_app import (
        DEFAULT_API_BASE, _api_error, api_base, normalize_api_base,
    )

    assert api_base({}) == DEFAULT_API_BASE
    assert api_base({"api_base": ""}) == DEFAULT_API_BASE
    relay = normalize_api_base("http://47.112.14.225/qyapi/")
    assert relay == "http://47.112.14.225/qyapi"
    assert api_base({"api_base": relay}).endswith("/qyapi")
    assert normalize_api_base("") == ""
    with pytest.raises(ValueError):
        normalize_api_base("47.112.14.225/qyapi")
    denied = str(_api_error("获取企业微信 access_token",
                            {"errcode": 60020, "errmsg": "not allow to access from your ip"}))
    assert "可信IP" in denied
    other = str(_api_error("发送", {"errcode": 40013, "errmsg": "invalid corpid"}))
    assert "可信IP" not in other


def test_wecom_api_base_roundtrip_through_config(tmp_path, monkeypatch):
    from app import main as main_module
    from app.main import ConfigIn, api_config, status_payload
    from app.store import Store

    key = Fernet.generate_key().decode()
    main_module.store = Store(tmp_path / "state.json", key)
    main_module.service = None

    asyncio.run(api_config(ConfigIn(wecom_api_base="http://47.112.14.225/qyapi",
                                    wecom_public_base="http://47.112.14.225:8080/"), None))
    payload = status_payload()
    assert payload["wecom_api_base"] == "http://47.112.14.225/qyapi"
    assert payload["wecom_api_base_effective"] == "http://47.112.14.225/qyapi"
    assert payload["wecom_public_base"] == "http://47.112.14.225:8080"

    with pytest.raises(Exception):
        asyncio.run(api_config(ConfigIn(wecom_api_base="ftp://bad"), None))


def test_wecom_callback_url_lan_rejected_and_suffix_stripped(tmp_path, monkeypatch):
    from app import main as main_module
    from app.main import ConfigIn, api_config, status_payload
    from app.store import Store
    from app.wecom_app import is_private_base

    assert is_private_base("http://192.168.31.200:10086")
    assert is_private_base("http://10.0.0.5:10086")
    assert is_private_base("http://localhost:10086")
    assert not is_private_base("https://mobilie.cyx828.top:8888")
    assert not is_private_base("http://47.112.14.225")

    key = Fernet.generate_key().decode()
    main_module.store = Store(tmp_path / "state.json", key)
    main_module.service = None
    with pytest.raises(Exception) as err:
        asyncio.run(api_config(ConfigIn(wecom_public_base="http://192.168.31.200:10086"), None))
    assert "局域网" in str(err.value)

    # 用户直接贴完整回调地址也能保存（后端去掉后缀只留前缀）
    asyncio.run(api_config(ConfigIn(
        wecom_public_base="https://mobilie.cyx828.top:8888/api/wecom/callback"), None))
    assert status_payload()["wecom_public_base"] == "https://mobilie.cyx828.top:8888"
    # 回调 Token / EncodingAESKey：留空保存不能把已保存的值清掉
    token = "tok-123456"
    aes = base64.b64encode(b"x" * 32).decode().rstrip("=")
    assert len(aes) == 43
    asyncio.run(api_config(ConfigIn(wecom_app_token=token, wecom_app_aes_key=aes), None))
    asyncio.run(api_config(ConfigIn(wecom_app_token="", wecom_app_aes_key=""), None))
    assert main_module.store.wecom_app_token() == token
    assert main_module.store.wecom_app_aes_key() == aes
    # 两种回调路径都注册了路由（Lucky 规则写 /wecom/callback 也行）
    paths = {getattr(r, "path", "") for r in main_module.app.routes}
    assert {"/api/wecom/callback", "/wecom/callback"} <= paths


def test_wecom_proxy_normalize_mask_and_mutual_exclusion(tmp_path, monkeypatch):
    from app import main as main_module
    from app.main import ConfigIn, api_config, status_payload
    from app.store import Store
    from app.wecom_app import exit_label, exit_mode, mask_proxy, normalize_proxy

    # 不写端口 = 80，正是「微信代理只写 IP」的场景
    assert normalize_proxy("47.112.14.225") == "http://47.112.14.225:80"
    assert normalize_proxy("http://47.112.14.225/") == "http://47.112.14.225:80"
    assert normalize_proxy("http://u:p@47.112.14.225:3128") == "http://u:p@47.112.14.225:3128"
    assert normalize_proxy("") == ""
    with pytest.raises(ValueError):
        normalize_proxy("socks5://47.112.14.225:1080")
    with pytest.raises(ValueError):
        normalize_proxy("http://")

    masked = mask_proxy("http://u:secret@47.112.14.225:3128")
    assert masked == "http://u:***@47.112.14.225:3128"
    assert "secret" not in masked
    assert mask_proxy("") == ""

    assert exit_mode({}) == "direct"
    assert exit_mode({"proxy": "http://1.2.3.4:80"}) == "proxy"
    assert exit_mode({"api_base": "http://1.2.3.4/qyapi"}) == "relay"
    assert "正向代理" in exit_label({"proxy": "http://1.2.3.4:80"})

    key = Fernet.generate_key().decode()
    main_module.store = Store(tmp_path / "state.json", key)
    main_module.service = None

    asyncio.run(api_config(ConfigIn(wecom_proxy="http://47.112.14.225"), None))
    payload = status_payload()
    assert payload["wecom_proxy"] == "http://47.112.14.225:80"
    assert payload["wecom_proxy_set"] is True
    assert payload["wecom_exit_mode"] == "proxy"
    # 落盘是加密的，重启后仍能还原
    reloaded = Store(tmp_path / "state.json", key)
    assert reloaded.data["wecom_proxy"].startswith("enc:")
    assert reloaded.wecom_proxy() == "http://47.112.14.225:80"

    # 同时填代理与中转地址要被拒，且不落脏数据
    with pytest.raises(Exception):
        asyncio.run(api_config(ConfigIn(wecom_api_base="http://47.112.14.225/qyapi"), None))
    assert status_payload()["wecom_proxy"] == "http://47.112.14.225:80"
    assert status_payload()["wecom_api_base"] == ""


def test_capture_helper_ports_and_cert_discovery(tmp_path, monkeypatch):
    from app.main import _capture_cert_path, _capture_port, api_capture_info

    monkeypatch.setenv("CAPTURE_PROXY_PORT", "18888")
    monkeypatch.setenv("CAPTURE_WEB_PORT", "18100")
    assert _capture_port("CAPTURE_PROXY_PORT", 8888) == 18888
    assert _capture_port("CAPTURE_WEB_PORT", 10010) == 18100
    monkeypatch.setenv("CAPTURE_PROXY_PORT", "not-a-port")
    assert _capture_port("CAPTURE_PROXY_PORT", 8888) == 8888

    cert = tmp_path / "mitmproxy-ca-cert.pem"
    cert.write_text("test certificate", encoding="utf-8")
    monkeypatch.setenv("CAPTURE_CERT_PATH", str(cert))
    assert _capture_cert_path() == cert
    assert asyncio.run(api_capture_info())["cert_available"] is True


def test_compose_uses_10086_and_capture_container_control():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "10086" in compose
    assert "8080" not in compose
    assert "8081" not in compose
    assert "10010" in compose
    assert "/var/run/docker.sock:/var/run/docker.sock" in compose
    assert "auto_login_capture.py" in compose


def test_containerctl_degrades_without_docker_socket(monkeypatch):
    from app import containerctl

    monkeypatch.setattr(containerctl, "SOCKET_PATH", "/nonexistent/docker.sock")
    assert containerctl.docker_available() is False
    status = asyncio.run(containerctl.capture_status())
    assert status["available"] is False and status["state"] == "unavailable"
    action = asyncio.run(containerctl.set_capture("start"))
    assert action["available"] is False and action["state"] == "unavailable"
    with pytest.raises(ValueError):
        asyncio.run(containerctl.set_capture("restart"))



def test_rate_limited_status_mapping():
    """风控限流要独立成 rate_limited，不能再落到「运营商维护」。"""
    from app.insights import OFFLINE_STATUSES, STATUS_LABELS

    assert STATUS_LABELS["rate_limited"] == "风控冷却中"
    assert "rate_limited" in OFFLINE_STATUSES


def test_import_defers_first_query():
    """导入凭证后必须延迟查询：手机刚登录过，秒级再请求会被判频繁登录(233031)。"""
    from app.config import Settings

    assert Settings().import_query_delay >= 300


def test_connect_stage_error_classification():
    """只有建连/握手失败才允许重放 autoLogin，超时不能重放（可能已被处理）。"""
    import ssl as _ssl

    from app.cmcc_app import _connect_stage_error

    assert _connect_stage_error(_ssl.SSLError("handshake failure"))
    assert _connect_stage_error(aiohttp.ClientConnectorError(None, OSError("refused")))
    assert not _connect_stage_error(TimeoutError("read timeout"))
    assert not _connect_stage_error(aiohttp.ServerDisconnectedError())


def test_add_telecom_account_without_password_is_allowed(tmp_path, monkeypatch):
    """电信走短信验证码登录：没有服务密码也必须能保存，而不是弹“需要填写服务密码”。"""
    import app.main as main
    from app.main import AccountIn, api_add_account

    store = Store(tmp_path / "state.json")
    service = AccountService(store, timeout=10)
    monkeypatch.setattr(main, "store", store, raising=False)
    monkeypatch.setattr(main, "service", service, raising=False)
    monkeypatch.setattr(main, "account_locks", {}, raising=False)
    scheduled = []

    async def fake_refresh(account_id, force=False):
        scheduled.append(account_id)

    monkeypatch.setattr(main, "refresh_account", fake_refresh)

    async def go():
        return await api_add_account(AccountIn(
            name="B10", carrier="telecom", phone="17359972827",
            monthly_fee=59, owner_name=""), _token=None)

    view = asyncio.run(go())
    assert view["phone"] == "17359972827"
    assert view["status"] == "pending"
    assert view["monthly_fee"] == 59
    assert "短信登录" in view["message"]
    assert scheduled == []  # 没有登录材料就不发查询，避免直接被记成凭证失效
    assert len(store.accounts()) == 1


def test_ready_to_query_needs_login_material(tmp_path):
    store = Store(tmp_path / "state.json")
    service = AccountService(store, 10)
    telecom = store.add_account(name="T", carrier="telecom", phone="17300002827")
    assert not service.ready_to_query(telecom)
    store.set_account_token(telecom, "tok")
    assert service.ready_to_query(telecom)
    unicom = store.add_account(name="U", carrier="unicom", phone="13000000000")
    assert not service.ready_to_query(unicom)
    store.set_account_credential(unicom, '{"token_online":"x","desmobile":"13000000000"}')
    assert service.ready_to_query(unicom)


def test_auto_capture_import_uses_set_semantics_and_dedupes(monkeypatch):
    """回归：_import 曾用 self.imported[...] = True 赋值 set，成功导入后抛
    TypeError('set' object does not support item assignment)，抓包随即失效。"""
    from tools import auto_login_capture as cap

    logs: list[tuple[str, str]] = []
    monkeypatch.setattr(cap, "ctx", SimpleNamespace(log=SimpleNamespace(
        info=lambda msg: logs.append(("info", msg)),
        warn=lambda msg: logs.append(("warn", msg)))), raising=False)

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"phone": "13000000000"}'

    calls: list[str] = []

    def fake_urlopen(req, timeout=20):
        calls.append(req.full_url)
        return Resp()

    monkeypatch.setattr(cap.urllib.request, "urlopen", fake_urlopen)

    importer = cap.AutoLoginImporter()
    importer._import("mobile", "x" * 120)
    importer._import("mobile", "x" * 120)

    assert calls == [cap.SERVICE_URL]          # 同号码第二次不再重复导入
    assert "mobile:13000000000" in importer.imported
    assert any("imported successfully" in msg for _lvl, msg in logs)


def test_capture_body_survives_bogus_gzip_header():
    """回归：移动登录请求头声明 Content-Encoding: gzip，但正文是明文 JSON。

    mitmproxy 的 `.content` 会强制解压并抛 ValueError('Decompression failed')，
    曾让每次登录都被 `capture hook error` 吞掉，表现为“又没抓到包”。
    `_body()` 必须退回原始字节，并让登录体仍能被识别。
    """
    from tools import auto_login_capture as cap

    class _LyingGzip:
        def __init__(self, raw: bytes) -> None:
            self.raw_content = raw

        @property
        def content(self) -> bytes:
            raise ValueError("Decompression failed: incorrect header check")

        def get_content(self, strict: bool = True) -> bytes:
            if strict:
                raise ValueError("Decompression failed: incorrect header check")
            return self.raw_content

    body = ('{"device":"' + "x" * 200 + '"}').encode()
    msg = _LyingGzip(body)

    with pytest.raises(ValueError):
        _ = msg.content
    assert cap._body(msg) == body
    assert cap.extract_auto_login(
        cap.LOGIN_HOST, "/biz-orange/LN/uamstatelogin/login", cap._body(msg)
    ) == body.decode("utf-8")


def test_capture_recent_report_and_retry_import(tmp_path, monkeypatch):
    """「最近捕获」：抓包容器上报 → 面板能看到 → 点导入后凭证入库并丢弃原文。"""
    import app.main as main
    from app.main import (
        CaptureRecentIn, api_capture_recent, api_capture_recent_import,
        api_capture_recent_list,
    )

    store = Store(tmp_path / "state.json")
    service = AccountService(store, timeout=10)
    monkeypatch.setattr(main, "store", store, raising=False)
    monkeypatch.setattr(main, "service", service, raising=False)
    monkeypatch.setattr(main, "RECENT_CAPTURES", [], raising=False)
    monkeypatch.setattr(main, "account_locks", {}, raising=False)
    scheduled: list[str] = []

    async def fake_after_import(account_id):
        scheduled.append(account_id)

    monkeypatch.setattr(main, "_refresh_after_import", fake_after_import, raising=False)

    body = json.dumps({"tel": "13800001111", "reqBody": {}}, ensure_ascii=False)

    async def go():
        await api_capture_recent(CaptureRecentIn(
            id="cap1", host="client.app.coc.10086.cn",
            path="/biz-orange/LN/uamrandcodelogin/autoLogin",
            size=len(body.encode()), carrier="mobile", credential=body), _token=None)
        listed = await api_capture_recent_list(_token=None)
        assert listed["items"][0]["has_credential"] is True
        assert listed["items"][0]["imported"] is False
        assert "credential" not in listed["items"][0]   # 列表接口不能回传原文
        result = await api_capture_recent_import("cap1", _token=None)
        await asyncio.sleep(0)   # 让延迟查询任务真正被调度一次
        after = await api_capture_recent_list(_token=None)
        return result, after

    result, after = asyncio.run(go())
    assert result["phone"] == "13800001111"
    assert after["items"][0]["imported"] is True
    assert after["items"][0]["has_credential"] is False
    assert after["items"][0]["phone"] == "138****1111"
    assert [a["phone"] for a in store.accounts()] == ["13800001111"]
    assert len(scheduled) == 1

    async def again():
        with pytest.raises(Exception):
            await api_capture_recent_import("cap1", _token=None)

    asyncio.run(again())


def test_parse_credential_rejects_placeholder_phone():
    """预登录占位号码（99999999999/空）不能当凭证：否则会建出假账号。

    12-14 15:42 现场：uamstatelogin/login 的请求体 tel=99999999999，
    被当成凭证导入，列表里冒出一个「中国移动 999****9999」。
    """
    import re

    for tel in ("99999999999", "", "12345", "1999999999abc"):
        body = json.dumps({"tel": tel, "reqBody": {}}, ensure_ascii=False)
        with pytest.raises(AuthExpired):
            parse_credential(body)
    # 正常 11 位号码仍然通过，带 86 前缀也能纠正
    ok, phone = parse_credential(json.dumps({"tel": "15828138722", "xk": "k"}))
    assert phone == "15828138722"
    ok2, phone2 = parse_credential(json.dumps({"tel": "8615828138722", "xk": "k"}))
    assert phone2 == "15828138722"
    assert re.fullmatch(r"1[3-9]\d{9}", phone2)


def test_capture_unknown_phone_does_not_swallow_later_imports(monkeypatch):
    """未知号码的两条捕获不能因为去重键都是「移动:」而互相吞掉。"""
    from tools import auto_login_capture as cap

    calls: list[dict] = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"phone": ""}'

    def fake_urlopen(req, timeout=20):
        calls.append(json.loads(req.data.decode("utf-8")))
        return Resp()

    monkeypatch.setattr(cap.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(cap, "ctx", SimpleNamespace(log=SimpleNamespace(
        info=lambda *a, **k: None, warn=lambda *a, **k: None)), raising=False)

    importer = cap.AutoLoginImporter()
    importer._import("mobile", "x" * 120, capture_id="cap1")
    importer._import("mobile", "x" * 120, capture_id="cap2")

    imports = [c for c in calls if c.get("channel") == "app"]
    assert len(imports) == 2   # 两次都真的尝试导入了，没有被去重吞掉


def test_parse_credential_rejects_bare_tel_json():
    """只有 tel 的残缺 JSON 不能覆盖已有凭证。

    12-14 15:48 事故：验证接口时用 {"tel":"15828138722"} 调导入，
    校验通过后把 B06 的真实 autoLogin 凭证覆盖成这句 JSON，查询随即
    `protocol_drift 响应解密失败`。真 envelope 一定带 xk/cv/reqBody 之类。
    """
    with pytest.raises(AuthExpired):
        parse_credential(json.dumps({"tel": "15828138722"}))
    # 带任一登录参数即可通过（真抓包体与单测 envelope 都满足）
    ok, phone = parse_credential(json.dumps({"tel": "15828138722", "xk": "k"}))
    assert phone == "15828138722" and ok


def test_parse_credential_accepts_plus86_and_nested_phone():
    """新版登录体的号码可能带 +86/空格，或放在 reqBody 里；都要能认出来。"""
    for tel in ("+8615828138722", "0086 15828138722", "86-15828138722"):
        _text, phone = parse_credential(
            json.dumps({"tel": tel, "xk": "k"}, ensure_ascii=False))
        assert phone == "15828138722"
    nested = {"device": "x", "reqBody": {"tel": "15828138722"}, "xk": "k"}
    _text, phone = parse_credential(json.dumps(nested, ensure_ascii=False))
    assert phone == "15828138722"
    # 占位号仍必须被拒
    with pytest.raises(AuthExpired):
        parse_credential(json.dumps({"tel": "99999999999", "xk": "k"}))


def test_capture_reads_phone_from_login_response():
    """请求体没有真实号码时，从登录响应里带 tel/phone 字段取号码。"""
    from tools import auto_login_capture as cap

    resp = json.dumps({"code": "0000", "loginInfo": {"userTel": "15828138722"}}).encode()
    assert cap._phone_in_json(resp) == "15828138722"
    assert cap._phone_in_bytes(b'{"tel":"+8615828138722"}') == "15828138722"
    # 响应里只有无关数字时不能乱认
    assert cap._phone_in_json(b'{"ad":"13800000000"}') == ""


def test_mobile_risk_challenge_214100_is_rate_limited_with_cooldown(monkeypatch):
    """autoLogin 214100 属于风控验证，不能归类为凭证失效并每小时重试。"""
    import app.cmcc_app as cmcc
    from app.mobile import RateLimited

    client = cmcc.CmccAppClient('{"tel":"13800138000","xk":"test"}')
    text = cmcc._encrypt('{"retCode":"214100","retDesc":"请求疑似存在风险，请您完成验证"}',
                         cmcc.LOGIN_RESP_KEY, cmcc.LOGIN_IV)

    async def fake_post(*_a, **_k):
        return text, []

    async def no_sleep(*_a, **_k):
        return None

    monkeypatch.setattr(client, "_post", fake_post)
    monkeypatch.setattr(cmcc.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(cmcc, "_last_login", 0.0)
    with pytest.raises(RateLimited) as info:
        asyncio.run(client._refresh(None))
    assert "214100" in str(info.value)
    assert info.value.cooldown_seconds == cmcc.RISK_COOLDOWN_SECONDS == 21600


def test_mobile_session_cookie_reused_and_refreshed_on_expire(monkeypatch):
    """有缓存 JSESSIONID 时直接查余额不调 autoLogin；会话失效才重新登录。"""
    import app.cmcc_app as cmcc
    from app.mobile import AuthExpired

    class FakeSession:
        def __init__(self, *_a, **_k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

    monkeypatch.setattr(cmcc.aiohttp, "ClientSession", FakeSession)
    monkeypatch.setattr(cmcc.aiohttp, "TCPConnector", lambda **_k: None)

    expire = {"on": False}

    async def fake_refresh(self, _session):
        calls.append("refresh")
        self.cookie = "JSESSIONID=new"
        return self.cookie

    async def fake_fetch_all(self, _session, cookie):
        calls.append(("fetch", cookie))
        if expire["on"] and cookie == "JSESSIONID=old":
            raise AuthExpired("会话已失效")
        return {"balance": 1.0}

    for name, fn in (("_refresh", fake_refresh), ("_fetch_all", fake_fetch_all)):
        monkeypatch.setattr(cmcc.CmccAppClient, name, fn)

    prem = '{"tel":"13800138000","xk":"test"}'
    calls = []
    client = cmcc.CmccAppClient(prem, session="JSESSIONID=old")
    assert asyncio.run(client.fetch()) == {"balance": 1.0}
    assert calls == [("fetch", "JSESSIONID=old")]  # 没触发 refresh

    calls.clear()
    expire["on"] = True
    client = cmcc.CmccAppClient(prem, session="JSESSIONID=old")
    assert asyncio.run(client.fetch()) == {"balance": 1.0}
    assert calls == [("fetch", "JSESSIONID=old"), "refresh", ("fetch", "JSESSIONID=new")]
    assert client.cookie == "JSESSIONID=new"


def test_store_mobile_session_encrypted(tmp_path):
    """缓存的会话 Cookie 必须加密落盘，不能明文出现在 state.json。"""
    key = Fernet.generate_key().decode()
    path = tmp_path / "state.json"
    store = Store(path, key)
    account = store.add_account(name="M", carrier="mobile", phone="13800138000")
    store.set_account_mobile_session(account, "JSESSIONID=secret-cookie")
    raw = path.read_text(encoding="utf-8")
    assert "secret-cookie" not in raw
    assert store.account_mobile_session(account) == "JSESSIONID=secret-cookie"
    assert store.account_mobile_session({"mobile_session": ""}) == ""


# ---------------------------------------------------------------- ADB refresh

def test_adb_address_normalization():
    from app import adb_refresh as adb

    assert adb.normalize_address("192.168.31.101") == "192.168.31.101:5555"
    assert adb.normalize_address(" 192.168.31.101:5556 ") == "192.168.31.101:5556"
    assert adb.normalize_address("adb://192.168.31.101") == "192.168.31.101:5555"
    with pytest.raises(ValueError):
        adb.normalize_address("http://192.168.31.101")
    with pytest.raises(ValueError):
        adb.normalize_address("192.168.31.101:70000")
    with pytest.raises(ValueError):
        adb.normalize_address("")


def test_store_adb_address_and_clears_session_on_new_credential(tmp_path):
    key = Fernet.generate_key().decode()
    store = Store(tmp_path / "state.json", key)
    account = store.add_account(
        name="M", carrier="mobile", phone="13800138000",
        credential='{"tel":"13800138000","xk":"old"}')
    store.set_account_mobile_session(account, "JSESSIONID=old")
    account = store.update_account(account["id"], adb_address="192.168.31.101:5560")
    assert store.account_view(account)["adb_address"] == "192.168.31.101:5560"
    assert store.account_mobile_session(account) == "JSESSIONID=old"
    store.update_account(account["id"], credential='{"tel":"13800138000","xk":"new"}')
    # 新凭证不能再沿用旧登录的 JSESSIONID
    assert store.account_mobile_session(account) == ""
    assert store.account_view(account)["adb_address"] == "192.168.31.101:5560"


def test_adb_account_needs_refresh_rules():
    import app.main as main
    from datetime import datetime, timezone

    assert main._adb_account_needs_refresh(
        {"carrier": "mobile", "last_error": "autoLogin 213245 登录已过期"}, 11)
    assert main._adb_account_needs_refresh(
        {"carrier": "mobile", "status": "auth_expired"}, 11)
    assert main._adb_account_needs_refresh(
        {"carrier": "mobile", "status": "healthy",
         "credential_set_at": "2020-01-01T00:00:00Z"}, 11)
    assert not main._adb_account_needs_refresh(
        {"carrier": "unicom", "status": "auth_expired"}, 11)
    assert not main._adb_account_needs_refresh(
        {"carrier": "mobile", "status": "healthy",
         "credential_set_at": datetime.now(timezone.utc).isoformat()}, 11)


def test_adb_tap_login_finds_one_key_button(monkeypatch):
    from app import adb_refresh as adb

    xml = ('<hierarchy><node text="本机号码一键登录" bounds="[100,200][900,300]"/>'
           '<node text="同意" bounds="[0,0][10,10]"/></hierarchy>')
    sent = []

    async def fake_shell(addr, cmd, timeout=15):
        sent.append(cmd)
        if cmd.startswith("uiautomator dump"):
            return "UI hierchary dumped to: /sdcard/adb_ui.xml"
        if cmd.startswith("cat "):
            return xml
        return ""

    monkeypatch.setattr(adb, "shell", fake_shell)
    hit = asyncio.run(adb.tap_login("192.168.31.101:5555"))
    assert "一键登录" in hit
    assert any(c.startswith("input tap 500 250") for c in sent)
    assert not any("同意" in c and c.startswith("input tap") for c in sent)


def _adb_test_setup(monkeypatch, tmp_path):
    import app.main as main
    from app import adb_refresh as adb

    key = Fernet.generate_key().decode()
    main.store = Store(tmp_path / "state.json", key)
    acc = main.store.add_account(
        name="B03", carrier="mobile", phone="15960390030",
        credential='{"tel":"15960390030","xk":"old"}')
    main.store.update_account(acc["id"], adb_address="192.168.31.101")
    main.store.account(acc["id"]).update(status="auth_expired", last_error="autoLogin 213245")
    main.store.account(acc["id"])["credential_set_at"] = "2026-12-19T18:18:48Z"
    main.store.save()
    monkeypatch.setattr(main, "ADB_POLL_SECONDS", 0.01)
    return main, adb, acc


def test_adb_job_success_sets_and_clears_proxy(monkeypatch, tmp_path):
    main, adb, acc = _adb_test_setup(monkeypatch, tmp_path)
    calls = []

    async def fake_connect(addr):
        calls.append(("connect", addr))
        return "Pixel 6"

    async def fake_wake(addr):
        calls.append(("wake", addr))

    async def fake_set_proxy(addr, proxy):
        calls.append(("set_proxy", addr, proxy))

    async def fake_clear_proxy(addr):
        calls.append(("clear_proxy", addr))

    async def fake_force_stop(addr):
        calls.append(("force_stop", addr))

    async def fake_launch(addr):
        calls.append(("launch", addr))
        main.store.update_account(acc["id"], credential='{"tel":"15960390030","xk":"new"}')

    async def fake_tap(addr):
        return ""

    for name, fn in (("connect", fake_connect), ("wake", fake_wake),
                     ("set_proxy", fake_set_proxy), ("clear_proxy", fake_clear_proxy),
                     ("force_stop", fake_force_stop), ("launch", fake_launch),
                     ("tap_login", fake_tap)):
        monkeypatch.setattr(adb, name, fn)
    job = {"running": True, "started_by_job": False, "proxy": "192.168.31.200:8888",
           "items": [{"account_id": acc["id"], "name": "B03", "phone": "15960390030",
                      "address": "192.168.31.101", "model": "", "status": "pending",
                      "message": "", "credential_before": "2026-12-19T18:18:48Z",
                      "started_at": None, "finished_at": None}]}
    asyncio.run(main._run_adb_job(job))
    assert job["running"] is False
    assert job["items"][0]["status"] == "success", job["items"][0]["message"]
    assert job["items"][0]["model"] == "Pixel 6"
    assert ("set_proxy", "192.168.31.101:5555", "192.168.31.200:8888") in calls
    assert calls.index(("set_proxy", "192.168.31.101:5555", "192.168.31.200:8888")) \
        < calls.index(("clear_proxy", "192.168.31.101:5555"))
    assert job["summary"] == "成功 1 个，失败 0 个"
    assert any(e["event"] == "adb_refresh_done" for e in main.store.data["events"])


def test_adb_job_proxy_failure_marks_failed(monkeypatch, tmp_path):
    main, adb, acc = _adb_test_setup(monkeypatch, tmp_path)
    calls = []

    async def fake_connect(addr):
        return "Pixel 6"

    async def fake_wake(addr):
        return None

    async def fake_set_proxy(addr, proxy):
        raise adb.AdbError("设置手机代理失败（读回 空），手机可能限制了 ADB 修改系统设置")

    async def fake_clear_proxy(addr):
        calls.append(("clear_proxy", addr))

    async def fake_force_stop(addr):
        calls.append(("force_stop", addr))

    async def fake_launch(addr):
        calls.append(("launch", addr))

    async def fake_tap(addr):
        return ""

    for name, fn in (("connect", fake_connect), ("wake", fake_wake),
                     ("set_proxy", fake_set_proxy), ("clear_proxy", fake_clear_proxy),
                     ("force_stop", fake_force_stop), ("launch", fake_launch),
                     ("tap_login", fake_tap)):
        monkeypatch.setattr(adb, name, fn)
    job = {"running": True, "started_by_job": False, "proxy": "192.168.31.200:8888",
           "items": [{"account_id": acc["id"], "name": "B03", "phone": "15960390030",
                      "address": "", "model": "", "status": "pending", "message": "",
                      "credential_before": "2026-12-19T18:18:48Z",
                      "started_at": None, "finished_at": None},
                     {"account_id": acc["id"], "name": "B09", "phone": "14759225855",
                      "address": "192.168.31.102", "model": "", "status": "pending",
                      "message": "", "credential_before": "2026-12-19T18:18:48Z",
                      "started_at": None, "finished_at": None}]}
    asyncio.run(main._run_adb_job(job))
    first, second = job["items"]
    assert first["status"] == "failed" and "ADB 地址" in first["message"]
    assert second["status"] == "failed" and "设置手机代理失败" in second["message"]
    # 代理没设成功就不该去清代理；launch 也不应执行
    assert ("clear_proxy", "192.168.31.102:5555") not in calls
    assert ("launch", "192.168.31.102:5555") not in calls
    assert ("force_stop", "192.168.31.102:5555") in calls
    assert job["summary"] == "成功 0 个，失败 2 个"


# ---------------------------------------------------------------- PhoneHub backend

def test_phonehub_config_helpers(monkeypatch):
    from app import phonehub

    monkeypatch.delenv("PHONEHUB_URL", raising=False)
    monkeypatch.delenv("PHONEHUB_TOKEN", raising=False)
    assert phonehub.enabled() is False
    assert phonehub.host() == ""
    monkeypatch.setenv("PHONEHUB_URL", "https://192.168.31.200:16666/")
    assert phonehub.enabled() is False  # 缺 token 不生效
    monkeypatch.setenv("PHONEHUB_TOKEN", "pw")
    assert phonehub.enabled() is True
    assert phonehub.host() == "192.168.31.200"
    assert phonehub.url() == "https://192.168.31.200:16666"
    assert phonehub.normalize_url("192.168.31.200:16666") == "https://192.168.31.200:16666"
    with pytest.raises(ValueError):
        phonehub.normalize_url("ftp://x")


def test_adb_uses_phonehub_transport_when_configured(monkeypatch):
    from app import adb_refresh as adb
    from app import phonehub

    monkeypatch.setenv("PHONEHUB_URL", "https://192.168.31.200:16666")
    monkeypatch.setenv("PHONEHUB_TOKEN", "pw")
    calls = []

    async def fake_devices():
        return [{"label": "B03", "serial": "192.168.31.223:5555", "state": "device",
                 "model": "PEQM00", "ip": "192.168.31.223"}]

    async def fake_shell(serial, command, timeout=15):
        calls.append((serial, command))
        return "192.168.31.200:8888\n"

    async def deny_run(*args, **kwargs):  # 走 PhoneHub 时不应再调用本机 adb
        raise AssertionError("local adb should not be used when PhoneHub is configured")

    monkeypatch.setattr(phonehub, "devices", fake_devices)
    monkeypatch.setattr(phonehub, "shell", fake_shell)
    monkeypatch.setattr(adb, "_run", deny_run)

    assert adb.available() is True
    assert adb.via_phonehub() is True
    # 不写端口也能按 IP 命中 PhoneHub 台账
    assert asyncio.run(adb.connect("192.168.31.223")) == "PEQM00"
    assert asyncio.run(adb.shell("192.168.31.223", "settings put global http_proxy 192.168.31.200:8888"))
    assert calls == [("192.168.31.223:5555", "settings put global http_proxy 192.168.31.200:8888")]
    asyncio.run(adb.set_proxy("192.168.31.223", "192.168.31.200:8888"))
    assert calls[-2:] == [
        ("192.168.31.223:5555", "settings put global http_proxy 192.168.31.200:8888"),
        ("192.168.31.223:5555", "settings get global http_proxy"),
    ]


def test_adb_phonehub_offline_device_raises_hint(monkeypatch):
    from app import adb_refresh as adb
    from app import phonehub

    monkeypatch.setenv("PHONEHUB_URL", "https://192.168.31.200:16666")
    monkeypatch.setenv("PHONEHUB_TOKEN", "pw")
    reconnected = []

    async def fake_devices():
        return [{"label": "B03", "serial": "192.168.31.223:5555", "state": "offline",
                 "model": "", "ip": "192.168.31.223"}]

    async def fake_reconnect():
        reconnected.append(True)

    monkeypatch.setattr(phonehub, "devices", fake_devices)
    monkeypatch.setattr(phonehub, "reconnect", fake_reconnect)
    with pytest.raises(adb.AdbError) as info:
        asyncio.run(adb.connect("192.168.31.223"))
    assert "离线" in str(info.value)
    assert reconnected == [True]
    with pytest.raises(adb.AdbError) as info2:
        asyncio.run(adb.connect("192.168.31.250"))
    assert "找不到" in str(info2.value)


def test_adb_resolve_account_address_by_phonehub_label(monkeypatch, tmp_path):
    import app.main as main
    from app import phonehub
    from fastapi import HTTPException

    monkeypatch.setenv("PHONEHUB_URL", "https://192.168.31.200:16666")
    monkeypatch.setenv("PHONEHUB_TOKEN", "pw")
    monkeypatch.setattr(main, "store", Store(tmp_path / "state.json", Fernet.generate_key().decode()))

    async def fake_devices():
        return [
            {"label": "B03", "serial": "192.168.31.223:5555", "state": "device"},
            {"label": "B08", "serial": "192.168.31.228:5555", "state": "offline"},
        ]

    monkeypatch.setattr(phonehub, "devices", fake_devices)
    named = main.store.add_account(name="B03", carrier="mobile", phone="15960390030",
                                   credential='{"tel":"15960390030","xk":"x"}')
    explicit = main.store.add_account(name="B03x", carrier="mobile", phone="15960390031",
                                      credential='{"tel":"15960390031","xk":"x"}')
    main.store.update_account(explicit["id"], adb_address="192.168.31.99:5556")
    missing = main.store.add_account(name="B11", carrier="mobile", phone="15710605665",
                                     credential='{"tel":"15710605665","xk":"x"}')

    assert asyncio.run(main._resolve_account_address(named)) == "192.168.31.223:5555"
    assert asyncio.run(main._resolve_account_address(explicit)) == "192.168.31.99:5556"
    with pytest.raises(HTTPException) as err:
        asyncio.run(main._resolve_account_address(missing))
    assert "同名手机" in str(err.value.detail)

    offline = main.store.add_account(name="B08", carrier="mobile", phone="15750795101",
                                     credential='{"tel":"15750795101","xk":"x"}')
    with pytest.raises(HTTPException) as err2:
        asyncio.run(main._resolve_account_address(offline))
    assert "离线" in str(err2.value.detail)


def test_adb_status_exposes_phonehub_block(monkeypatch):
    import app.main as main
    from app import phonehub

    monkeypatch.setenv("PHONEHUB_URL", "https://192.168.31.200:16666")
    monkeypatch.setenv("PHONEHUB_TOKEN", "pw")

    async def fake_devices():
        return [{"label": "B03", "serial": "192.168.31.223:5555", "state": "device",
                 "model": "PEQM00", "ip": "192.168.31.223", "battery": 100}]

    monkeypatch.setattr(phonehub, "devices", fake_devices)
    status = asyncio.run(main.api_adb_status(_token=None))
    assert status["available"] is True and status["via_phonehub"] is True
    assert status["phonehub"]["enabled"] is True and status["phonehub"]["ok"] is True
    assert status["phonehub"]["host"] == "192.168.31.200"
    assert status["phonehub"]["devices"][0]["label"] == "B03"
    assert status["phonehub"]["devices"][0]["state"] == "device"


def test_adb_status_reports_phonehub_failure(monkeypatch):
    import app.main as main
    from app import phonehub

    monkeypatch.setenv("PHONEHUB_URL", "https://192.168.31.200:16666")
    monkeypatch.setenv("PHONEHUB_TOKEN", "pw")

    async def broken():
        raise phonehub.PhoneHubError("连不上 PhoneHub（https://192.168.31.200:16666）")

    monkeypatch.setattr(phonehub, "devices", broken)
    status = asyncio.run(main.api_adb_status(_token=None))
    assert status["phonehub"]["enabled"] is True
    assert status["phonehub"]["ok"] is False
    assert "连不上 PhoneHub" in status["phonehub"]["error"]


def test_tap_login_checks_agreement_box_before_login(monkeypatch):
    from app import adb_refresh as adb

    xml = ('<hierarchy>'
           '<node class="android.widget.CheckBox" checkable="true" checked="false" '
           'text="" bounds="[100,400][140,440]"/>'
           '<node class="android.widget.Button" text="本机号码一键登录" bounds="[100,200][900,300]"/>'
           '</hierarchy>')
    sent = []

    async def fake_shell(addr, cmd, timeout=15):
        sent.append(cmd)
        if cmd.startswith("uiautomator dump"):
            return "UI hierchary dumped to: /sdcard/adb_ui.xml"
        if cmd.startswith("cat "):
            return xml
        return ""

    monkeypatch.setattr(adb, "shell", fake_shell)
    hit = asyncio.run(adb.tap_login("192.168.31.223:5555"))
    assert "一键登录" in hit
    taps = [c for c in sent if c.startswith("input tap")]
    assert taps == ["input tap 120 420", "input tap 500 250"]


def test_adb_job_uses_resolve_error_when_no_phone(monkeypatch, tmp_path):
    import app.main as main

    main.store = Store(tmp_path / "state.json", Fernet.generate_key().decode())
    acc = main.store.add_account(name="B11", carrier="mobile", phone="15710605665",
                                 credential='{"tel":"15710605665","xk":"x"}')
    job = {"running": True, "started_by_job": False, "proxy": "192.168.31.200:8888",
           "items": [{"account_id": acc["id"], "name": "B11", "phone": "15710605665",
                      "address": "", "resolve_error": "号码「B11」没填 ADB 地址，PhoneHub 里也没有同名手机",
                      "model": "", "status": "pending", "message": "",
                      "credential_before": None, "started_at": None, "finished_at": None}]}
    asyncio.run(main._run_adb_job(job))
    assert job["items"][0]["status"] == "failed"
    assert "同名手机" in job["items"][0]["message"]
    assert job["summary"] == "成功 0 个，失败 1 个"


def test_capture_import_accepts_fresh_credential_for_same_phone(monkeypatch):
    from tools import auto_login_capture as cap

    monkeypatch.setattr(cap, "ctx", SimpleNamespace(log=SimpleNamespace(
        info=lambda msg: None, warn=lambda msg: None)), raising=False)

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"phone": "13000000000"}'

    calls = []
    monkeypatch.setattr(cap.urllib.request, "urlopen",
                        lambda req, timeout=20: calls.append(req.full_url) or Resp())
    importer = cap.AutoLoginImporter()
    importer._import("mobile", "a" * 120)
    importer._import("mobile", "a" * 120)   # 同一份凭证：去重
    importer._import("mobile", "b" * 120)   # 重新登录后的新凭证：应再次导入
    importer._import("mobile", "b" * 120)
    assert calls == [cap.SERVICE_URL, cap.SERVICE_URL]
