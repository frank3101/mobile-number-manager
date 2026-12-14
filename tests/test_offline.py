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
    # 路径不含 autologin 的请求不当作登录凭证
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
    assert "13000000001，余额：8.20元" in text
    assert "13000000003，余额：暂无（查询异常）" in text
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

    async def fake_api(path, payload):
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

    assert STATUS_LABELS["rate_limited"] == "登录频繁·冷却中"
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
