"""China Unicom (中国联通) client.

两条鉴权链路：
- password: 手机营业厅 App 协议。POST m.client.10010.com/mobileService/login.htm
  （RSA-PKCS1v15(值+6位随机数字)，公钥硬编码于联通 App），返回 token_online 与
  会话 Cookie；查询接口仅依赖 Cookie；会话失效(999998/999999)时用
  onLine.htm(token_online+appId) 续期。
- openid: 微信小程序链路（mina.10010.com），从既有集成移植，作为无服务密码时
  的兜底。
"""

from __future__ import annotations

import json
import logging
import random
import re
import time
import urllib.parse
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from email.utils import parsedate_to_datetime
from http.cookies import Morsel
from typing import Any

import aiohttp

from .const import (
    UNICOM_BALANCE_URL,
    UNICOM_BALANCE_NEW_URL,
    UNICOM_LOGIN_URL,
    UNICOM_MINI_APPID,
    UNICOM_MINI_BALANCE_BROADCAST,
    UNICOM_MINI_FLOW_URL,
    UNICOM_MINI_GET_TICKET,
    UNICOM_MINI_GET_TOKEN,
    UNICOM_MINI_GOODS,
    UNICOM_MINI_OVERVIEW,
    UNICOM_MINI_SERVICE_ENTRANCE,
    UNICOM_ONLINE_URL,
    UNICOM_PACKAGE_URL,
    UNICOM_UA,
    UNICOM_VERSION,
)
from .base import (
    CarrierAuthError,
    CarrierClient,
    CarrierError,
    ParseAnomalyError,
    empty_data,
    finish,
    parse_safe,
    to_float,
    usage_block,
)
from .crypto import rsa_encrypt_b64

_LOGGER = logging.getLogger(__name__)

_NUM_RE = re.compile(r"(-?[\d.]+)")

# 小程序接口 RSA 公钥（openid 字段必须 RSA 加密）
UNICOM_MINI_PUBKEY = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7vCN/AU3QMTuRcQoOsJP1fo6LbU++DxS1QQbgYrkmatPbb7Hactr7O"
    "cTLWYa/ZoOUNuYeCFQtrJ8P8YIDASn2wjIwFteCIdOeWMUcKahdaNvqiS40epA2jFSiC/4hwZXDFNlPtrWsllcCtVFPV1bEGh3"
    "rYKQNI/ZZQVMKzuccSV0BwIC/EjSwaPY1p7x7ACki5V3VPwBut2xkmVDsJDKrgwBDeevpZHKKdHJKMUV8S9NbO7Mq4MbprnTMw"
    "Gt69no7KP2P38Mh+FMbMBIaIolggjjudziyWE9HdaJQiY9cWb9PFJzwY3/nxDHU5nBOeTI/FEo3sWrKWLEdFILIlxGmQIDAQAB"
)

_MINI_REFERER = f"https://servicewechat.com/{UNICOM_MINI_APPID}/494/page-frame.html"
_MINI_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 MicroMessenger/7.0"
)
MINI_HEADERS_JSON = {
    "Content-Type": "application/json",
    "User-Agent": _MINI_UA,
    "xweb_xhr": "1",
    "X-Tingyun": "c=M|4Nl_NnGbjwY",
    "Accept": "*/*",
    "Referer": _MINI_REFERER,
}
MINI_HEADERS_FORM = {
    "Content-Type": "application/x-www-form-urlencoded",
    "User-Agent": _MINI_UA,
    "xweb_xhr": "1",
    "Accept": "application/json, text/plain, */*",
    "Referer": _MINI_REFERER,
}

APPID_TEMPLATE = (
    "{d}f{d}af{d}{d}ad{d}912d306b5053abf90c7ebbb695887bc"
    "870ae0706d573c348539c26c5c0a878641fcc0d3e90acb9be1e6ef858a"
    "59af546f3c826988332376b7d18c8ea2398ee3a9c3db947e2471d32a49{d}{d}"
)

# 首页七宫格概览（Pocket-Carrier 验证：余额/流量/语音/积分一次拿全）
UNICOM_USERINFO_SEVEN_URL = (
    "https://m.client.10010.com/mobileserviceimportant/home/queryUserInfoSeven"
)


def parse_app_credential(raw: str) -> dict[str, str]:
    """Parse a pasted/captured Unicom App login credential.

    Accepts JSON exported by the capture addon (or manually assembled from a
    login.htm/radomLogin.htm response), a JSON object using camelCase keys, or
    the raw token_online value. The returned JSON is the encrypted-at-rest form.
    """
    value = str(raw or "").strip()
    if not value or len(value) > 8000 or any(ch in value for ch in "\r\n\x00"):
        raise ValueError("联通 App 凭证为空或过长")
    phone = app_id = device_id = token = cookie = ""
    try:
        payload = json.loads(value)
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        def pick(*keys: str) -> str:
            return next((str(payload[k]).strip() for k in keys
                         if payload.get(k) is not None and str(payload[k]).strip()), "")

        token = pick("token_online", "token", "tokenOnline")
        app_id = pick("appId", "app_id")
        device_id = pick("deviceId", "device_id", "deviceCode")
        phone = pick("desmobile", "phone", "mobile")
        cookies_node = payload.get("cookies")
        if isinstance(cookies_node, dict):
            cookie = "; ".join(f"{k}={v}" for k, v in cookies_node.items())
        elif isinstance(cookies_node, list):
            cookie = "; ".join(str(item) for item in cookies_node if str(item).strip())
        else:
            cookie = pick("cookie", "cookie_header")
        if not cookie:
            set_cookie = pick("set_cookie", "setCookie")
            if set_cookie:
                parsed: SimpleCookie = SimpleCookie()
                try:
                    parsed.load(set_cookie)
                    cookie = "; ".join(f"{k}={m.value}" for k, m in parsed.items())
                except Exception:
                    cookie = ""
    elif isinstance(payload, str):
        token = payload.strip()
    else:
        token = value if len(value) >= 8 and not re.search(r"\s", value) else ""
    # Also allow a raw Cookie header pasted by mistake to supply the session.
    if payload is None and re.match(r"^[A-Za-z0-9_.-]+=", value):
        token = ""
        cookie = value
    if not token and not cookie:
        raise ValueError("未找到 token_online，请粘贴登录成功响应中的 JSON 或 token_online 原文")
    if len(token) > 4096 or len(app_id) > 256 or len(device_id) > 256 or len(cookie) > 6000:
        raise ValueError("联通 App 凭证字段长度异常")
    if cookie:
        parsed = SimpleCookie()
        try:
            parsed.load(cookie)
        except Exception:
            parsed = SimpleCookie()
        if not parsed:
            raise ValueError("Cookie 格式无效，应为 name=value; name2=value2")
        cookie = "; ".join(f"{k}={m.value}" for k, m in parsed.items())
        if any(ch in cookie for ch in "\r\n\x00"):
            raise ValueError("Cookie 含非法字符")
    if phone and (not re.fullmatch(r"1\d{10}", phone) or phone != phone.strip()):
        raise ValueError("凭证中的手机号格式无效")
    normalized = {"token_online": token, "appId": app_id,
                  "deviceId": device_id, "phone": phone, "cookies": cookie}
    return {key: val for key, val in normalized.items() if val}


# 联通 App 登录 RSA 公钥（SPKI/DER，base64），供旧服务密码登录续期使用
UNICOM_LOGIN_PUBKEY = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDc+CZK9bBA9IU+gZUOc6FUGu7yO9WpTNB0PzmgFBh96Mg1WrovD1oqZ+eIF4LjvxKXGOdI79JRdve9NPhQo07+uqGQgE4imwNnRx7PFtCRryiIEcUoavuNtuRVoBAm6qdB0SrctgaqGfLgKvZHOnwTjyNqjBUxzMeQlEC2czEMSwIDAQAB"
)


def _rand_digit() -> str:
    return str(random.randint(0, 9))


def generate_app_id() -> str:
    """Device-stable appId in the format observed in the official app."""
    return APPID_TEMPLATE.format(d=_rand_digit())


def _rsa_login(value: str) -> str:
    """App login RSA: value + 6 random digits, PKCS1v15, base64."""
    suffix = "".join(_rand_digit() for _ in range(6))
    return rsa_encrypt_b64(UNICOM_LOGIN_PUBKEY, value + suffix)


@parse_safe
def _parse_flow_detail(detail: dict[str, Any]) -> dict[str, Any]:
    """微厅余量明细 → 通用字段（流量 MB→GB）。"""
    if not isinstance(detail, dict):
        return {}
    blocks: dict[str, dict] = {}
    resources_node = detail.get("resources")
    if resources_node is not None and not isinstance(resources_node, list):
        resources_node = []
    for item in resources_node or []:
        if isinstance(item, dict):
            blocks[str(item.get("type", "")).lower()] = item

    def _num(value: Any) -> float | None:
        return to_float(value)

    def _mb_to_gb(value: Any) -> float | None:
        num = _num(value)
        return round(num / 1024, 2) if num is not None else None

    flow_blk = blocks.get("flow") or {}
    voice_blk = blocks.get("voice") or {}
    sms_blk = blocks.get("smslist") or {}

    flow_used = _mb_to_gb(flow_blk.get("userResource"))
    flow_remain = _mb_to_gb(flow_blk.get("remainResource"))
    voice_used, voice_remain = _num(voice_blk.get("userResource")), _num(voice_blk.get("remainResource"))
    sms_used, sms_remain = _num(sms_blk.get("userResource")), _num(sms_blk.get("remainResource"))

    type_map = {"1": "通用流量", "2": "定向流量", "3": "闲时/区域流量", "4": "国际漫游"}
    sums: dict[str, dict[str, Any]] = {}
    for item in detail.get("fresSumList") or []:
        if not isinstance(item, dict):
            continue
        label = type_map.get(str(item.get("flowtype")))
        if not label:
            continue
        used = _mb_to_gb(item.get("xusedvalue"))
        remain = _mb_to_gb(item.get("xcanusevalue"))
        if used is None and remain is None:
            continue
        sums[label] = {"used": used, "remain": remain, "total": round((used or 0) + (remain or 0), 2)}

    return {
        "plan_name": detail.get("packageName"),
        "flow_general": (
            usage_block(flow_used, round((flow_used or 0) + (flow_remain or 0), 2), flow_remain)
            if flow_used is not None or flow_remain is not None
            else None
        ),
        "flow_sums": sums,
        "voice": (
            usage_block(voice_used, round((voice_used or 0) + (voice_remain or 0), 1), voice_remain)
            if voice_used is not None or voice_remain is not None
            else None
        ),
        "sms": (
            usage_block(sms_used, round((sms_used or 0) + (sms_remain or 0), 1), sms_remain)
            if sms_used is not None or sms_remain is not None
            else None
        ),
    }


@parse_safe
def _parse_ocs_usage(payload: dict[str, Any]) -> dict[str, Any]:
    """queryOcsPackageFlowLeftContent 响应解析（App Cookie 链路）。"""
    if not isinstance(payload, dict):
        return {}
    parsed: dict[str, Any] = {}

    def collect(details: Any) -> tuple[list, list, list]:
        data_items: list = []
        voice_items: list = []
        sms_items: list = []
        if not isinstance(details, list):
            return data_items, voice_items, sms_items
        for item in details:
            if not isinstance(item, dict):
                continue
            elem = item.get("elemType")
            if elem == "3":
                data_items.append(item)
            elif elem == "1":
                voice_items.append(item)
            elif elem == "2":
                sms_items.append(item)
        return data_items, voice_items, sms_items

    all_data: list = []
    all_voice: list = []
    all_sms: list = []
    for source in ("unshared", "shareData", "resources"):
        node = payload.get(source)
        if isinstance(node, dict):
            got = collect(node.get("details"))
            all_data += got[0]
            all_voice += got[1]
            all_sms += got[2]
        elif isinstance(node, list):
            for group in node:
                if isinstance(group, dict):
                    got = collect(group.get("details"))
                    all_data += got[0]
                    all_voice += got[1]
                    all_sms += got[2]

    def flow_row(item: dict) -> dict[str, Any]:
        used, remain = to_float(item.get("use")), to_float(item.get("remain"))
        total = to_float(item.get("total"))
        if total is None and used is not None and remain is not None:
            total = round(used + remain, 2)
        return {
            "name": item.get("addUpItemName"),
            "used": round(used / 1024, 2) if used is not None else None,
            "remain": round(remain / 1024, 2) if remain is not None else None,
            "total": round(total / 1024, 2) if total is not None else None,
            "flow_type": item.get("flowType"),
        }

    if all_data:
        parsed["flow_items"] = [flow_row(i) for i in all_data]
        general = [i for i in all_data if str(i.get("flowType") or "1") == "1"]
        directed = [i for i in all_data if str(i.get("flowType") or "") == "2"]
        for key, items in (("flow_general", general), ("flow_directed", directed)):
            used = sum(to_float(i.get("use")) or 0 for i in items)
            remain = sum(to_float(i.get("remain")) or 0 for i in items)
            if used or remain:
                parsed[key] = usage_block(
                    round(used / 1024, 2), round((used + remain) / 1024, 2), round(remain / 1024, 2)
                )

    for key, items in (("voice", all_voice), ("sms", all_sms)):
        if items:
            used = sum(to_float(i.get("use")) or 0 for i in items)
            total = sum(to_float(i.get("total")) or 0 for i in items)
            remain = sum(to_float(i.get("remain")) or 0 for i in items)
            parsed[key] = usage_block(used, total, remain)
    return parsed


class UnicomClient(CarrierClient):
    """联通客户端：password 模式（App 协议）。"""

    carrier = "unicom"

    def __init__(self, session: aiohttp.ClientSession, data: dict[str, Any]) -> None:
        super().__init__(session, data)
        self._password = str(data.get("password") or "")
        self._app_id = str(data.get("app_id") or "") or generate_app_id()
        self._token_online = str(data.get("token") or "")
        self._desmobile = str(data.get("phone") or "")
        self._device_id = str(data.get("device_id") or "")
        self._imported_cookies: dict[str, str] = {}
        raw_cookies = str(data.get("cookies") or "")
        if raw_cookies:
            parsed: SimpleCookie = SimpleCookie()
            parsed.load(raw_cookies)
            self._imported_cookies = {k: m.value for k, m in parsed.items()}
            for name, val in self._imported_cookies.items():
                morsel: SimpleCookie = SimpleCookie()
                morsel[name] = val
                morsel[name]["domain"] = "m.client.10010.com"
                morsel[name]["path"] = "/"
                self._session.cookie_jar.update_cookies(morsel)

    def absorb_cookies(self, cookies: Any) -> None:
        """Keep App/query cookies so a restarted service can reuse the session."""
        if not cookies:
            return
        for name, morsel in cookies.items():
            if name and morsel.value and not any(ch in morsel.coded_value for ch in ";\r\n"):
                self._imported_cookies[name] = morsel.value

    # ------------------------------------------------------------------ login

    async def async_login(self, phone: str, password: str) -> dict[str, Any]:
        """login.htm 服务密码登录，返回可持久化的凭证。"""
        payload = {
            "version": UNICOM_VERSION,
            "mobile": _rsa_login(phone),
            "reqtime": time.strftime("%Y-%m-%d %H:%M:%S"),
            "deviceModel": "Android",
            "netWay": "Wifi",
            "isR4": "0",
            "password": _rsa_login(password),
            "appId": self._app_id,
        }
        status, body = await self._request(
            "POST",
            UNICOM_LOGIN_URL,
            form=payload,
            headers={
                "User-Agent": UNICOM_UA,
                "Referer": "https://m.client.10010.com/",
            },
        )
        if status != 200:
            raise CarrierError(f"联通登录接口 HTTP {status}")
        try:
            result = json.loads(body)
        except ValueError as err:
            raise CarrierError(f"联通登录响应异常: {body[:120]}") from err
        code = str(result.get("code") or "")
        if code not in ("0", "0000"):
            desc = str(result.get("dsc") or result.get("desc") or "")
            # code=2 有双义（实测 2026-10-25）：
            #   "请使用短信验证码登录进行身份验证" = 账号被联通要求短信验证
            #   其他 = 密码错误
            # 本项目已移除联通短信登录（官方入口跳转失效活动页），统一改用 App 凭证。
            if code == "2" and "短信验证码" in desc:
                raise CarrierAuthError(
                    "unicom_forced_sms", "联通要求短信验证，本项目不支持联通短信登录，请改用 App 凭证"
                )
            if code in ("2", "4102", "4103", "3102"):
                raise CarrierAuthError("unicom_invalid_credentials", desc)
            raise CarrierError("unicom_login_failed", desc or f"code {code}")
        token = result.get("token_online")
        if not token:
            raise CarrierError("联通登录成功但未返回 token_online")
        return {
            "phone": phone,
            "password": password,
            "app_id": self._app_id,
            "token": token,
        }

    # ------------------------------------------------------------------ renew

    async def _async_renew(self) -> bool:
        """onLine.htm 用 token_online 换新会话 Cookie。"""
        if not self._token_online:
            return False
        form = {
            "token_online": self._token_online,
            "appId": self._app_id,
            "version": UNICOM_VERSION,
            "deviceModel": "Android",
        }
        status, body = await self._request(
            "POST", UNICOM_ONLINE_URL, form=form, headers={"User-Agent": UNICOM_UA}
        )
        if status != 200:
            return False
        try:
            result = json.loads(body)
        except ValueError:
            return False
        if str(result.get("code") or "") != "0":
            return False
        desmobile = str(result.get("desmobile") or "")
        # New App versions return an encrypted `enc_...` value here instead of
        # a phone number. Only a real MSISDN can verify account binding.
        if re.fullmatch(r"1\d{10}", desmobile) and self.phone and desmobile != self.phone:
            raise CarrierAuthError("unicom_session_mismatch")
        if desmobile:
            self._desmobile = desmobile
        new_token = result.get("token_online")
        if new_token:
            self._token_online = str(new_token)
        return True

    # ------------------------------------------------------------------ query

    async def _query_url(self, url: str, form: dict[str, str] | None = None) -> dict[str, Any]:
        status, body = await self._request(
            "POST", url, form=form or {}, headers={"User-Agent": UNICOM_UA}
        )
        text = body.strip()
        if text in ("999998", "999999") or status in (401, 403):
            raise CarrierAuthError("unicom_session_expired")
        try:
            payload = json.loads(body)
        except ValueError as err:
            raise CarrierError(f"联通查询响应异常: {body[:120]}") from err
        if not isinstance(payload, dict):
            raise ParseAnomalyError(f"联通查询响应顶层非对象: {str(payload)[:80]}")
        return payload

    async def _async_overview_seven(self) -> dict[str, Any] | None:
        """queryUserInfoSeven 概览：code=="Y" 时一次拿到余额/流量/语音/积分。"""
        try:
            status, body = await self._request(
                "GET", UNICOM_USERINFO_SEVEN_URL,
                headers={"User-Agent": UNICOM_UA},
            )
            payload = json.loads(body)
        except (CarrierError, ValueError) as err:
            _LOGGER.debug("queryUserInfoSeven 失败（忽略）: %s", err)
            return None
        if not isinstance(payload, dict) or payload.get("code") != "Y":
            return None
        return payload

    def _apply_overview_seven(self, payload: dict[str, Any], data: dict[str, Any]) -> None:
        """把七宫格概览字段映射进归一化结构。"""
        def _strip_unit(value: Any) -> float | None:
            if value is None:
                return None
            match = _NUM_RE.match(str(value))
            return to_float(match.group(1)) if match else None

        data["balance"] = _strip_unit(payload.get("balance"))
        flow = _strip_unit(payload.get("flow"))
        if flow is not None and "GB" in str(payload.get("flow", "")).upper():
            data.setdefault("extra", {})
            if data.get("flow_general") is None and flow:
                data["extra"]["flow_remaining_gb_hint"] = flow
        voice = _strip_unit(payload.get("voice"))
        if voice is not None and data.get("voice") is None:
            data["voice"] = {"used": None, "total": None, "remain": voice}
        points = _strip_unit(payload.get("integral") or payload.get("jifen"))
        if points is not None and data.get("points") is None:
            data["points"] = points
        if payload.get("flush_date_time"):
            data["extra"]["flush_time"] = payload.get("flush_date_time")
        location = payload.get("location") or ""
        if location:
            data["extra"]["location"] = location

    async def async_fetch(self) -> dict[str, Any]:
        data = empty_data("unicom", self.phone)
        if not self._password and not self._token_online and not self._imported_cookies:
            raise CarrierAuthError(
                "unicom_credentials_missing",
                "尚未配置联通服务密码或 App 登录凭证；请使用 App 凭证导入",
            )
        if not self._token_online and not self._imported_cookies:
            creds = await self.async_login(self.phone, self._password)
            self._token_online = creds["token"]

        # 轻量保活：每次拉取前 onLine 一次（Pocket-Carrier keep_alive 模式）
        try:
            await self._async_renew()
        except CarrierAuthError:
            raise
        except CarrierError as err:
            _LOGGER.debug("联通保活失败（忽略）: %s", err)

        # 概览接口优先（一次拿全），失败不阻断明细链路
        overview = await self._async_overview_seven()
        if overview:
            self._apply_overview_seven(overview, data)

        try:
            package = await self._query_url(UNICOM_PACKAGE_URL)
        except CarrierAuthError:
            if not await self._async_renew():
                raise
            package = await self._query_url(UNICOM_PACKAGE_URL)

        usage = _parse_ocs_usage(package)
        for key, value in usage.items():
            if value:
                data[key] = value

        try:
            # App 13.2: mxx host + channel=client is the live balance endpoint.
            # Older provinces may still answer on the m.client accountBalancenew URL.
            balance_payload: dict[str, Any] | None = None
            for endpoint, form in (
                (UNICOM_BALANCE_NEW_URL, {"channel": "client"}),
                (UNICOM_BALANCE_URL, {}),
            ):
                candidate = await self._query_url(endpoint, form)
                if str(candidate.get("code") or "") in ("0", "0000"):
                    balance_payload = candidate
                    break
            balance_data: dict[str, Any] = {}
            if balance_payload:
                nested = balance_payload.get("data")
                balance_data = nested if isinstance(nested, dict) else balance_payload
            if balance_data:
                if data.get("balance") is None:
                    data["balance"] = to_float(
                        balance_data.get("canusefeecustNew")
                        or balance_data.get("canusefeecust")
                        or balance_data.get("curntbalancecust")
                    )
                if data.get("month_cost") is None:
                    data["month_cost"] = to_float(
                        balance_data.get("totalrealfee") or balance_data.get("realfeecustnew")
                    )
                if balance_data.get("packageName"):
                    data["plan_name"] = balance_data.get("packageName")
                if balance_data.get("allbowefeecust") is not None:
                    data["extra"]["owed"] = to_float(balance_data.get("allbowefeecust"))
        except CarrierError as err:
            _LOGGER.debug("联通余额查询失败（忽略）: %s", err)

        if data["plan_name"] is None:
            data["plan_name"] = package.get("packageName") or None
        return finish(data)

    def export_credentials(self) -> dict[str, Any]:
        # onLine 续期会轮换 token_online —— 写回后重启不丢会话
        exported = {
            "token": self._token_online, "app_id": self._app_id,
            "device_id": self._device_id,
            "cookies": "; ".join(f"{k}={v}" for k, v in self._imported_cookies.items()),
        }
        if self._desmobile:
            exported["phone"] = self._desmobile
        return exported


class UnicomOpenIdClient(CarrierClient):
    """联通客户端：openid 模式（微信小程序链路，移植自 unicom-mini-ha）。"""

    carrier = "unicom"

    def __init__(self, session: aiohttp.ClientSession, data: dict[str, Any]) -> None:
        super().__init__(session, data)
        self._openid = str(data.get("openid") or "")

    def _enc(self, text: str) -> str:
        return rsa_encrypt_b64(UNICOM_MINI_PUBKEY, text)

    async def _mini_post(self, url: str, payload: dict) -> dict[str, Any]:
        status, body = await self._request(
            "POST", url, json_body=payload, headers=MINI_HEADERS_JSON
        )
        try:
            result = json.loads(body)
        except ValueError as err:
            raise CarrierError(f"小程序接口响应异常: {body[:120]}") from err
        if status != 200:
            raise CarrierError(f"小程序接口 HTTP {status}")
        return result

    async def _async_microhall_cookies(self, ticket: str) -> dict[str, str]:
        cookies: dict[str, str] = {}
        url: str | None = UNICOM_MINI_SERVICE_ENTRANCE
        params: dict[str, str] | None = {
            "ticket": ticket,
            "servicecode": "YH10005",
            "ticketChannel": "XCXYLCXYY",
        }
        for _ in range(4):
            if not url:
                break
            try:
                async with self._session.get(
                    url,
                    params=params,
                    headers=MINI_HEADERS_FORM,
                    timeout=aiohttp.ClientTimeout(total=30),
                    allow_redirects=False,
                ) as resp:
                    for key, morsel in resp.cookies.items():
                        cookies[key] = morsel.value
                    location = resp.headers.get("Location")
                    await resp.read()
                    if resp.status in (301, 302, 303, 307, 308) and location:
                        url, params = location, None
                        continue
                    break
            except aiohttp.ClientError as err:
                _LOGGER.debug("微厅会话获取失败: %s", err)
                break
        return cookies

    async def _async_mxx_flow(self, ticket: str, cookie_header: str) -> dict[str, Any]:
        form = {
            "duanlianjieabc": "", "channelCode": "", "serviceType": "", "saleChannel": "",
            "externalSources": "", "contactCode": "", "ticket": ticket, "ticketPhone": "wx",
            "ticketChannel": "XCXYLCXYY", "language": "chinese",
        }
        headers = dict(MINI_HEADERS_FORM)
        if cookie_header:
            headers["Cookie"] = cookie_header
        status, body = await self._request(
            "POST", UNICOM_MINI_FLOW_URL, form=form, headers=headers
        )
        return json.loads(body)

    async def async_fetch(self) -> dict[str, Any]:
        import urllib.parse

        data = empty_data("unicom", self.phone)
        token_result = await self._mini_post(
            UNICOM_MINI_GET_TOKEN,
            {"openid": self._enc(self._openid), "channel": "wxmini"},
        )
        if token_result.get("code") != "0000":
            raise CarrierAuthError("unicom_openid_invalid")
        token = urllib.parse.unquote(str(token_result.get("data") or ""))
        blob = self._enc(token + self._openid)

        overview_raw = await self._mini_post(
            UNICOM_MINI_OVERVIEW, {"openid": blob, "channel": "wxmini"}
        )
        if overview_raw.get("code") != "0000":
            raise CarrierAuthError("unicom_openid_invalid")
        overview = overview_raw.get("data") or {}
        fee_res = overview.get("feeResource") or {}
        flow_res = overview.get("flowResource") or {}
        voice_res = overview.get("voiceResource") or {}
        data["balance"] = to_float(fee_res.get("feePersent"))
        data["extra"]["data_remaining"] = to_float(flow_res.get("flowPersent"))
        data["extra"]["voice_remaining"] = to_float(voice_res.get("voicePersent"))

        try:
            goods = await self._mini_post(
                UNICOM_MINI_GOODS, {"openid": blob, "channel": "wxmini"}
            )
            rows = (goods.get("data") or {}).get("res") or []
            if rows and isinstance(rows[0], dict) and rows[0].get("mainNumber"):
                data["phone"] = rows[0]["mainNumber"]
        except (CarrierError, TypeError, ValueError, IndexError) as err:
            _LOGGER.debug("queryGoodsList 失败（忽略）: %s", err)

        try:
            bc = await self._mini_post(
                UNICOM_MINI_BALANCE_BROADCAST, {"openid": blob, "channel": "wxmini"}
            )
            rows = bc.get("data") or []
            if rows and isinstance(rows[0], dict):
                data["month_cost"] = to_float(rows[0].get("REAL_FEE_CUST"))
                if data["balance"] is None:
                    data["balance"] = to_float(rows[0].get("CANUSE_FEE_CUST"))
        except (CarrierError, TypeError, ValueError, IndexError) as err:
            _LOGGER.debug("余额播报失败（忽略）: %s", err)

        # 微厅余量明细（失败不影响基础数据）
        try:
            t = await self._mini_post(
                UNICOM_MINI_GET_TICKET, {"openId": blob, "channel": "wxmini"}
            )
            if t.get("code") == "0000":
                ticket = str(t.get("data") or "")
                cookies = await self._async_microhall_cookies(ticket)
                if cookies.get("microHallUser"):
                    header = "; ".join(f"{k}={v}" for k, v in cookies.items())
                    detail = await self._async_mxx_flow(ticket, header)
                    parsed = _parse_flow_detail(detail)
                    data["plan_name"] = parsed.get("plan_name") or data["plan_name"]
                    for key in ("flow_general", "voice", "sms"):
                        if parsed.get(key):
                            data[key] = parsed[key]
                    sums = parsed.get("flow_sums") or {}
                    if sums.get("定向流量") and not data["flow_directed"]:
                        data["flow_directed"] = sums["定向流量"]
                    elif sums.get("通用流量") and not data["flow_general"]:
                        data["flow_general"] = sums["通用流量"]
        except (CarrierError, ValueError, TypeError) as err:
            _LOGGER.info("微厅余量明细失败（不影响基础数据）: %s", err)
        return finish(data)


class UnicomCookieClient(CarrierClient):
    """联通客户端：网页 Cookie 模式（新版网厅扫码/短信登录后导出 Cookie）。

    实测（2026-10-31，真实账号）：
    - 查询接口 m.client.10010.com/servicequerybusiness/* 需 version=WT（网页票据渠道）
    - Cookie 来自 www.10010.com 登录会话即可，无需 App token
    - 会话失效返回 999998/999999/1001
    """

    carrier = "unicom"
    WT_UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
             "AppleWebKit/605.1.15 Mobile/15E148")
    WT_REFERER = "https://imgxx.client.10010.com/yuliangchaxunsfwt/index.html"

    def __init__(self, session, data: dict[str, Any]) -> None:
        super().__init__(session, data)
        self._cookie = str(data.get("cookies") or "")

    def _wt_form(self) -> dict[str, str]:
        return {
            "duanlianjieabc": "", "channelCode": "", "serviceType": "",
            "saleChannel": "", "externalSources": "", "contactCode": "",
            "ticket": "", "ticketPhone": "", "ticketChannel": "", "version": "WT",
        }

    @staticmethod
    def _wt_cookie_updates(
        url: str, response_cookies: dict[str, Morsel[str]],
    ) -> dict[str, str]:
        """Accept only live response cookies scoped to both HTTPS WT queries."""
        source = urllib.parse.urlsplit(url)
        host = "m.client.10010.com"
        if source.scheme != "https" or source.netloc != host:
            return {}
        paths = tuple(urllib.parse.urlsplit(endpoint).path for endpoint in (
            UNICOM_PACKAGE_URL, UNICOM_BALANCE_URL,
        ))
        if source.path not in paths:
            return {}
        updates: dict[str, str] = {}
        for name, cookie in response_cookies.items():
            domain = cookie["domain"].lower().lstrip(".")
            path = cookie["path"] or source.path.rpartition("/")[0] or "/"
            if domain not in ("", host) or not path.startswith("/"):
                continue
            prefix = path if path.endswith("/") else f"{path}/"
            if not all(target == path or target.startswith(prefix) for target in paths):
                continue
            if not cookie.value or any(char in cookie.coded_value for char in ";\r\n"):
                continue
            try:
                if cookie["max-age"] and int(cookie["max-age"]) <= 0:
                    continue
                if cookie["expires"]:
                    expires = parsedate_to_datetime(cookie["expires"])
                    if expires.replace(tzinfo=expires.tzinfo or UTC) <= datetime.now(UTC):
                        continue
            except (TypeError, ValueError, OverflowError):
                continue
            updates[name] = cookie.coded_value
        return updates

    def _merge_wt_cookie_updates(self, updates: dict[str, str]) -> str:
        """Build a candidate header using only existing, unambiguous cookie names."""
        if not updates:
            return self._cookie
        parts = [part.strip().partition("=") for part in self._cookie.split(";")]
        names = [name for name, separator, _ in parts if separator]
        replacements = {
            name: value for name, value in updates.items() if names.count(name) == 1
        }
        if not any(name in replacements and replacements[name] != value for name, _, value in parts):
            return self._cookie
        return "; ".join(
            f"{name}{separator}{replacements.get(name, value)}"
            for name, separator, value in parts if name
        )

    def export_credentials(self) -> dict[str, Any]:
        """Export the WT session used by this account's next poll."""
        return {"cookies": self._cookie}

    async def _query_wt(
        self, url: str, cookie: str, updates: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        response_cookies: dict[str, Morsel[str]] = {}
        status, body = await self._request(
            "POST", url, form=self._wt_form(),
            headers={
                "User-Agent": self.WT_UA,
                "Referer": self.WT_REFERER,
                "Cookie": cookie,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            response_cookies=response_cookies,
        )
        if status in (401, 403):
            raise CarrierAuthError("unicom_session_expired")
        if status == 429:
            raise CarrierError("联通查询暂时受限（HTTP 429）", "rate_limit:http_429")
        if not 200 <= status < 300:
            raise CarrierError(f"联通查询失败（HTTP {status}）", f"http_status:{status}")
        if (body or "").strip() in ("999998", "999999"):
            raise CarrierAuthError("unicom_session_expired")
        try:
            payload = json.loads(body)
        except ValueError as err:
            raise CarrierError(f"联通查询响应异常: {body[:120]}") from err
        if not isinstance(payload, dict):
            return {}
        if str(payload.get("code") or "") in ("999998", "999999", "1001"):
            raise CarrierAuthError("unicom_session_expired")
        response_phone = str(payload.get("desmobile") or "")
        if re.fullmatch(r"[0-9]{11}", response_phone) and self.phone and response_phone != self.phone:
            raise CarrierAuthError("unicom_session_mismatch")
        if updates is not None:
            updates.update(self._wt_cookie_updates(url, response_cookies))
        return payload

    async def async_fetch(self) -> dict[str, Any]:
        data = empty_data("unicom", self.phone)
        if not self._cookie:
            raise CarrierAuthError("unicom_session_expired")

        cookie_updates: dict[str, str] = {}
        package = await self._query_wt(UNICOM_PACKAGE_URL, self._cookie, cookie_updates)
        usage = _parse_ocs_usage(package)
        for key, value in usage.items():
            if value:
                data[key] = value
        if package.get("packageName"):
            data["plan_name"] = package.get("packageName")
        if package.get("flowExceed") is not None:
            data["extra"]["flow_exceed"] = package.get("flowExceed")
        # 语音/短信（WT 渠道汇总字段；0 也是真实数据——王卡无语音权益）
        voice_sum = to_float(package.get("voiceSumresource")) or 0.0
        voice_used = to_float(package.get("voiceHeadUsed")) or 0.0
        if package.get("voiceSumresource") is not None:
            data["voice"] = usage_block(voice_used, voice_sum,
                                        round(voice_sum - voice_used, 1))
        sms_sum = to_float(package.get("canUseSmsAll")) or to_float(
            package.get("smsSumresource"))
        sms_used = to_float(package.get("smsHeadUsed")) or 0.0
        if sms_sum is not None:
            data["sms"] = usage_block(sms_used, sms_sum, round(sms_sum - sms_used, 1))
        if package.get("leftMonth") is not None:
            data["extra"]["left_month"] = package.get("leftMonth")
        # 顶层汇总（网页版提供，单位随 canuseFlowAllUnit）
        if package.get("canUseFlowAll") is not None:
            data["extra"]["flow_all"] = package.get("canUseFlowAll")
            data["extra"]["flow_all_unit"] = package.get("canuseFlowAllUnit")
        if package.get("canUseSmsAll") is not None:
            data["extra"]["sms_all"] = package.get("canUseSmsAll")

        if not any(data[key] is not None for key in ("plan_name", "flow_general", "voice")):
            cookie_updates.clear()
        candidate_cookie = self._merge_wt_cookie_updates(cookie_updates)
        balance_error: CarrierError | None = None
        balance_valid = False
        try:
            balance = await self._query_wt(UNICOM_BALANCE_URL, candidate_cookie)
            if balance:
                data["balance"] = to_float(balance.get("canusefeecustNew"))
                if data["balance"] is None:
                    data["balance"] = to_float(balance.get("canusefeecust"))
                data["month_cost"] = to_float(balance.get("totalrealfee"))
                if data["month_cost"] is None:
                    data["month_cost"] = to_float(balance.get("realfeecustnew"))
                for src_key, dst in (
                    ("curntbalancecust", "balance_current"),
                    ("allbowefeecust", "owed"),
                    ("canuselimitcust", "credit_limit"),
                    ("directionalPsntFeeTotal", "directional_fee"),
                ):
                    val = to_float(balance.get(src_key))
                    if val is not None:
                        data["extra"][dst] = val
                owed_amt = to_float(balance.get("allbowefeecust"))
                if owed_amt is not None and owed_amt > 0:
                    data["owe_fee"] = owed_amt
                limit = to_float(balance.get("canuselimitcust"))
                if limit is not None:
                    data["credit_limit"] = limit
                balance_valid = data["balance"] is not None or data["month_cost"] is not None
        except CarrierError as err:
            balance_error = err
            _LOGGER.debug("联通余额查询失败: %s", err)

        # 总量兜底：通用 + 定向
        if data["flow_total"] is None:
            gen, dire = data["flow_general"], data["flow_directed"]
            if gen or dire:
                data["flow_total"] = usage_block(
                    round((gen or {}).get("used", 0) + (dire or {}).get("used", 0), 2),
                    round((gen or {}).get("total", 0) + (dire or {}).get("total", 0), 2),
                    round((gen or {}).get("remain", 0) + (dire or {}).get("remain", 0), 2),
                )
        data["real_name"] = "已实名"  # 网页登录账户必然已实名
        data["account_status"] = "正常在网"
        if (
            data["balance"] is None
            and data["flow_general"] is None
            and data["voice"] is None
        ):
            if balance_error is not None:
                raise balance_error
            raise ParseAnomalyError("联通查询未返回可用的账户数据")
        if balance_valid:
            self._cookie = candidate_cookie
        return finish(data)
