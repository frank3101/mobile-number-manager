"""China Mobile App credential client for the 12.5.x gateway.

Ported from the MIT-licensed https://github.com/margrop/ha-china-mobile
(which in turn ports MaYIHEI/paperclip).  A captured autoLogin request body is
replayed to obtain a fresh JSESSIONID; balance queries then use the existing
business gateway and its original AES keys.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import random
import re
import ssl
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import aiohttp
import certifi

from .crypto import aes_cbc_decrypt, aes_cbc_encrypt
from .mobile import AuthExpired, Maintenance, NetworkError, ProtocolDrift, RateLimited

HOST_LOGIN = "client.app.coc.10086.cn"
HOST_BIZ = "clientaccess.10086.cn"
PATH_AUTOLOGIN = "/biz-orange/LN/uamrandcodelogin/autoLogin"
PATHS = {
    "points": "/biz-orange/BN/scoreQueryService/getScoreQuery",
    "fee": "/biz-orange/BN/payFeesQuery/getPayFeesQueryInfo",
    "flow": "/biz-orange/BH/newPlanRemainQry/getNewPlanRemainQry",
    "user": "/biz-orange/BN/userInformationService/getUserInformation",
}
USER_AGENT = "ChinaMobile/12.5.5 (iPhone; iOS 26.1; Scale/3.00)"
SALT = "Leadeon/SecurityOrganization"
# 真 autoLogin envelope 里一定带的登录参数；仅有 tel 的 JSON 视为残缺。
IDENTITY_FIELDS = ("reqBody", "xk", "cv", "appVersion", "app_version", "deviceId")

LOGIN_REQ_KEY = b"tVkdaRWRY0ZkV1Vr"
LOGIN_RESP_KEY = b"RYV0hCV1lV25KYVJ"
LOGIN_IV = b"VjFSQ1ZtVkQxRTlQ"
BIZ_REQ_KEY = b"bAIgvwAuA4tbDr9d"
BIZ_RESP_KEY = b"GS7VelkJl5IT1uwQ"
BIZ_IV = b"9791027341711819"
TOKEN_KEY = b"bAIgvwAuA4tbDr9d"
TOKEN_IV = b"9791027341711819"
OK = "000000"
SESSION_EXPIRED = "410000"
LOGIN_RATE_LIMITED = {"233031"}
# 214100：请求疑似存在风险，请完成验证（连续多次 autoLogin 后的风控挑战）。
LOGIN_RISK_CHALLENGE = {"214100"}
RISK_COOLDOWN_SECONDS = 21600  # 6 小时
LOGIN_TEMPORARY_HINTS = re.compile("频繁|繁忙|稍后|超时|限制|风控")

_login_lock = asyncio.Lock()
_last_login = 0.0


def _ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=certifi.where())
    # OP_LEGACY_SERVER_CONNECT 是 Python 3.12+ 才暴露的常量（OpenSSL 值为 0x4）。
    # 镜像基于 Python 3.11，此属性缺失，直接访问会 AttributeError。
    context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return context


SSL_CONTEXT = _ssl_context()


def _connect_stage_error(exc: Exception) -> bool:
    """失败发生在建连/握手阶段时，请求从未到达运营商业务层。

    这类错误（DNS 解析失败、TCP 拒绝、TLS 握手被拒）可以安全重试，不会多消耗
    一次 autoLogin 配额；而读写超时可能已被服务端处理，不能盲目重放。
    """
    if isinstance(exc, ssl.SSLError):
        return True
    return isinstance(exc, (aiohttp.ClientConnectorError, aiohttp.ClientConnectionError)) \
        and not isinstance(exc, (aiohttp.ServerTimeoutError, aiohttp.ServerDisconnectedError))


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def _decrypt(text: str, key: bytes, iv: bytes) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9+/]", "", text)
    raw = base64.b64decode(cleaned + "=" * (-len(cleaned) % 4))
    return aes_cbc_decrypt(key, iv, raw)


def _encrypt(plain: str, key: bytes, iv: bytes) -> str:
    return base64.b64encode(aes_cbc_encrypt(key, iv, plain)).decode()


PHONE_FIELDS = ("tel", "phone", "phoneNum", "phonenum", "mobile", "msisdn",
                "loginName", "userName", "account", "userAccount")
_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")


def _normalize_phone(value: Any) -> str:
    """把 158****8722 / +8615828138722 / 0086 158... 之类统一成 11 位号码。"""
    digits = re.sub(r"\D", "", str(value if value is not None else ""))
    if digits.startswith("0086"):
        digits = digits[4:]
    if digits.startswith("86") and len(digits) == 13:
        digits = digits[2:]
    return digits if re.fullmatch(r"1[3-9]\d{9}", digits) else ""


def _phone_in_envelope(envelope: dict[str, Any], depth: int = 0) -> str:
    """在 envelope 及其一层子对象里找真实手机号，找不到返回空串。"""
    for field in PHONE_FIELDS:
        phone = _normalize_phone(envelope.get(field))
        if phone:
            return phone
    if depth >= 2:
        return ""
    for value in envelope.values():
        if isinstance(value, dict):
            phone = _phone_in_envelope(value, depth + 1)
            if phone:
                return phone
    return ""


def _envelope_shape(envelope: dict[str, Any]) -> str:
    """脱敏结构摘要：只给字段名与号码长度/位数，用于定位新格式。"""
    keys = ",".join(str(k) for k in list(envelope)[:8])
    tel = envelope.get("tel")
    if tel is None:
        tel_shape = "no-tel"
    else:
        raw = str(tel)
        digits = re.sub(r"\D", "", raw)
        tel_shape = "tel=%d/%dd%s" % (
            len(raw), len(digits), "/plus" if raw.strip().startswith("+") else "")
    return "keys=[%s] %s" % (keys, tel_shape)


def parse_credential(text: str) -> tuple[str, str]:
    """Accept the captured base64 autoLogin body or its decrypted JSON."""
    text = (text or "").strip()
    if not text:
        raise AuthExpired("autoLogin 请求体为空")
    if not text.startswith("{"):
        try:
            text = _decrypt(text, LOGIN_REQ_KEY, LOGIN_IV).strip()
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthExpired("不是有效的 autoLogin 请求体") from exc
    try:
        envelope = json.loads(text)
    except ValueError as exc:
        raise AuthExpired("autoLogin 请求体不是有效 JSON") from exc
    if not isinstance(envelope, dict):
        raise AuthExpired("autoLogin 请求体不是有效 JSON 对象")
    # 新版 App 的号码字段不一定是顶层 tel，也可能带 +86/空格，或放在 reqBody 里，
    # 因此逐个候选字段归一化后再判断。占位号（99999999999）仍会被挡掉。
    tel = _phone_in_envelope(envelope)
    if not tel:
        raise AuthExpired(
            "这条请求还没有真实手机号（App 预登录占位），请完成登录后重新打开 App 再抓 "
            "[%s]" % _envelope_shape(envelope))
    # 只有手机号的残缺 JSON 不是可用凭证，导入会把已有可用凭证覆盖坏。
    if not any(k in envelope for k in IDENTITY_FIELDS):
        raise AuthExpired("登录请求体不完整（缺少登录参数），请抓完整的 autoLogin 请求")
    return text, tel


def phone_of(envelope: str) -> str:
    try:
        parsed = json.loads(envelope)
    except ValueError:
        return ""
    if not isinstance(parsed, dict):
        return ""
    return _phone_in_envelope(parsed) or str(parsed.get("tel") or "")


def biz_envelope(envelope: str) -> str:
    login = json.loads(envelope)
    return json.dumps(
        {**login, "reqBody": {"cellNum": login["tel"]}},
        ensure_ascii=False, separators=(",", ":"),
    )


def signed_headers(host: str, path: str, envelope: str, sid: str, qen: str,
                   now: str | None = None,
                   nonce: str | None = None) -> dict[str, str]:
    now = now or str(int(time.time() * 1000))
    nonce = nonce or "".join(random.choice("0123456789") for _ in range(8))
    xk = json.loads(envelope).get("xk") or ""
    token = _encrypt(f"{xk}_{path}_{now}_{nonce}", TOKEN_KEY, TOKEN_IV)
    return {
        "Content-Type": "application/Json",
        "User-Agent": USER_AGENT,
        "x-qen": qen,
        "x-time": now,
        "x-nonce": nonce,
        "xs": _md5(f"https://{host}{path}_{envelope}_{SALT}"),
        "x-token": token,
        "x-sign": _md5(f"{token}_{now}_{nonce}_{sid}"),
    }


def session_cookie(set_cookies: list[str]) -> str:
    raw = "; ".join(set_cookies)
    found = []
    for name in ("JSESSIONID", "UID", "ticketID"):
        match = re.search(name + r"=([^;,\s]+)", raw)
        if match:
            found.append(f"{name}={match.group(1)}")
    return "; ".join(found)


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_flow(body: dict | None) -> dict:
    try:
        rows = body["newPlanRemainQryRes"]["planRemianFlowListRes"]["planRemianFlowRes"] or []
    except (KeyError, TypeError):
        rows = []
    items = []
    for row in rows:
        total = _number(row.get("flowSumNum")) or 0.0
        used = _number(row.get("flowUsdNum")) or 0.0
        items.append({
            "type": row.get("flowtype"), "total_mb": total,
            "used_mb": used, "remain_mb": max(0.0, total - used),
        })
    main = items[0] if items else None
    return {
        "items": items,
        "total_mb": main["total_mb"] if main else None,
        "used_mb": main["used_mb"] if main else None,
        "remain_mb": main["remain_mb"] if main else None,
    }


def _iso_time(value: Any) -> str:
    if not value:
        return datetime.now(timezone(timedelta(hours=8))).isoformat()
    try:
        parsed = datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S")
        return parsed.replace(tzinfo=timezone(timedelta(hours=8))).isoformat()
    except ValueError:
        return str(value)


def _decode(text: str, key: bytes, iv: bytes) -> dict:
    try:
        return json.loads(_decrypt(text or "{}", key, iv) or "{}")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ProtocolDrift("响应解密失败，运营商协议可能已更新") from exc


class CmccAppClient:
    # 握手阶段的偶发拒绝（SSLV3_ALERT_HANDSHAKE_FAILURE）不代表登录失败，
    # 允许在「请求未到达业务层」的前提下重连，最多 5 次。
    login_attempts = 5

    def __init__(self, credential: str, proxy: str = "", timeout: int = 25,
                 session: str = "") -> None:
        self.envelope, self.phone = parse_credential(credential)
        self.proxy = proxy
        self.timeout = timeout
        self._biz = biz_envelope(self.envelope)
        # 缓存的 JSESSIONID（来自上一次 autoLogin / 业务查询返回的 Set-Cookie）。
        # 复用它可避免每次查询都重新 autoLogin，降低触发 214100/233031 风控的概率。
        self.cookie = (session or "").strip()

    async def _post(self, session: aiohttp.ClientSession, host: str, path: str,
                    headers: dict[str, str], body: str,
                    attempts: int = 1, connect_retry_only: bool = False,
                    ) -> tuple[str, list[str]]:
        """Retry transient transport failures, but never blindly replay login.

        The carrier gateway occasionally rejects TLS negotiation even though the
        same credential works minutes later. Business queries are safe to retry;
        autoLogin is only replayed when the failure happened before the request
        reached the carrier (DNS / TCP / TLS handshake), so a retry can never
        consume an extra login attempt and trigger 233031 risk control.
        """
        last_error: Exception | None = None
        for attempt in range(attempts):
            try:
                async with session.post(
                    f"https://{host}{path}", headers=headers, data=body,
                    proxy=self.proxy or None,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    return await resp.text(), resp.headers.getall("Set-Cookie", [])
            except (aiohttp.ClientError, TimeoutError, ssl.SSLError) as exc:
                last_error = exc
                if connect_retry_only and not _connect_stage_error(exc):
                    break
                if attempt + 1 < attempts:
                    # Close the pooled connection so the retry performs a fresh
                    # TCP/TLS handshake instead of reusing a broken connection.
                    await asyncio.sleep(random.uniform(0.8, 1.8) * (attempt + 1))
        raise NetworkError(f"{host} 请求失败: {last_error}") from last_error

    async def _refresh(self, session: aiohttp.ClientSession) -> str:
        global _last_login
        async with _login_lock:
            wait = _last_login + 2.0 - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                headers = signed_headers(
                    HOST_LOGIN, PATH_AUTOLOGIN, self.envelope, "null", "14")
                text, cookies = await self._post(
                    session, HOST_LOGIN, PATH_AUTOLOGIN, headers,
                    _encrypt(self.envelope, LOGIN_REQ_KEY, LOGIN_IV),
                    attempts=self.login_attempts, connect_retry_only=True,
                )
            finally:
                _last_login = time.monotonic()
        out = _decode(text, LOGIN_RESP_KEY, LOGIN_IV)
        code, desc = out.get("retCode"), out.get("retDesc") or ""
        if code != OK:
            message = f"autoLogin {code} {desc}".strip()
            if code in LOGIN_RATE_LIMITED:
                # 风控限流：凭据有效，冷却后可恢复，单独归类以便界面给出准确提示。
                raise RateLimited(message)
            if code in LOGIN_RISK_CHALLENGE:
                # 214100 需要人工验证/冷却，不能按“凭证失效”每小时重试，否则越试越久。
                raise RateLimited(message, cooldown_seconds=RISK_COOLDOWN_SECONDS)
            if LOGIN_TEMPORARY_HINTS.search(desc):
                raise Maintenance(message)
            raise AuthExpired(message)
        cookie = session_cookie(cookies)
        if not cookie:
            raise NetworkError("autoLogin 未返回会话 Cookie")
        self.cookie = cookie
        return cookie

    async def _query(self, session: aiohttp.ClientSession, key: str,
                     cookie: str) -> dict:
        path = PATHS[key]
        match = re.search(r"JSESSIONID=([^;]+)", cookie)
        sid = match.group(1) if match else ""
        headers = signed_headers(HOST_BIZ, path, self._biz, sid, "2")
        headers["Cookie"] = cookie
        text, _ = await self._post(
            session, HOST_BIZ, path, headers,
            _encrypt(self._biz, BIZ_REQ_KEY, BIZ_IV), attempts=3,
        )
        out = _decode(text, BIZ_RESP_KEY, BIZ_IV)
        code = out.get("retCode")
        if code == SESSION_EXPIRED:
            raise AuthExpired(f"{key}: 会话已失效")
        if code != OK:
            raise NetworkError(f"{key}: {code} {out.get('retDesc') or ''}".strip())
        return out.get("rspBody") or {}

    async def _fetch_all(self, session: aiohttp.ClientSession, cookie: str) -> dict[str, Any]:
        raw: dict[str, Any] = {}
        errors: dict[str, str] = {}
        for key in PATHS:
            try:
                raw[key] = await self._query(session, key, cookie)
            except AuthExpired:
                raise
            except (NetworkError, ProtocolDrift) as exc:
                raw[key], errors[key] = None, str(exc)
        if raw.get("fee") is None:
            raise NetworkError("；".join(errors.values()) or "话费查询失败")
        fee = raw.get("fee") or {}
        points = raw.get("points") or {}
        flow = parse_flow(raw.get("flow")) if raw.get("flow") else None
        snapshot: dict[str, Any] = {
            "balance": _number(fee.get("balance")),
            "month_cost": _number(fee.get("payAmount")),
            "plan_name": "",
            "points": _number(points.get("pointValue")),
            "owe_fee": None,
            "flow_general": None,
            "voice": None,
            "location": "",
            "star_level": "",
            "fetched_at": _iso_time(fee.get("oprTime")),
        }
        if flow and flow.get("remain_mb") is not None:
            snapshot["flow_general"] = {
                "remaining": round(flow["remain_mb"] / 1024, 3),
                "total": round(flow["total_mb"] / 1024, 3),
                "used": round(flow["used_mb"] / 1024, 3),
            }
        if errors:
            snapshot["partial_errors"] = errors
        return snapshot

    async def fetch(self) -> dict[str, Any]:
        async with aiohttp.ClientSession(
            cookie_jar=aiohttp.DummyCookieJar(),
            connector=aiohttp.TCPConnector(ssl=SSL_CONTEXT),
        ) as session:
            if self.cookie:
                try:
                    # 先用上次保存的会话直接查余额，不重新 autoLogin。
                    return await self._fetch_all(session, self.cookie)
                except AuthExpired:
                    self.cookie = ""
            self.cookie = await self._refresh(session)
            return await self._fetch_all(session, self.cookie)
