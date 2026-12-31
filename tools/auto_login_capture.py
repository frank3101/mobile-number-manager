"""Capture China Mobile autoLogin and China Unicom App login credentials.

Loaded by mitmweb through run-auto-capture.bat. Only successful login flows are
handled; credentials go to the loopback service and are never printed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from typing import Any
from uuid import uuid4

from mitmproxy import ctx, http

LOGIN_HOST = "client.app.coc.10086.cn"
LOGIN_PATH = "/biz-orange/LN/uamrandcodelogin/autoLogin"
# 移动 App 不同版本/渠道会用不同域名（如 client.app.10086.cn），
# 因此按「*.10086.cn + 路径含 autologin」匹配，避免换个域名就抓不到。
MOBILE_HOST_SUFFIX = ".10086.cn"
# 新版 App（12.6+）把登录从 autoLogin 换成了 LN 模块下的几个新接口：
#   uamstatelogin/login          账号+短信验证码登录
#   uamthreenetworklogin/login   三网（一键）登录
# 请求体仍是同一套加密 envelope，所以按路径片段放宽匹配。
LOGIN_PATH_HINTS = ("autologin", "uamstatelogin", "uamthreenetworklogin")
UNICOM_HOSTS = {
    "m.client.10010.com",
    "loginxhm.10010.com",
    "loginxx.10010.com",
}
UNICOM_LOGIN_PATHS = {
    "/mobileService/login.htm",
    "/mobileService/radomLogin.htm",
}
# Newer App versions re-send the long-lived token via onLine.htm on cold start.
UNICOM_ONLINE_PATHS = {
    "/mobileService/onLine.htm",
}
SERVICE_URL = os.getenv("CAPTURE_SERVICE_URL", "http://127.0.0.1:10086/api/credentials/import")
SERVICE_BASE = urllib.parse.urlsplit(SERVICE_URL)
RECENT_URL = urllib.parse.urlunsplit(
    (SERVICE_BASE.scheme, SERVICE_BASE.netloc, "/api/capture/recent", "", ""))
API_TOKEN = os.getenv("CAPTURE_API_TOKEN", "").strip()


def _body(message: Any) -> bytes | None:
    """取请求/响应正文，解压失败时退回原始字节。

    移动 App 的登录请求会声明 Content-Encoding: gzip，但实际 body 是明文
    JSON；mitmproxy 的 ``.content`` 会强制解压并抛
    ValueError('Decompression failed ...')，把整条登录请求吞掉。
    ``get_content(strict=False)`` 在失败时返回原始字节，正好可用。
    """
    getter = getattr(message, "get_content", None)
    if getter is not None:
        try:
            return getter(strict=False)
        except Exception:  # noqa: BLE001
            pass
    try:
        return message.content
    except Exception:  # noqa: BLE001 - 无 get_content 的对象（如测试替身）退回 raw
        return getattr(message, "raw_content", None)


_PHONE_RE = re.compile(r"(?<!\d)(?:0086|86|\+86|86[ \-])?[ +\-]*(1[3-9]\d{9})(?!\d)")
_PHONE_KEY_HINT = re.compile(r"tel|phone|mobile|msisdn|account|user|number", re.I)


def _digits_phone(value: Any) -> str:
    digits = re.sub(r"\D", "", str(value if value is not None else ""))
    if digits.startswith("0086"):
        digits = digits[4:]
    if digits.startswith("86") and len(digits) == 13:
        digits = digits[2:]
    return digits if re.fullmatch(r"1[3-9]\d{9}", digits) else ""


def _phone_in_json(raw: bytes | None, depth: int = 0) -> str:
    """只在含 tel/phone 等字段名的 JSON 值里取号码，避免误抓页面里的推销号。"""
    if not raw:
        return ""
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return ""

    def walk(node: Any, level: int) -> str:
        if level > 4:
            return ""
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, (str, int)) and _PHONE_KEY_HINT.search(str(key)):
                    phone = _digits_phone(value)
                    if phone:
                        return phone
            for value in node.values():
                phone = walk(value, level + 1)
                if phone:
                    return phone
        elif isinstance(node, list):
            for value in node[:6]:
                phone = walk(value, level + 1)
                if phone:
                    return phone
        return ""

    return walk(data, depth)


def _phone_in_bytes(raw: bytes | None) -> str:
    """请求体里号码可能带 +86/空格，纯文本扫一次即可。"""
    if not raw:
        return ""
    match = _PHONE_RE.search(raw.decode("utf-8", "ignore"))
    return match.group(1) if match else ""


def _body_shape(raw: bytes | None) -> str:
    """只输出字段名与号码「形状」，不含号码与凭证内容，用于定位格式变化。"""
    if not raw:
        return "empty"
    try:
        envelope = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return "not-json %dB" % len(raw)
    if not isinstance(envelope, dict):
        return "json-%s %dB" % (type(envelope).__name__, len(raw))
    keys = ",".join(list(envelope)[:8])
    tel = envelope.get("tel")
    if tel is None:
        shape = "no-tel"
    else:
        digits = re.sub(r"\D", "", str(tel))
        flags = "plus" if str(tel).strip().startswith("+") else "plain"
        shape = "tel=%d/%dd/%s" % (len(str(tel)), len(digits), flags)
    return "%s keys=[%s] %s" % (len(raw), keys, shape)


def _looks_like_mobile_login(host: str, path: str) -> bool:
    """移动 App 登录请求：10086.cn 域下、路径含 autologin。"""
    if not host.endswith(MOBILE_HOST_SUFFIX):
        return False
    low = path.split("?", 1)[0].lower()
    return any(hint in low for hint in LOGIN_PATH_HINTS)


def extract_auto_login(host: str, path: str, content: bytes | None) -> str | None:
    """Return the credential body only for a China Mobile App autoLogin request."""
    if not _looks_like_mobile_login(host, path):
        return None
    if not content:
        return None
    try:
        value = content.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    if len(value) < 100 or len(value) > 8000:
        return None
    return value


def extract_unicom_login(flow: http.HTTPFlow) -> dict[str, str] | None:
    """Extract token/app binding from a successful official App login/renewal."""
    request, response = flow.request, flow.response
    path = request.path.split("?", 1)[0]
    if request.host not in UNICOM_HOSTS or path not in UNICOM_LOGIN_PATHS | UNICOM_ONLINE_PATHS:
        return None
    if response is None or response.status_code != 200:
        return None
    raw = _body(response)
    if not raw:
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(payload, dict) or str(payload.get("code") or "") not in ("0", "0000"):
        return None
    token = str(payload.get("token_online") or "").strip()
    phone = str(payload.get("desmobile") or payload.get("phone") or "").strip()
    request_fields: dict[str, str] = {}
    content_type = request.headers.get("content-type", "")
    request_raw = _body(request) or b""
    try:
        if "application/json" in content_type:
            body = json.loads(request_raw.decode("utf-8"))
            if isinstance(body, dict):
                request_fields = {str(k): str(v) for k, v in body.items() if v is not None}
        else:
            request_fields = {
                k: (v[0] if v else "")
                for k, v in urllib.parse.parse_qs(
                    request_raw.decode("utf-8"), keep_blank_values=True).items()
            }
    except (UnicodeDecodeError, ValueError):
        pass
    if path in UNICOM_ONLINE_PATHS:
        token = token or str(request_fields.get("token_online") or "").strip()
    app_id = str(request_fields.get("appId") or request_fields.get("app_id") or "").strip()
    device_id = str(request_fields.get("deviceId") or request_fields.get("deviceCode") or "").strip()
    if not token or len(token) > 4096:
        return None
    cookies: dict[str, str] = {}
    for header in response.headers.get_all("set-cookie") or []:
        parsed: SimpleCookie = SimpleCookie()
        try:
            parsed.load(header)
        except Exception:
            continue
        for name, morsel in parsed.items():
            if name and morsel.value and not any(ch in morsel.coded_value for ch in ";\r\n"):
                cookies[name] = morsel.value
    # Newer onLine.htm responses encrypt `desmobile`; the c_mobile cookie
    # still carries the real MSISDN and is needed to identify the account.
    if not re.fullmatch(r"1\d{10}", phone):
        phone = str(cookies.get("c_mobile") or "").strip()
    if not re.fullmatch(r"1\d{10}", phone):
        return None
    return {"token_online": token, "phone": phone, "appId": app_id,
            "deviceId": device_id,
            "cookies": "; ".join(f"{k}={v}" for k, v in cookies.items())}


class AutoLoginImporter:
    def __init__(self) -> None:
        self.imported: set[str] = set()
        self._seen_login_paths: set[str] = set()
        self._seen_requests: set[str] = set()

    def _report(self, capture_id: str, host: str, path: str, size: int,
                carrier: str, credential: str = "", phone: str = "",
                imported: bool = False, note: str = "") -> None:
        """把这次捕获同步到面板的「最近捕获」，失败不影响抓包。"""
        payload = json.dumps({
            "id": capture_id, "host": host, "path": path, "size": size,
            "carrier": carrier, "phone": phone, "credential": credential,
            "imported": imported, "note": note,
        }).encode()
        headers = {"Content-Type": "application/json"}
        if API_TOKEN:
            headers["X-API-Token"] = API_TOKEN
        try:
            request = urllib.request.Request(
                RECENT_URL, data=payload, headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=5):
                pass
        except Exception:  # noqa: BLE001 - 面板不在线也不能拖慢抓包
            pass

    def _import(self, carrier: str, credential: str, phone: str = "",
                capture_id: str = "", meta: tuple[str, str, int] | None = None) -> None:
        # 号码未知时不能用 "移动:" 当去重键：否则第一条占位请求成功后，
        # 后续所有未知号码的登录都会被静默吞掉，界面上永远停在「待导入」。
        # 去重键带上凭证摘要：同一次登录重复回调只导入一次，但同一个号重新
        # 登录产生的新凭证（如自动重抓）仍能再次导入。
        digest = hashlib.sha1(credential.encode("utf-8", "replace")).hexdigest()[:12]
        key = carrier + ":" + (phone or f"cap:{capture_id or '?'}") + ":" + digest
        if key in self.imported:
            return
        payload = json.dumps({"carrier": carrier, "credential": credential,
                              "phone": phone, "channel": "app"}).encode()
        headers = {"Content-Type": "application/json"}
        if API_TOKEN:
            headers["X-API-Token"] = API_TOKEN
        request = urllib.request.Request(
            SERVICE_URL, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                result: Any = json.loads(response.read().decode("utf-8"))
            resolved_phone = str(result.get("phone") or phone)
            # imported 是 set：用 add 而不是下标赋值，否则成功导入后会抛
            # TypeError('set' object does not support item assignment) 把 addon 打断。
            self.imported.add(carrier + ":" + resolved_phone)
            self.imported.add(key)
            masked = resolved_phone[:3] + "****" + resolved_phone[-4:] if len(resolved_phone) >= 7 else "unknown"
            ctx.log.info("%s App credential imported successfully for %s. Return to the dashboard."
                         % (carrier, masked))
            if capture_id:
                host, path, size = meta or ("", "", 0)
                self._report(capture_id, host, path, size, carrier,
                             phone=resolved_phone, imported=True)
        except urllib.error.HTTPError as err:
            try:
                detail = err.read().decode("utf-8", "replace")[:240]
            except Exception:  # noqa: BLE001
                detail = ""
            ctx.log.warn("%s credential import failed: service returned HTTP %s %s"
                         % (carrier, err.code, detail))
            if capture_id:
                self._report(capture_id, "", "", 0, carrier, note=detail or f"HTTP {err.code}")
        except (urllib.error.URLError, TimeoutError, ValueError) as err:
            ctx.log.warn("%s credential import failed: %s" % (carrier, type(err).__name__))
            if capture_id:
                self._report(capture_id, "", "", 0, carrier, note=type(err).__name__)

    def response(self, flow: http.HTTPFlow) -> None:
        try:
            self._handle(flow)
        except Exception as err:  # noqa: BLE001 - 一个请求解析失败不能拖垮整个抓包
            ctx.log.warn("capture hook error: %s: %s" % (type(err).__name__, err))

    def _handle(self, flow: http.HTTPFlow) -> None:
        host = flow.request.host
        path = flow.request.path.split("?", 1)[0]
        is_mobile = host.endswith(MOBILE_HOST_SUFFIX)
        is_login_path = is_mobile and "login" in path.lower()
        # 诊断用：把 10086.cn 域下见到的请求（方法+host+路径，不含内容）记下来，
        # 便于判断 App 到底走的是哪个登录接口。
        if is_mobile:
            seen_key = "%s %s%s" % (flow.request.method, host, path)
            if seen_key not in self._seen_requests and len(self._seen_requests) < 200:
                self._seen_requests.add(seen_key)
                ctx.log.info("10086 request: %s" % seen_key)
        # 先记登录路径再解析：即使后面解析失败，也能定位到真实接口和正文大小。
        if is_login_path:
            key = host + path
            if key not in self._seen_login_paths:
                self._seen_login_paths.add(key)
                probe = _body(flow.request) or b""
                ctx.log.info(
                    "seen login request: %s%s body=%dB encoding=%s status=%s shape=%s"
                    % (host, path, len(probe),
                       flow.request.headers.get("content-encoding", "-"),
                       flow.response.status_code if flow.response is not None else "-",
                       _body_shape(probe)))

        credential = extract_auto_login(host, flow.request.path, _body(flow.request))
        if credential is not None:
            capture_id = uuid4().hex[:8]
            ok = flow.response is not None and flow.response.status_code == 200
            # 新接口的请求体不一定带真实号码，从登录响应里兜底取一次。
            phone = (_phone_in_bytes(_body(flow.request))
                     or _phone_in_json(_body(flow.response)))
            self._report(capture_id, host, path, len(credential.encode("utf-8")),
                         "mobile", credential=credential, phone=phone,
                         note="" if ok else "登录响应异常")
            if ok:
                self._import("mobile", credential, phone, capture_id=capture_id,
                             meta=(host, path, len(credential.encode("utf-8"))))
            else:
                status = flow.response.status_code if flow.response is not None else "no-response"
                ctx.log.warn("mobile autoLogin captured but status=%s, skipped" % status)
            return
        unicom = extract_unicom_login(flow)
        if unicom is not None:
            raw = json.dumps(unicom, ensure_ascii=False)
            capture_id = uuid4().hex[:8]
            self._report(capture_id, host, path, len(raw.encode("utf-8")),
                         "unicom", credential=raw, phone=unicom["phone"])
            self._import("unicom", raw, unicom["phone"], capture_id=capture_id,
                         meta=(host, path, len(raw.encode("utf-8"))))
            return
        # 登录路径但没被认成凭证：已在上面记过一条带 body 长度的诊断，这里不再重复。


addons = [AutoLoginImporter()]
