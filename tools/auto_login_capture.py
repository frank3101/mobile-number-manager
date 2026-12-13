"""Capture China Mobile autoLogin and China Unicom App login credentials.

Loaded by mitmweb through run-auto-capture.bat. Only successful login flows are
handled; credentials go to the loopback service and are never printed.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from typing import Any

from mitmproxy import ctx, http

LOGIN_HOST = "client.app.coc.10086.cn"
LOGIN_PATH = "/biz-orange/LN/uamrandcodelogin/autoLogin"
# 移动 App 不同版本/渠道会用不同域名（如 client.app.10086.cn），
# 因此按「*.10086.cn + 路径含 autologin」匹配，避免换个域名就抓不到。
MOBILE_HOST_SUFFIX = ".10086.cn"
LOGIN_PATH_HINTS = ("autologin",)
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
API_TOKEN = os.getenv("CAPTURE_API_TOKEN", "").strip()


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
    if response is None or response.status_code != 200 or not response.content:
        return None
    try:
        payload = json.loads(response.content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(payload, dict) or str(payload.get("code") or "") not in ("0", "0000"):
        return None
    token = str(payload.get("token_online") or "").strip()
    phone = str(payload.get("desmobile") or payload.get("phone") or "").strip()
    request_fields: dict[str, str] = {}
    content_type = request.headers.get("content-type", "")
    try:
        if "application/json" in content_type:
            body = json.loads(request.content.decode("utf-8"))
            if isinstance(body, dict):
                request_fields = {str(k): str(v) for k, v in body.items() if v is not None}
        else:
            request_fields = {
                k: (v[0] if v else "")
                for k, v in urllib.parse.parse_qs(
                    request.content.decode("utf-8"), keep_blank_values=True).items()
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

    def _import(self, carrier: str, credential: str, phone: str = "") -> None:
        key = carrier + ":" + phone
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
            self.imported[carrier + ":" + resolved_phone] = True
            masked = resolved_phone[:3] + "****" + resolved_phone[-4:] if len(resolved_phone) >= 7 else "unknown"
            ctx.log.info("%s App credential imported successfully for %s. Return to the dashboard."
                         % (carrier, masked))
        except urllib.error.HTTPError as err:
            ctx.log.warn("%s credential import failed: service returned HTTP %s"
                         % (carrier, err.code))
        except (urllib.error.URLError, TimeoutError, ValueError) as err:
            ctx.log.warn("%s credential import failed: %s" % (carrier, type(err).__name__))

    def response(self, flow: http.HTTPFlow) -> None:
        credential = extract_auto_login(
            flow.request.host, flow.request.path, flow.request.content)
        if credential is not None:
            if flow.response is not None and flow.response.status_code == 200:
                self._import("mobile", credential)
            else:
                status = flow.response.status_code if flow.response is not None else "no-response"
                ctx.log.warn("mobile autoLogin captured but status=%s, skipped" % status)
            return
        unicom = extract_unicom_login(flow)
        if unicom is not None:
            self._import("unicom", json.dumps(unicom, ensure_ascii=False), unicom["phone"])
            return
        # 诊断用：10086.cn 域下带 login 的请求但未识别成凭证，只记 host+path，不记内容。
        host = flow.request.host
        path = flow.request.path.split("?", 1)[0]
        if host.endswith(MOBILE_HOST_SUFFIX) and "login" in path.lower():
            key = host + path
            if key not in self._seen_login_paths:
                self._seen_login_paths.add(key)
                ctx.log.info("seen login request (not imported): %s%s" % (host, path))


addons = [AutoLoginImporter()]
