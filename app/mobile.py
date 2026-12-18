"""wx.10086.cn balance client.

Implements the two-layer session model documented by cn-carrier-monitor:
`uuid` (72h refresh token) + `d.sid` (30min access token). Any authenticated
GET re-signs `d.sid`; the new value arrives via Set-Cookie and must be merged
back into the cookie string before the business endpoints are called.

Protocol constants and endpoint paths come from the MIT-licensed
yahooor/cn-carrier-monitor repository (docs/协议基线.md, docs/会话生命周期语义表.md).
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import random
import re
import time
from typing import Any

from curl_cffi import requests as cffi

from .crypto import (
    FP_HEADER_NAME,
    LRSBHBG8_VALUE,
    UA,
    WX_AES_IV,
    WX_AES_KEY,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    decrypt_payload,
    gen_fingerprint,
)

PORTAL_URL = "https://wx.10086.cn/"
BASE = "https://wx.10086.cn/website"
NEWHOME_URL = f"{BASE}/spa/main/newHome"
FEE_URL = f"{BASE}/fareBalance"
PLAN_URL = f"{BASE}/serviceMargin/getMainPlan"
MARGIN_URL = f"{BASE}/uniApi/getNewMarginInfo"
MARGIN_QUERY_URL = f"{BASE}/uniApi/getMarginQueryInfo"
SCORE_URL = f"{BASE}/score/news"
REFERER = f"{BASE}/spa/main/index.html"

MAINTENANCE_MARKS = (
    "升级公告", "系统升级", "升级期间", "系统优化升级", "维护", "暂无法提供服务",
)
LOGIN_MARKS = ("请登录", "未登录", "login.htm", "notLogin", "会话已失效")


class AuthExpired(Exception):
    """uuid/d.sid no longer accepted; needs a fresh browser cookie."""


class Maintenance(Exception):
    """Carrier-wide upgrade notice; credentials are still valid."""


class RateLimited(Exception):
    """Login rejected by carrier risk control (e.g. autoLogin 233031 / 214100).

    凭据本身有效，只是短时间内的登录/查询次数触发了风控，需要静默冷却后重试。
    与 Maintenance 区分：不必去探测维护公告，也不该触发掉线预警。
    """

    def __init__(self, message: str = "", cooldown_seconds: int = 0) -> None:
        super().__init__(message)
        self.cooldown_seconds = cooldown_seconds


class NetworkError(Exception):
    """Transport failure or unexpected HTTP status."""


class ProtocolDrift(Exception):
    """Response structure changed; parsing must be updated."""


def plain_text(body: str) -> str:
    text = re.sub(r"<script.*?</script>", " ", body, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text))).strip()


def classify(status: int, body: str) -> None:
    """Raise the right exception, or return when the response is usable."""
    text = plain_text(body)
    if any(mark in text or mark in body for mark in MAINTENANCE_MARKS):
        raise Maintenance("运营商系统升级维护中")
    if status in (401, 403) or 300 <= status < 400:
        raise AuthExpired("会话已失效（HTTP 登录跳转）")
    if any(mark in text for mark in LOGIN_MARKS):
        raise AuthExpired("会话已失效（页面提示登录）")
    if status in (404, 410):
        raise ProtocolDrift(f"端点已下线或迁移（HTTP {status}）")
    if status != 200:
        raise NetworkError(f"HTTP {status}")


def probe_maintenance(proxy: str = "", timeout: int = 25) -> dict[str, Any]:
    """Cookie-free public check: detect the carrier's upgrade notice page.

    A clean result only means the public page is reachable. Business endpoints
    can still be down, so this is a pre-flight hint, not a health guarantee.
    """
    proxies = {"http": proxy, "https": proxy} if proxy else None
    try:
        response = cffi.get(
            PORTAL_URL,
            headers={"User-Agent": UA, "Accept": "text/html,*/*"},
            impersonate="chrome",
            timeout=timeout,
            proxies=proxies,
        )
    except Exception as err:  # noqa: BLE001
        return {"maintenance": False, "reachable": False,
                "title": "", "message": f"无法连接：{type(err).__name__}"}
    text = response.text
    title_match = re.search(r"<title>(.*?)</title>", text, re.S | re.I)
    title = title_match.group(1).strip() if title_match else ""
    plain = plain_text(text)
    if response.status_code != 200:
        return {"maintenance": False, "reachable": False, "title": title,
                "message": f"站点返回 HTTP {response.status_code}"}
    if any(m in plain or m in title or m in text for m in MAINTENANCE_MARKS):
        return {"maintenance": True, "reachable": True, "title": title,
                "message": "移动网页网厅长期挂出升级公告，已基本不可用；请改用中国移动 App 原生通道"}
    return {"maintenance": False, "reachable": True, "title": title,
            "message": "未发现维护公告；是否可查询需导入 Cookie 后实测"}


def to_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def usage_block(used: Any, total: Any, remain: Any) -> dict[str, Any] | None:
    if used is None and total is None and remain is None:
        return None
    return {"used": used, "total": total, "remaining": remain}


def parse_cookie_header(raw: str) -> dict[str, str]:
    jar: dict[str, str] = {}
    for part in raw.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name:
            jar[name.strip()] = value.strip()
    return jar


class MobileClient:
    def __init__(self, cookies: str = "", proxy: str = "",
                 timeout: int = 25) -> None:
        self.jar = parse_cookie_header(cookies)
        self.proxy = proxy
        self.timeout = timeout
        self.last_cookie_change: float = 0.0

    # ------------------------------------------------------------------ http

    def _merge_cookies(self, fresh: dict[str, str]) -> None:
        changed = False
        for key, value in fresh.items():
            if self.jar.get(key) != value:
                self.jar[key] = value
                changed = True
        if changed:
            self.last_cookie_change = time.time()

    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.jar.items())

    def _raw(self, method: str, url: str, *, json_body: dict | None = None,
             extra_headers: dict[str, str] | None = None) -> str:
        headers = {
            "User-Agent": UA,
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": REFERER,
        }
        if extra_headers:
            headers.update(extra_headers)
        proxies = (
            {"http": self.proxy, "https": self.proxy} if self.proxy else None
        )
        kwargs: dict[str, Any] = {
            "headers": headers,
            "cookies": dict(self.jar),
            "impersonate": "chrome",
            "timeout": self.timeout,
            "proxies": proxies,
        }
        if json_body is not None:
            kwargs["json"] = json_body
        try:
            response = cffi.request(method, url, **kwargs)
        except Exception as err:  # noqa: BLE001 - network libraries vary
            raise NetworkError(f"请求失败: {type(err).__name__}") from err
        try:
            self._merge_cookies(response.cookies.get_dict())
        except Exception:  # noqa: BLE001 - cookie jar may be empty
            pass
        classify(response.status_code, response.text)
        return response.text

    def _query(self, url: str, *, method: str = "GET",
               json_body: dict | None = None,
               extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
        target = url
        if method == "GET":
            target = f"{url}{('&' if '?' in url else '?')}t={int(time.time() * 1000)}"
        text = self._raw(method, target, json_body=json_body,
                         extra_headers=extra_headers)
        try:
            payload = json.loads(decrypt_payload(text))
        except ValueError as err:
            raise ProtocolDrift("响应无法解密为 JSON") from err
        if not isinstance(payload, dict) or not payload:
            raise ProtocolDrift("响应顶层结构为空")
        if not {"object", "data", "rspBody", "qryInfoRsp"} & payload.keys():
            if "请登录" in text or "login.htm" in text:
                raise AuthExpired("会话已失效")
            raise ProtocolDrift("响应缺少已知顶层键")
        return payload

    # --------------------------------------------------------------- session

    def prepare(self) -> dict[str, str]:
        """Touch newHome to re-sign d.sid and collect the uniApi headers."""
        page = self._raw("GET", NEWHOME_URL)
        match = re.search(r'"csrf":"([^"]+)"', page)
        return {
            "csrf-token": match.group(1) if match else "",
            FP_HEADER_NAME: gen_fingerprint(UA),
            "Lrsbhbg8": LRSBHBG8_VALUE,
        }

    # ----------------------------------------------------------------- fetch

    def fetch(self) -> dict[str, Any]:
        if not self.jar:
            raise AuthExpired("尚未导入 Cookie")
        uni = self.prepare()
        result: dict[str, Any] = {
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "balance": None,
            "month_cost": None,
            "owe_fee": None,
            "pay_type": None,
            "plan_name": None,
            "plan_price": None,
            "points": None,
            "flow_general": None,
            "flow_directed": None,
            "flow_total": None,
            "voice": None,
            "location": None,
            "star_level": None,
            "cookie_resigned": self.last_cookie_change > 0,
        }
        anomalies: list[str] = []
        failures: list[str] = []

        def attempt(label: str, fn: Any) -> dict[str, Any] | None:
            try:
                return fn()
            except AuthExpired:
                raise
            except Maintenance as err:
                raise
            except ProtocolDrift as err:
                anomalies.append(f"{label}: {err}")
            except NetworkError as err:
                failures.append(f"{label}: {err}")
            return None

        fee = attempt("余额", lambda: self._query(
            FEE_URL, extra_headers={"Referer": REFERER}))
        if fee:
            rsp = (fee.get("data") or {}).get("realFeeQryRsp") or {}
            result["balance"] = to_float(rsp.get("curFeeTotal") or rsp.get("curFee"))
            result["month_cost"] = to_float(rsp.get("realFee"))
            owe = to_float(rsp.get("oweFee"))
            result["owe_fee"] = owe if owe and owe > 0 else None
            result["pay_type"] = rsp.get("payType") or None

        plan = attempt("套餐", lambda: self._query(PLAN_URL))
        if plan:
            rd = (plan.get("object") or {}).get("resultData") or {}
            result["plan_name"] = rd.get("curPlanName") or None
            result["plan_price"] = to_float(rd.get("curPlanPrice"))

        margin = attempt("余量", lambda: self._query(
            MARGIN_URL, method="POST",
            json_body={"operation": "getCustomerKeyMessage"},
            extra_headers=uni))
        if margin:
            self._parse_margin(margin, result)

        score = attempt("积分", self._score)
        if score:
            result["points"] = to_float(
                (score.get("qryInfoRsp") or {}).get("pointValue"))

        margin_query = attempt("归属地", lambda: self._query(
            MARGIN_QUERY_URL, method="POST",
            json_body={"operation": "getCustomerKeyMessage"},
            extra_headers=uni))
        if margin_query:
            rd = (margin_query.get("data") or {}).get("resultData") or {}
            result["location"] = rd.get("customerAssignment") or None
            star = rd.get("telNumStar")
            result["star_level"] = star if star and star != "未评级" else None

        if result["balance"] is not None:
            result["anomalies"] = anomalies
            result["failures"] = failures
            return result

        if len(failures) + len(anomalies) >= 5:
            if self.proxy:
                # Suspected outbound IP change: re-sign d.sid against the new
                # egress and retry the balance endpoint once.
                uni = self.prepare()
                fee = attempt("余额重试", lambda: self._query(FEE_URL))
                if fee:
                    rsp = (fee.get("data") or {}).get("realFeeQryRsp") or {}
                    result["balance"] = to_float(
                        rsp.get("curFeeTotal") or rsp.get("curFee"))
                    result["month_cost"] = to_float(rsp.get("realFee"))
                    if result["balance"] is not None:
                        result["anomalies"] = anomalies
                        result["failures"] = failures
                        return result
            raise NetworkError("全部端点失败: " + "; ".join(failures + anomalies)[:300])
        if "uuid" not in self.jar:
            raise AuthExpired("Cookie 中缺少 uuid，请从浏览器重新复制完整 Cookie")
        raise AuthExpired("会话已失效，请重新导入 Cookie（uuid 约 72 小时有效）")

    def _score(self) -> dict[str, Any]:
        text = self._raw("GET", SCORE_URL)
        payload = json.loads(text)
        return payload if isinstance(payload, dict) else {}

    @staticmethod
    def _parse_margin(payload: dict[str, Any], result: dict[str, Any]) -> None:
        rd = (payload.get("data") or {}).get("resultData") or {}
        if not isinstance(rd, dict):
            return

        def item(raw: dict) -> tuple[Any, Any, Any, str]:
            return (raw.get("usedNum"), raw.get("sumNum"),
                    raw.get("remainNum"), str(raw.get("unit") or "04"))

        def scale(value: Any, unit: str) -> Any:
            num = to_float(value)
            if num is None:
                return None
            return round(num / 1024, 2) if unit == "03" else round(num, 2)

        flow = rd.get("planRemainFlowInfo") or rd.get("planRemianFlowInfo") or {}
        if flow:
            plan = flow.get("planRemain") or flow.get("planRemian") or {}
            used, total, remain, unit = item(plan)
            result["flow_general"] = usage_block(
                scale(used, unit), scale(total, unit), scale(remain, unit))
            for src, dst in (("directionalFlowInfo", "flow_directed"),
                             ("totalInfo", "flow_total")):
                used, total, remain, unit = item(flow.get(src) or {})
                result[dst] = usage_block(
                    scale(used, unit), scale(total, unit), scale(remain, unit))

        voice = rd.get("planRemainVoiceInfo") or rd.get("planRemianVoiceInfo") or {}
        if voice:
            plan = voice.get("planRemain") or voice.get("planRemian") or {}
            used, total, remain, unit = item(plan)
            result["voice"] = usage_block(
                scale(used, unit), scale(total, unit), scale(remain, unit))


# ---------------------------------------------------------------------------
# China Mobile App 12.5 native channel. This gateway is independent of the
# wx.10086.cn web hall, so it keeps working during the web maintenance window.
# Constants and signing algorithm are from yahooor/cn-carrier-monitor (MIT).
# ---------------------------------------------------------------------------
NATIVE_BASE = "https://clientaccess.10086.cn"
NATIVE_REQ_KEY = b"bAIgvwAuA4tbDr9d"
NATIVE_RESP_KEY = b"GS7VelkJl5IT1uwQ"
NATIVE_IV = b"9791027341711819"
NATIVE_UA = "ChinaMobile/12.5.5 (iPhone; iOS 16.1.1; Scale/3.00)"
NATIVE_AUTH_CODES = {
    "410000", "400001", "400006", "8051", "8052", "6001",
}
NATIVE_AUTH_HINTS = (
    "请重新登录", "重新登录", "未进行任何操作", "会话已失效", "请先登录", "凭据已失效",
)
NATIVE_ENVELOPE = {
    "sv": "16.1.1", "nt": "3", "sn": "iPhone12,5", "en": "0", "sp": "1242x2688",
    "t": "83216123546aa27f10780c5c645b0e30",
    "imei": "A903F8A96F7048B69764722BCF90EE8",
    "ctid": "A903F8A96F7048B69764722BCF90EE81",
    "cid": "bf8649694f1e86dbbe9fbcd3e26f92407695b550aa7b4d3e0f51934ac10c6666",
    "ak": "F5AA34B89513F0D087CA0EF11A3277469DC74905",
    "xk": "2408b2a5d0956f22ad08471f3c63d5d8e31dbca45e16a53875c4154317b270adacb3c15d",
    "xc": "B2000", "cv": "12.5.5", "sb": "apple", "st": 2,
}


class NativeClient:
    """Query balance via the App gateway using a captured JSESSIONID."""

    def __init__(self, phone: str, cookies: str, proxy: str = "",
                 timeout: int = 25) -> None:
        self.phone = phone.strip()
        self.jar = parse_cookie_header(cookies)
        self.proxy = proxy
        self.timeout = timeout

    @staticmethod
    def _enc(key: bytes, plain: str) -> str:
        return base64.b64encode(aes_cbc_encrypt(key, NATIVE_IV, plain)).decode()

    def _request(self, endpoint: str, req_body: dict[str, Any]) -> dict[str, Any]:
        jsessionid = self.jar.get("JSESSIONID", "")
        if not jsessionid:
            raise AuthExpired("App Cookie 中缺少 JSESSIONID")
        envelope = {
            "tel": self.phone, "reqBody": req_body,
            **{k: v for k, v in NATIVE_ENVELOPE.items() if v is not None},
            "prov": "451", "city": "0459",
        }
        plain = json.dumps(envelope, separators=(",", ":"))
        enc_body = self._enc(NATIVE_REQ_KEY, plain)
        now = str(int(time.time() * 1000))
        nonce = str(random.randint(10000000, 99999999))
        full_url = f"{NATIVE_BASE}/{endpoint.lstrip('/')}"
        x_token = self._enc(
            NATIVE_REQ_KEY,
            f"{NATIVE_ENVELOPE['xk']}_/{endpoint.lstrip('/')}_{now}_{nonce}",
        )
        xs = hashlib.md5(
            f"{full_url}_{plain}_Leadeon/SecurityOrganization".encode()
        ).hexdigest()
        x_sign = hashlib.md5(
            f"{x_token}_{now}_{nonce}_{jsessionid}".encode()
        ).hexdigest()
        headers = {
            "User-Agent": NATIVE_UA,
            "Content-Type": "application/Json",
            "Accept": "*/*",
            "Accept-Language": "zh-Hans;q=1, zh-Hans-CN;q=0.9, en-CN;q=0.8",
            "Connection": "keep-alive",
            "x-qen": "2",
            "x-time": now,
            "x-nonce": nonce,
            "x-token": x_token,
            "xs": xs,
            "x-sign": x_sign,
            "Cookie": "; ".join(f"{k}={v}" for k, v in self.jar.items()),
        }
        proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else None
        try:
            response = cffi.post(
                full_url, headers=headers, data=enc_body,
                impersonate="chrome", timeout=self.timeout, proxies=proxies,
            )
        except Exception as err:  # noqa: BLE001
            raise NetworkError(f"App 网关请求失败: {type(err).__name__}") from err
        if response.status_code in (401, 403):
            raise AuthExpired("App 网关拒绝访问，Cookie 可能已失效")
        if response.status_code != 200:
            raise NetworkError(f"App 网关 HTTP {response.status_code}")
        text = response.text.strip()
        payload: dict[str, Any] | None = None
        try:
            payload = json.loads(aes_cbc_decrypt(
                NATIVE_RESP_KEY, NATIVE_IV, base64.b64decode(text)))
        except Exception:  # noqa: BLE001 - fall back to plain JSON
            try:
                payload = json.loads(text)
            except ValueError:
                payload = None
        if not isinstance(payload, dict):
            raise ProtocolDrift("App 网关响应无法解析")
        code = str(payload.get("retCode") or payload.get("code") or "")
        desc = str(payload.get("retDesc") or payload.get("desc") or "")
        if code in NATIVE_AUTH_CODES or any(h in desc for h in NATIVE_AUTH_HINTS):
            raise AuthExpired(f"App 会话已失效 [{code}] {desc}")
        return payload

    def fetch(self) -> dict[str, Any]:
        if not self.phone.isdigit() or len(self.phone) != 11:
            raise AuthExpired("App 通道需要填写 11 位手机号")
        result: dict[str, Any] = {
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "channel": "app", "balance": None, "month_cost": None,
            "owe_fee": None, "pay_type": None, "plan_name": None,
            "plan_price": None, "points": None, "flow_general": None,
            "flow_directed": None, "flow_total": None, "voice": None,
            "location": None, "star_level": None, "anomalies": [], "failures": [],
        }
        try:
            self._request("biz-orange/DN/refreshSession", {"cellNum": self.phone})
        except AuthExpired:
            raise
        except (NetworkError, ProtocolDrift):
            pass  # keepalive is best-effort

        fee = self._request(
            "biz-orange/BN/realFeeQuery/getRealFee", {"cellNum": self.phone})
        body = fee.get("rspBody") or {}
        result["balance"] = to_float(
            body.get("curFeeTotal") or body.get("curFee") or body.get("realBalanceFee"))
        result["month_cost"] = to_float(body.get("realFee"))
        owe = to_float(body.get("oweFee"))
        result["owe_fee"] = owe if owe and owe > 0 else None
        result["pay_type"] = body.get("payType") or None
        if result["balance"] is None:
            raise ProtocolDrift("App 余额响应中未找到余额字段")

        plan = self._request(
            "biz-orange/BH/newPlanRemainQry/getNewPlanRemainQry",
            {"cellNum": self.phone})
        self._parse_native_plan(plan, result)
        try:
            score = self._request(
                "biz-orange/BN/scoreQueryService/getScoreQuery",
                {"cellNum": self.phone})
            score_body = score.get("rspBody") or {}
            result["points"] = to_float(
                score_body.get("score") or score_body.get("totalScore"))
        except (NetworkError, ProtocolDrift):
            pass
        return result

    @staticmethod
    def _parse_native_plan(payload: dict[str, Any], result: dict[str, Any]) -> None:
        qry = ((payload.get("rspBody") or {}).get("newPlanRemainQryRes") or {})
        if not isinstance(qry, dict):
            return

        def to_mb(value: Any, unit: str) -> float:
            num = to_float(value) or 0.0
            if unit == "04":
                return num * 1024
            if unit == "02":
                return num / 1024
            return num

        flows = (qry.get("planRemianFlowListRes") or {}).get("planRemianFlowRes") or []
        if isinstance(flows, list) and flows:
            gen = [0.0, 0.0, 0.0]   # used, total, remaining (MB)
            all_flow = [0.0, 0.0, 0.0]
            for item in flows:
                if not isinstance(item, dict):
                    continue
                unit = str(item.get("unit") or "03")
                used = to_mb(item.get("flowUsdNum"), unit)
                total = to_mb(item.get("flowSumNum"), unit)
                remain = to_mb(item.get("flowRemainNum"), unit)
                for i, v in enumerate((used, total, remain)):
                    all_flow[i] += v
                name = str(item.get("mealTypeDesc") or item.get("flowTypeDesc") or "")
                if "定向" not in name and "专属" not in name:
                    for i, v in enumerate((used, total, remain)):
                        gen[i] += v
                elif result.get("flow_directed") is None:
                    result["flow_directed"] = usage_block(
                        round(used / 1024, 2), round(total / 1024, 2),
                        round(remain / 1024, 2))
            result["flow_general"] = usage_block(*[round(v / 1024, 2) for v in gen])
            result["flow_total"] = usage_block(
                *[round(v / 1024, 2) for v in all_flow])

        voices = (
            (qry.get("planRemianVoiceListRes") or {}).get("planRemianVoiceInfoRes") or []
        )
        if isinstance(voices, list) and voices:
            used = total = remain = 0.0
            for item in voices:
                if not isinstance(item, dict):
                    continue
                used += to_float(item.get("voiceUsdNum")) or 0
                total += to_float(item.get("voiceSumNum")) or 0
                remain += to_float(item.get("voiceRemainNum")) or 0
            result["voice"] = usage_block(round(used), round(total), round(remain))
