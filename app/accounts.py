"""Multi-account, multi-carrier query orchestration."""
from __future__ import annotations

import json
import re
import time
from typing import Any

import aiohttp

from .carriers.base import CarrierAuthError, CarrierError, ParseAnomalyError
from .carriers.telecom import TelecomClient
from .carriers.unicom import UnicomClient, parse_app_credential
from .cmcc_app import CmccAppClient
from .mobile import AuthExpired, Maintenance, NetworkError, ProtocolDrift, RateLimited
from .store import Store

LABELS = {"mobile": "中国移动", "unicom": "中国联通", "telecom": "中国电信"}
_sms_last_sent: dict[str, float] = {}


class AccountService:
    def __init__(self, store: Store, timeout: int) -> None:
        self.store = store
        self.timeout = timeout

    def proxy(self) -> str:
        value = self.store.data.get("proxy")
        return str(value).strip() if value is not None else ""

    def interval(self, account: dict[str, Any]) -> int:
        try:
            value = int(account.get("interval_minutes") or self.store.data.get("interval_minutes") or 60)
        except (TypeError, ValueError):
            value = 60
        return max(30, min(1440, value))

    def ready_to_query(self, account: dict[str, Any]) -> bool:
        """Whether the account already has the login material its carrier needs."""
        carrier = account.get("carrier")
        if carrier == "mobile":
            return bool(self.store.account_credential(account))
        if carrier == "unicom":
            return bool(self.store.account_credential(account)
                        or self.store.account_password(account)
                        or self.store.account_token(account))
        if carrier == "telecom":
            return bool(self.store.account_password(account)
                        or self.store.account_token(account))
        return False

    def _unicom_data(self, account: dict[str, Any]) -> dict[str, Any]:
        data = {
            "phone": str(account.get("phone") or ""),
            "password": self.store.account_password(account),
            "token": self.store.account_token(account),
            "app_id": str(account.get("app_id") or ""),
            "device_id": str(account.get("device_id") or ""),
            "cookies": "",
            "proxy_url": self.proxy(),
        }
        credential = self.store.account_credential(account)
        if credential:
            try:
                app = parse_app_credential(credential)
            except ValueError as err:
                raise AuthExpired(f"联通 App 凭证格式无效：{err}") from err
            if app.get("phone") and app["phone"] != data["phone"]:
                raise AuthExpired("联通 App 凭证属于其他手机号，请重新导入")
            data["token"] = data["token"] or app.get("token_online", "")
            data["app_id"] = data["app_id"] or app.get("appId", "")
            data["device_id"] = data["device_id"] or app.get("deviceId", "")
            data["cookies"] = app.get("cookies", "")
        return data

    def _telecom_data(self, account: dict[str, Any]) -> dict[str, Any]:
        return {
            "phone": str(account.get("phone") or ""),
            "password": self.store.account_password(account),
            "token": self.store.account_token(account),
            "auth_mode": str(account.get("auth_mode") or ""),
            "province_code": str(account.get("province_code") or ""),
            "city_code": str(account.get("city_code") or ""),
            "device_id": str(account.get("device_id") or ""),
            "user_id": str(account.get("user_id") or ""),
            "proxy_url": self.proxy(),
        }

    async def send_telecom_sms(self, account: dict[str, Any]) -> dict[str, Any]:
        if account.get("carrier") != "telecom":
            raise CarrierError("只有电信账号支持此操作")
        account_id = str(account.get("id") or account.get("phone") or "")
        remaining = 60 - (time.monotonic() - _sms_last_sent.get(account_id, 0))
        if remaining > 0:
            raise CarrierError(f"短信请求过于频繁，请 {int(remaining) + 1} 秒后再试")
        _sms_last_sent[account_id] = time.monotonic()
        async with aiohttp.ClientSession() as session:
            client = TelecomClient(session, self._telecom_data(account))
            client.import_sms_state(self.store.account_sms_state(account))
            await client.async_login_sms_send()
            self.store.set_account_sms_state(account, client.export_sms_state())
            account.update(status="pending", last_error="", fail_streak=0,
                           next_attempt_at=None)
            self.store.save()
        return {"message": "电信短信验证码已发送，请输入收到的 6 位验证码"}

    async def login_telecom_sms(self, account: dict[str, Any], code: str) -> dict[str, Any]:
        if account.get("carrier") != "telecom":
            raise CarrierError("只有电信账号支持此操作")
        if not re.fullmatch(r"\d{6}", code):
            raise CarrierError("请输入 6 位短信验证码")
        async with aiohttp.ClientSession() as session:
            client = TelecomClient(session, self._telecom_data(account))
            client.import_sms_state(self.store.account_sms_state(account))
            exported = await client.async_login_sms_submit(code)
            self.store.set_account_token(account, str(exported.get("token") or ""))
            for key in ("province_code", "city_code"):
                if exported.get(key):
                    account[key] = exported[key]
            account.update(auth_mode="sms", status="pending", last_error="",
                           fail_streak=0, next_attempt_at=None)
            self.store.set_account_sms_state(account, {})
            self.store.save()
        return {"message": "电信短信登录成功"}

    async def fetch(self, account: dict[str, Any]) -> dict[str, Any]:
        carrier = account.get("carrier")
        proxy = self.proxy()
        if carrier == "mobile":
            credential = self.store.account_credential(account)
            if not credential:
                raise AuthExpired("尚未导入移动 autoLogin 凭证")
            cached = self.store.account_mobile_session(account)
            client = CmccAppClient(credential, proxy, self.timeout, session=cached)
            try:
                return await client.fetch()
            finally:
                # 登录/查询刷新出的新 JSESSIONID 落盘，下次优先复用，减少 autoLogin。
                if client.cookie != cached:
                    self.store.set_account_mobile_session(account, client.cookie)
        if carrier not in ("unicom", "telecom"):
            raise ProtocolDrift("不支持的运营商")
        data = (self._unicom_data(account) if carrier == "unicom"
                else self._telecom_data(account))
        if carrier == "telecom" and not data["password"] and not data["token"]:
            raise AuthExpired("尚未配置电信服务密码或短信登录")
        async with aiohttp.ClientSession() as session:
            if carrier == "unicom":
                client: Any = UnicomClient(session, data)
            else:
                client = TelecomClient(session, data)
            snapshot = await client.async_fetch()
            exported = client.export_credentials() or {}
            if exported.get("token"):
                self.store.set_account_token(account, str(exported["token"]))
            for key in ("app_id", "province_code", "city_code", "device_id"):
                if exported.get(key):
                    account[key] = exported[key]
            if carrier == "telecom" and exported.get("auth_mode"):
                account["auth_mode"] = exported["auth_mode"]
            if carrier == "unicom" and self.store.account_credential(account):
                app_credential = {
                    "token_online": exported.get("token") or "",
                    "appId": exported.get("app_id") or account.get("app_id") or "",
                    "deviceId": exported.get("device_id") or account.get("device_id") or "",
                    "cookies": exported.get("cookies") or "",
                    "phone": data["phone"],
                }
                self.store.set_account_credential(account, json.dumps(
                    {k: v for k, v in app_credential.items() if v}, ensure_ascii=False), touch=False)
            snapshot["carrier"] = carrier
            snapshot["phone"] = data["phone"]
            snapshot.setdefault("fetched_at", time.strftime("%Y-%m-%dT%H:%M:%S"))
            return snapshot

    def failure_status(self, err: Exception) -> str:
        if isinstance(err, AuthExpired):
            return "auth_expired"
        if isinstance(err, RateLimited):
            return "rate_limited"
        if isinstance(err, CarrierAuthError):
            detail = str(err)
            if "频繁" in detail or "rate_limit" in detail:
                return "rate_limited"
            return "auth_expired"
        if isinstance(err, Maintenance):
            return "maintenance"
        if isinstance(err, (NetworkError, CarrierError)):
            return "network"
        if isinstance(err, (ProtocolDrift, ParseAnomalyError)):
            return "protocol_drift"
        return "unknown"
