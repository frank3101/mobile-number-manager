"""Atomic JSON state store with encrypted account credentials."""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

MAX_EVENTS = 120
NOW = lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
CARRIERS = {"mobile", "unicom", "telecom"}


class Store:
    def __init__(self, path: Path, state_key: str = "") -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fernet = Fernet(state_key.encode()) if state_key else None
        self.lock = asyncio.Lock()
        self.data = self._load()

    def _blank(self) -> dict[str, Any]:
        return {
            "version": 3,
            "accounts": [],
            "channel": "app",
            "phone": "",
            "cookie": "",
            "cookie_set_at": None,
            "interval_minutes": None,
            "proxy": None,
            "wecom_webhook": "",
            "wecom_enabled": False,
            "wecom_warning_months": 1,
            "wecom_cooldown_hours": 6,
            "wecom_corp_id": "",
            "wecom_agent_id": "",
            "wecom_app_secret": "",
            "wecom_app_token": "",
            "wecom_app_aes_key": "",
            "wecom_allowed_users": "",
            "wecom_admin_user": "",
            "wecom_api_base": "",
            "wecom_proxy": "",
            "wecom_public_base": "",
            "notification_state": {},
            "snapshot": None,
            "status": "no_cookie",
            "last_error": "",
            "last_success_at": None,
            "last_attempt_at": None,
            "fail_streak": 0,
            "next_attempt_at": None,
            "events": [],
        }

    def _load(self) -> dict[str, Any]:
        data = self._blank()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                data.update(raw)
        except (OSError, ValueError):
            pass
        if not isinstance(data.get("events"), list):
            data["events"] = []
        if not isinstance(data.get("accounts"), list):
            data["accounts"] = []
        # Migrate the former single-mobile-account state without losing its result.
        if not data["accounts"] and data.get("cookie"):
            data["accounts"] = [self._new_account(
                name="原移动号码", carrier="mobile", phone=data.get("phone") or "",
                credential=self._decode_secret(data["cookie"]),
                credential_set_at=data.get("cookie_set_at"),
                snapshot=data.get("snapshot"), status=data.get("status") or "pending",
                last_error=data.get("last_error") or "",
                last_success_at=data.get("last_success_at"),
                next_attempt_at=data.get("next_attempt_at"),
            )]
            data["cookie"] = ""
            data["version"] = 3
        return data

    def save(self) -> None:
        """Write atomically so a crash never truncates state."""
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".state-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, ensure_ascii=False, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ---------------------------------------------------------------- secrets

    def _encode_secret(self, value: str) -> str:
        if self._fernet:
            return "enc:" + self._fernet.encrypt(value.encode()).decode()
        return value

    def _decode_secret(self, value: Any) -> str:
        raw = str(value or "")
        if not raw:
            return ""
        if raw.startswith("enc:"):
            if not self._fernet:
                return ""
            try:
                return self._fernet.decrypt(raw[4:].encode()).decode()
            except InvalidToken:
                return ""
        return raw

    def _new_account(self, *, name: str, carrier: str, phone: str,
                     credential: str = "", password: str = "",
                     credential_set_at: str | None = None,
                     snapshot: dict | None = None, status: str = "pending",
                     last_error: str = "", last_success_at: str | None = None,
                     next_attempt_at: float | None = None) -> dict[str, Any]:
        now = NOW()
        return {
            "id": uuid.uuid4().hex,
            "name": name or phone or carrier,
            "owner_name": "",
            "monthly_fee": 0,
            "carrier": carrier,
            "phone": phone,
            "adb_address": "",
            "credential": self._encode_secret(credential),
            "password": self._encode_secret(password),
            "credential_set_at": credential_set_at or (now if credential else None),
            "token": "",
            "sms_state": "",
            "auth_mode": "",
            "app_id": "",
            "province_code": "",
            "city_code": "",
            "interval_minutes": None,
            "enabled": True,
            "snapshot": snapshot,
            "status": status,
            "last_error": last_error,
            "last_success_at": last_success_at,
            "last_attempt_at": None,
            "fail_streak": 0,
            "next_attempt_at": next_attempt_at,
        }

    def accounts(self) -> list[dict[str, Any]]:
        return self.data["accounts"]

    def account(self, account_id: str) -> dict[str, Any] | None:
        return next((a for a in self.accounts() if a.get("id") == account_id), None)

    def add_account(self, *, name: str, carrier: str, phone: str,
                    credential: str = "", password: str = "",
                    owner_name: str = "", monthly_fee: float = 0,
                    interval_minutes: int | None = None) -> dict[str, Any]:
        if carrier not in CARRIERS:
            raise ValueError("不支持的运营商")
        if carrier == "mobile":
            if credential:
                phone = phone or credential_phone(credential)
        elif len(phone) != 11 or not phone.isdigit():
            raise ValueError("请填写 11 位手机号")
        account = self._new_account(
            name=name, carrier=carrier, phone=phone,
            credential=credential, password=password)
        account["owner_name"] = owner_name.strip()
        account["monthly_fee"] = max(0.0, min(100000.0, float(monthly_fee or 0)))
        if interval_minutes:
            account["interval_minutes"] = max(30, min(1440, interval_minutes))
        self.accounts().append(account)
        self.save()
        return account

    def update_account(self, account_id: str, **fields: Any) -> dict[str, Any]:
        account = self.account(account_id)
        if not account:
            raise KeyError(account_id)
        for key in ("name", "owner_name", "phone", "interval_minutes", "enabled",
                    "adb_address"):
            if key in fields and fields[key] is not None:
                account[key] = str(fields[key]).strip() if key in (
                    "name", "owner_name", "phone", "adb_address") else fields[key]
        if fields.get("monthly_fee") is not None:
            account["monthly_fee"] = max(0.0, min(100000.0, float(fields["monthly_fee"])))
        if fields.get("credential"):
            account["credential"] = self._encode_secret(fields["credential"].strip())
            account["credential_set_at"] = NOW()
            # 新凭证配新会话：旧 JSESSIONID 属于旧登录，留着只会先白撞一次 410000。
            account["mobile_session"] = ""
            if account.get("carrier") == "unicom":
                # Imported App credentials carry their own appId/device binding.
                account["token"] = ""
                account["app_id"] = ""
                account["device_id"] = ""
            account["status"] = "pending"
            account["fail_streak"] = 0
            account["last_error"] = ""
            account["next_attempt_at"] = None
        if fields.get("password"):
            account["password"] = self._encode_secret(fields["password"])
            account["status"] = "pending"
            account["fail_streak"] = 0
            account["next_attempt_at"] = None
        self.save()
        return account

    def delete_account(self, account_id: str) -> None:
        self.data["accounts"] = [a for a in self.accounts() if a.get("id") != account_id]
        self.save()

    def account_credential(self, account: dict[str, Any]) -> str:
        return self._decode_secret(account.get("credential"))

    def account_password(self, account: dict[str, Any]) -> str:
        return self._decode_secret(account.get("password"))

    def account_token(self, account: dict[str, Any]) -> str:
        return self._decode_secret(account.get("token"))

    def set_account_token(self, account: dict[str, Any], value: str) -> None:
        account["token"] = self._encode_secret(value)

    def set_account_credential(self, account: dict[str, Any], value: str,
                               touch: bool = True) -> None:
        account["credential"] = self._encode_secret(value)
        if touch:
            account["credential_set_at"] = NOW()

    def account_mobile_session(self, account: dict[str, Any]) -> str:
        """缓存的移动 App 会话 Cookie（加密存储，用于减少 autoLogin 次数）。"""
        return self._decode_secret(account.get("mobile_session"))

    def set_account_mobile_session(self, account: dict[str, Any], value: str) -> None:
        account["mobile_session"] = self._encode_secret(value) if value else ""

    def wecom_webhook(self) -> str:
        return self._decode_secret(self.data.get("wecom_webhook"))

    def set_wecom_webhook(self, value: str) -> None:
        self.data["wecom_webhook"] = self._encode_secret(value.strip())

    def wecom_app_secret(self) -> str:
        return self._decode_secret(self.data.get("wecom_app_secret"))

    def wecom_app_token(self) -> str:
        return self._decode_secret(self.data.get("wecom_app_token"))

    def wecom_api_base(self) -> str:
        return str(self.data.get("wecom_api_base") or "").strip()

    def wecom_proxy(self) -> str:
        return self._decode_secret(self.data.get("wecom_proxy"))

    def set_wecom_proxy(self, value: str) -> None:
        self.data["wecom_proxy"] = self._encode_secret(value.strip())

    def wecom_app_aes_key(self) -> str:
        return self._decode_secret(self.data.get("wecom_app_aes_key"))

    def set_wecom_app_secret(self, value: str) -> None:
        self.data["wecom_app_secret"] = self._encode_secret(value.strip())
        if value.strip():
            self.data["wecom_app_secret_set"] = True

    def account_sms_state(self, account: dict[str, Any]) -> dict[str, Any]:
        raw = self._decode_secret(account.get("sms_state"))
        if not raw:
            return {}
        try:
            value = json.loads(raw)
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}

    def set_account_sms_state(self, account: dict[str, Any], value: dict[str, Any]) -> None:
        account["sms_state"] = self._encode_secret(json.dumps(
            value, ensure_ascii=False, separators=(",", ":")))

    def account_view(self, account: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": account.get("id"),
            "name": account.get("name") or account.get("phone"),
            "owner_name": str(account.get("owner_name") or ""),
            "monthly_fee": float(account.get("monthly_fee") or 0),
            "carrier": account.get("carrier"),
            "phone": account.get("phone") or "",
            "adb_address": str(account.get("adb_address") or ""),
            "enabled": bool(account.get("enabled", True)),
            "status": account.get("status") or "pending",
            "last_error": account.get("last_error") or "",
            "last_success_at": account.get("last_success_at"),
            "last_attempt_at": account.get("last_attempt_at"),
            "next_attempt_at": account.get("next_attempt_at"),
            "fail_streak": account.get("fail_streak") or 0,
            "credential_set_at": account.get("credential_set_at"),
            "has_credential": bool(self.account_credential(account)),
            "has_password": bool(self.account_password(account)),
            "sms_pending": bool(self.account_sms_state(account)),
            "sms_stage": self.account_sms_state(account).get("stage") or "",
            "credential_encrypted": str(account.get("credential") or "").startswith("enc:"),
            "password_encrypted": str(account.get("password") or "").startswith("enc:"),
            "interval_minutes": account.get("interval_minutes"),
            "snapshot": account.get("snapshot"),
        }

    # ------------------------------------------------ legacy single-account API

    def _encode_cookie(self, value: str) -> str:
        return self._encode_secret(value)

    def update_cookie_silent(self, value: str) -> bool:
        value = value.strip()
        if not value or value == self.cookie():
            return False
        self.data["cookie"] = self._encode_cookie(value)
        self.save()
        return True

    def set_cookie(self, value: str) -> None:
        value = value.strip()
        if not value:
            self.data["cookie"] = ""
            self.data["cookie_set_at"] = None
            self.data["status"] = "no_cookie"
            return
        self.data["cookie"] = self._encode_cookie(value)
        self.data["cookie_set_at"] = NOW()
        self.data["status"] = "pending"
        self.data["fail_streak"] = 0
        self.data["next_attempt_at"] = None
        self.save()

    def cookie(self) -> str:
        return self._decode_secret(self.data.get("cookie"))

    def patch(self, **fields: Any) -> None:
        self.data.update(fields)
        self.save()

    def event(self, event: str, detail: str = "", level: str = "info") -> None:
        self.data["events"].insert(0, {
            "ts": NOW(), "level": level, "event": event, "detail": detail[:400],
        })
        self.data["events"] = self.data["events"][:MAX_EVENTS]
        self.save()

    def status_view(self) -> dict[str, Any]:
        cookie = str(self.data.get("cookie") or "")
        return {
            "status": self.data.get("status"),
            "channel": self.data.get("channel") or "app",
            "phone": self.data.get("phone") or "",
            "last_error": self.data.get("last_error", ""),
            "last_success_at": self.data.get("last_success_at"),
            "last_attempt_at": self.data.get("last_attempt_at"),
            "next_attempt_at": self.data.get("next_attempt_at"),
            "fail_streak": self.data.get("fail_streak", 0),
            "cookie_set_at": self.data.get("cookie_set_at"),
            "has_cookie": bool(cookie),
            "cookie_encrypted": cookie.startswith("enc:"),
            "cookie_readable": bool(self.cookie()),
            "interval_minutes": self.data.get("interval_minutes"),
            "proxy": self.data.get("proxy") or "",
            "account_count": len(self.accounts()),
        }


def credential_phone(credential: str) -> str:
    """Best-effort phone extraction used during legacy migration."""
    from .cmcc_app import parse_credential
    try:
        return parse_credential(credential)[1]
    except Exception:
        return ""
