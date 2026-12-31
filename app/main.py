"""HTTP API, dashboard and scheduler for the multi-carrier balance monitor."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import adb_refresh, phonehub
from .accounts import AccountService, LABELS
from .carriers.base import CarrierError
from .containerctl import capture_status, docker_available, set_capture
from .carriers.unicom import parse_app_credential
from .cmcc_app import parse_credential
from .config import settings
from .mobile import AuthExpired, probe_maintenance
from .insights import account_insights
from .notifications import notify_account, send_wecom, valid_webhook
from .store import Store
from .wecom_app import (
    DEFAULT_API_BASE, allowed_user, api_base, app_config, app_configured,
    build_echo, check_api, command_for_content, command_for_key, create_app_menu,
    decrypt_message, exit_label,
    exit_mode, format_balances, format_low_balances, is_private_base,
    mask_proxy, normalize_api_base, normalize_proxy, parse_callback_xml,
    send_app_text, verify_signature,
)

STATIC = Path(__file__).parent / "static"
logger = logging.getLogger("uvicorn.error")
store: Store
service: AccountService
scheduler_task: asyncio.Task | None = None
account_locks: dict[str, asyncio.Lock] = {}
_seen_wecom_messages: set[str] = set()
# 自动重抓（ADB）任务：单任务顺序执行，状态供面板轮询。
ADB_POLL_SECONDS = 2.0
adb_job: dict[str, Any] | None = None
adb_job_task: asyncio.Task | None = None


def _adb_env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def _adb_public(job: dict[str, Any] | None) -> dict[str, Any] | None:
    if not job:
        return None
    data = {key: value for key, value in job.items() if not key.startswith("_")}
    data["items"] = [dict(item) for item in job.get("items", [])]
    return data


def _age_days(ts: Any) -> float | None:
    raw = str(ts or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - parsed).total_seconds() / 86400.0


def _adb_account_needs_refresh(account: dict[str, Any], max_age_days: float) -> bool:
    """默认勾选逻辑：213245 登录过期、凭证失效、或凭证已超过预估有效期。"""
    if account.get("carrier") != "mobile":
        return False
    if "213245" in str(account.get("last_error") or ""):
        return True
    if account.get("status") == "auth_expired":
        return True
    age = _age_days(account.get("credential_set_at"))
    return age is not None and age >= max_age_days


def _clean_adb_address(raw: Any) -> str:
    value = str(raw or "").strip()
    if not value:
        return ""
    try:
        return adb_refresh.normalize_address(value)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def status_payload() -> dict[str, Any]:
    warning_months = int(store.data.get("wecom_warning_months") or 1)
    accounts = []
    for raw in store.accounts():
        view = store.account_view(raw)
        view.update(account_insights(view, warning_months))
        accounts.append(view)
    enabled = [a for a in accounts if a["enabled"]]
    counts: dict[str, int] = {}
    for account in enabled:
        counts[account["status"]] = counts.get(account["status"], 0) + 1
    return {
        "accounts": accounts,
        "account_count": len(accounts),
        "enabled_count": len(enabled),
        "healthy_count": counts.get("healthy", 0),
        "attention_count": sum(v for k, v in counts.items() if k != "healthy"),
        "interval_minutes": store.data.get("interval_minutes"),
        "proxy": store.data.get("proxy") or "",
        "wecom_enabled": bool(store.data.get("wecom_enabled")),
        "wecom_configured": bool(store.wecom_webhook()),
        "wecom_warning_months": warning_months,
        "wecom_cooldown_hours": store.data.get("wecom_cooldown_hours") or 6,
        "wecom_app_configured": app_configured(store),
        "wecom_app_secret_set": bool(store.wecom_app_secret()),
        "wecom_agent_id": store.data.get("wecom_agent_id") or "",
        "wecom_corp_id": store.data.get("wecom_corp_id") or "",
        "wecom_admin_user": store.data.get("wecom_admin_user") or "",
        "wecom_allowed_users": store.data.get("wecom_allowed_users") or "",
        "wecom_api_base": store.wecom_api_base(),
        "wecom_api_base_effective": api_base(app_config(store)),
        "wecom_api_base_default": DEFAULT_API_BASE,
        "wecom_proxy": mask_proxy(store.wecom_proxy()),
        "wecom_proxy_set": bool(store.wecom_proxy()),
        "wecom_exit_mode": exit_mode(app_config(store)),
        "wecom_exit_label": exit_label(app_config(store)),
        "wecom_public_base": store.data.get("wecom_public_base") or "",
        "wecom_callback_path": "/api/wecom/callback",
        "has_cookie": any(a["has_credential"] for a in accounts),
    }


def mask_phone(phone: str) -> str:
    return phone[:3] + "****" + phone[-4:] if len(phone) >= 7 else phone


async def refresh_account(account_id: str, force: bool = False) -> dict[str, Any]:
    account = store.account(account_id)
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    lock = account_locks.setdefault(account_id, asyncio.Lock())
    async with lock:
        if not service.ready_to_query(account):
            # 还没有短信登录/App 凭证：保持“等待查询”，不要记成凭证失效。
            if account.get("status") != "pending" or account.get("last_error"):
                account.update(status="pending", last_error="", fail_streak=0,
                               next_attempt_at=None)
                store.save()
            return store.account_view(account)
        if not force and store.account_sms_state(account):
            return store.account_view(account)
        if not force and account.get("next_attempt_at") and time.time() < float(account["next_attempt_at"]):
            return store.account_view(account)
        account["last_attempt_at"] = now_iso()
        store.save()
        try:
            snapshot = await service.fetch(account)
        except Exception as err:  # noqa: BLE001 - one account must not stop others
            status = service.failure_status(err)
            streak = int(account.get("fail_streak") or 0) + 1
            interval = service.interval(account)
            if status == "rate_limited":
                # 运营商风控（233031 登录频繁 / 214100 需完成验证）：取其自带的冷却时长，
                # 默认 1.5 小时；频繁重试只会让风控期越拖越久。
                delay = getattr(err, "cooldown_seconds", 0) or 5400
            elif status == "maintenance":
                delay = 3600
            elif status == "auth_expired":
                delay = max(900, interval * 60)
            else:
                # Transport failures are often transient. Retry promptly at
                # first, then back off; do not wait a full query interval.
                delay = min(300 * (2 ** min(streak - 1, 6)), 21600)
            account.update(status=status, last_error=str(err), fail_streak=streak,
                           next_attempt_at=time.time() + delay)
            store.save()
            store.event("account_" + status,
                        f"{LABELS.get(account.get('carrier'), account.get('carrier'))} "
                        f"{mask_phone(account.get('phone', ''))}: {err}", level="warning")
            asyncio.create_task(notify_account(store, account))
            return store.account_view(account)
        account.update(
            status="healthy", snapshot=snapshot, last_error="", fail_streak=0,
            last_success_at=snapshot.get("fetched_at") or now_iso(),
            next_attempt_at=time.time() + service.interval(account) * 60,
        )
        store.save()
        store.event("account_success",
                    f"{LABELS.get(account.get('carrier'), account.get('carrier'))} "
                    f"{mask_phone(account.get('phone', ''))}: 余额 ¥{snapshot.get('balance')}")
        asyncio.create_task(notify_account(store, account))
        return store.account_view(account)


async def refresh_once() -> dict[str, Any]:
    """Compatibility endpoint: refresh all enabled accounts that are due."""
    for account in list(store.accounts()):
        if account.get("enabled", True):
            await refresh_account(account["id"], force=True)
    return status_payload()


async def scheduler() -> None:
    while True:
        try:
            for account in list(store.accounts()):
                if not account.get("enabled", True):
                    continue
                if store.account_sms_state(account):
                    continue
                if not service.ready_to_query(account):
                    continue
                due = account.get("next_attempt_at")
                if due and time.time() < float(due):
                    continue
                await refresh_account(account["id"])
        except asyncio.CancelledError:
            raise
        except Exception as err:  # noqa: BLE001 - scheduler must never die
            store.event("scheduler_error", f"{type(err).__name__}: {err}", level="error")
        await asyncio.sleep(15)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global store, service
    store = Store(settings.state_file, settings.state_key)
    service = AccountService(store, settings.request_timeout)
    if store.data.get("interval_minutes") is None:
        store.data["interval_minutes"] = max(30, settings.interval_minutes)
        store.save()
    store.event("service_start", f"服务启动，共 {len(store.accounts())} 个账号")
    scheduler_task = asyncio.create_task(scheduler())
    yield
    if scheduler_task:
        scheduler_task.cancel()
        try:
            await scheduler_task
        except asyncio.CancelledError:
            pass
    store.event("service_stop", "服务停止")


app = FastAPI(title="多运营商话费余额监控", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


def require_token(request: Request) -> None:
    if settings.api_token and request.headers.get("X-API-Token") != settings.api_token:
        raise HTTPException(status_code=401, detail="API 令牌无效")


class AccountIn(BaseModel):
    name: str = Field(default="", max_length=40)
    owner_name: str = Field(default="", max_length=40)
    monthly_fee: float = Field(default=0, ge=0, le=100000)
    carrier: str = Field(..., pattern="^(mobile|unicom|telecom)$")
    phone: str = Field(default="", max_length=20)
    credential: str = Field(default="", max_length=8000)
    password: str = Field(default="", max_length=100)
    interval_minutes: int | None = Field(default=None, ge=30, le=1440)
    adb_address: str | None = Field(default=None, max_length=64)


class AccountUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=40)
    owner_name: str | None = Field(default=None, max_length=40)
    monthly_fee: float | None = Field(default=None, ge=0, le=100000)
    phone: str | None = Field(default=None, max_length=20)
    credential: str | None = Field(default=None, max_length=8000)
    password: str | None = Field(default=None, max_length=100)
    interval_minutes: int | None = Field(default=None, ge=30, le=1440)
    enabled: bool | None = None
    adb_address: str | None = Field(default=None, max_length=64)


class AdbRefreshIn(BaseModel):
    account_ids: list[str] | None = None
    proxy_host: str = Field(default="", max_length=100)


class AdbAccountIn(BaseModel):
    account_id: str = Field(..., max_length=64)


class CookieIn(BaseModel):
    cookie: str = Field(..., min_length=1, max_length=8000)
    channel: str | None = Field(default=None, pattern="^(web|app)$")
    phone: str | None = Field(default=None, max_length=20)


class SmsCodeIn(BaseModel):
    code: str = Field(..., pattern=r"^\d{6}$")


class ConfigIn(BaseModel):
    interval_minutes: int | None = Field(default=None, ge=30, le=1440)
    proxy: str | None = Field(default=None, max_length=500)
    wecom_webhook: str | None = Field(default=None, max_length=1000)
    wecom_enabled: bool | None = None
    wecom_warning_months: int | None = Field(default=None, ge=0, le=12)
    wecom_cooldown_hours: int | None = Field(default=None, ge=1, le=168)
    wecom_corp_id: str | None = Field(default=None, max_length=100)
    wecom_agent_id: str | None = Field(default=None, max_length=20)
    wecom_app_secret: str | None = Field(default=None, max_length=100)
    wecom_app_token: str | None = Field(default=None, max_length=128)
    wecom_app_aes_key: str | None = Field(default=None, max_length=64)
    wecom_allowed_users: str | None = Field(default=None, max_length=1000)
    wecom_admin_user: str | None = Field(default=None, max_length=100)
    wecom_api_base: str | None = Field(default=None, max_length=300)
    wecom_proxy: str | None = Field(default=None, max_length=300)
    wecom_public_base: str | None = Field(default=None, max_length=300)


class CredentialImportIn(BaseModel):
    carrier: str = Field(..., pattern="^(mobile|unicom)$")
    credential: str = Field(..., min_length=1, max_length=8000)
    phone: str = Field(default="", max_length=20)
    name: str = Field(default="", max_length=40)


class CaptureRecentIn(BaseModel):
    """抓包容器上报的「最近捕获」记录（只在内存里留存，不落盘）。"""

    id: str = Field(default="", max_length=32)
    host: str = Field(default="", max_length=120)
    path: str = Field(default="", max_length=400)
    size: int = Field(default=0, ge=0, le=10_000_000)
    carrier: str = Field(default="mobile", pattern="^(mobile|unicom)$")
    phone: str = Field(default="", max_length=20)
    credential: str = Field(default="", max_length=8000)
    imported: bool = False
    note: str = Field(default="", max_length=200)


# 最近捕获的登录请求：只放内存，重启即清空；凭证字段导入成功后立即丢弃。
RECENT_CAPTURES: list[dict[str, Any]] = []
RECENT_CAPTURE_LIMIT = 20


def _recent_view(item: dict[str, Any]) -> dict[str, Any]:
    phone = str(item.get("phone") or "")
    return {
        "id": item.get("id", ""),
        "ts": item.get("ts", ""),
        "host": item.get("host", ""),
        "path": item.get("path", ""),
        "size": int(item.get("size") or 0),
        "carrier": item.get("carrier", "mobile"),
        "phone": mask_phone(phone) if phone else "",
        "imported": bool(item.get("imported")),
        "has_credential": bool(item.get("credential")),
        "note": item.get("note", ""),
    }


@app.post("/api/capture/recent")
async def api_capture_recent(body: CaptureRecentIn,
                             _token: None = Depends(require_token)) -> dict[str, Any]:
    """抓包容器每次识别到登录请求就上报一条；同 id 覆盖更新。"""
    capture_id = body.id or f"c{int(time.time() * 1000)}"
    item = next((x for x in RECENT_CAPTURES if x.get("id") == capture_id), None)
    if item is None:
        item = {"id": capture_id, "ts": now_iso()}
        RECENT_CAPTURES.insert(0, item)
        del RECENT_CAPTURES[RECENT_CAPTURE_LIMIT:]
    item.update(carrier=body.carrier, imported=body.imported)
    if body.host:
        item["host"] = body.host
    if body.path:
        item["path"] = body.path
    if body.size:
        item["size"] = body.size
    if body.note:
        item["note"] = body.note
    elif body.imported:
        item["note"] = ""
    if body.phone:
        item["phone"] = body.phone
    if body.credential:
        item["credential"] = body.credential
    if body.imported:
        # 导入成功后没必要再留着原始凭证。
        item.pop("credential", None)
    return {"ok": True, "id": capture_id}


@app.get("/api/capture/recent")
async def api_capture_recent_list(
        _token: None = Depends(require_token)) -> dict[str, Any]:
    return {"items": [_recent_view(x) for x in RECENT_CAPTURES[:10]]}


@app.post("/api/capture/recent/{capture_id}/import")
async def api_capture_recent_import(
        capture_id: str,
        _token: None = Depends(require_token)) -> dict[str, Any]:
    """用暂存的捕获凭证重新导入一次（自动导入失败时的兜底按钮）。"""
    item = next((x for x in RECENT_CAPTURES if x.get("id") == capture_id), None)
    if not item:
        raise HTTPException(status_code=404, detail="这条捕获已过期，请重新登录一次")
    raw = str(item.get("credential") or "")
    if not raw:
        raise HTTPException(status_code=400, detail="这条捕获没有可导入的凭证（可能已经导入过了）")
    try:
        result, phone, _account_id = await _apply_credential_import(
            str(item.get("carrier") or "mobile"), raw, "", "")
    except CarrierError as err:
        item["note"] = str(err)[:200]
        raise HTTPException(status_code=400, detail=str(err)) from err
    item.update(imported=True, phone=phone, note="")
    item.pop("credential", None)
    result["phone"] = phone
    return result


async def _apply_credential_import(carrier: str, raw: str, phone_hint: str,
                                   name: str) -> tuple[dict[str, Any], str, str]:
    """写入/更新一个 App 凭证，返回 (状态负载, 号码, 账号 id)。"""
    try:
        credential, phone = validate_credential(carrier, raw, phone_hint.strip())
    except AuthExpired as err:
        # 抓包内容不是有效 envelope 时给前端一句人话，而不是 500。
        raise HTTPException(status_code=400, detail=str(err)) from err
    existing = next((a for a in store.accounts()
                     if a.get("carrier") == carrier and a.get("phone") == phone), None)
    if existing:
        store.update_account(existing["id"], credential=credential, phone=phone,
                             name=name.strip() or existing.get("name") or "")
        # A newly imported credential supersedes any previously renewed token.
        store.set_account_token(existing, "")
        existing["app_id"] = ""
        existing["device_id"] = ""
        account_id = existing["id"]
    else:
        account = store.add_account(
            name=name or f"{LABELS[carrier]} {mask_phone(phone)}",
            carrier=carrier, phone=phone, credential=credential)
        account_id = account["id"]
    store.event("credential_imported",
                f"导入{LABELS[carrier]} App 登录凭证 {mask_phone(phone)}")
    # 不要立刻 force 查询：手机端刚登录过，秒级再请求会被运营商判为频繁登录。
    asyncio.create_task(_refresh_after_import(account_id))
    return status_payload(), phone, account_id


def validate_credential(carrier: str, raw: str, phone: str) -> tuple[str, str]:
    """Validate and normalize a mobile/unicom credential before storing it."""
    if carrier == "mobile":
        return parse_credential(raw.strip())
    try:
        app = parse_app_credential(raw)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    embedded_phone = app.get("phone", "")
    if embedded_phone and phone and embedded_phone != phone:
        raise HTTPException(status_code=400, detail="凭证手机号与填写的手机号不一致")
    phone = phone or embedded_phone
    if not re.fullmatch(r"1\d{10}", phone):
        raise HTTPException(status_code=400, detail="请填写 11 位手机号（自动抓包时登录响应需包含 desmobile）")
    app["phone"] = phone
    return json.dumps(app, ensure_ascii=False, separators=(",", ":")), phone


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/status")
async def api_status() -> dict[str, Any]:
    return status_payload()


@app.get("/api/accounts")
async def api_accounts() -> dict[str, Any]:
    return status_payload()


@app.post("/api/accounts")
async def api_add_account(body: AccountIn,
                          _token: None = Depends(require_token)) -> dict[str, Any]:
    credential = body.credential.strip()
    phone = body.phone.strip()
    if body.carrier == "mobile":
        try:
            credential, parsed_phone = parse_credential(credential)
        except AuthExpired as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        phone = phone or parsed_phone
    elif not re.fullmatch(r"1\d{10}", phone):
        raise HTTPException(status_code=400, detail="请填写 11 位手机号")
    elif body.carrier == "unicom" and credential:
        credential, phone = validate_credential("unicom", credential, phone)
    # 电信走短信验证码登录、联通走 App 凭证导入，因此允许在还没有密码/凭证时先保存，
    # 等登录材料就绪后再查询；否则一保存就会被问到“服务密码”而存不进去。
    needs_login = body.carrier != "mobile" and not body.password and not credential
    adb_addr = _clean_adb_address(body.adb_address)
    account = store.add_account(
        name=body.name or f"{LABELS[body.carrier]} {mask_phone(phone)}",
        carrier=body.carrier, phone=phone, credential=credential,
        password=body.password, owner_name=body.owner_name.strip(),
        monthly_fee=body.monthly_fee, interval_minutes=body.interval_minutes)
    if adb_addr:
        account["adb_address"] = adb_addr
        store.save()
    store.event("account_added", f"添加 {LABELS[body.carrier]} {mask_phone(phone)}")
    if needs_login:
        account.update(status="pending", fail_streak=0, last_error="",
                       next_attempt_at=None)
        store.save()
        view = store.account_view(account)
        view["message"] = ("已保存。请点该号码的「短信登录」输入验证码后查询"
                           if body.carrier == "telecom"
                           else "已保存。请点该号码的「App凭证」导入联通登录凭证后查询")
        return view
    asyncio.create_task(refresh_account(account["id"], force=True))
    return store.account_view(account)


@app.put("/api/accounts/{account_id}")
async def api_update_account(account_id: str, body: AccountUpdate,
                             _token: None = Depends(require_token)) -> dict[str, Any]:
    fields = body.model_dump(exclude_none=True)
    account = store.account(account_id)
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    if "adb_address" in fields:
        fields["adb_address"] = _clean_adb_address(fields.get("adb_address"))
    if fields.get("credential"):
        carrier = str(account.get("carrier") or "")
        fields["credential"], fields["phone"] = validate_credential(
            carrier, fields["credential"], fields.get("phone") or account.get("phone") or "")
    try:
        account = store.update_account(account_id, **fields)
    except KeyError as err:
        raise HTTPException(status_code=404, detail="账号不存在") from err
    store.event("account_updated", f"更新账号 {account.get('name') or mask_phone(account.get('phone', ''))}")
    if fields.get("credential") or fields.get("password"):
        asyncio.create_task(refresh_account(account_id, force=True))
    return store.account_view(account)


@app.delete("/api/accounts/{account_id}")
async def api_delete_account(account_id: str,
                             _token: None = Depends(require_token)) -> dict[str, Any]:
    account = store.account(account_id)
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    store.delete_account(account_id)
    store.event("account_deleted", f"删除账号 {account.get('name') or mask_phone(account.get('phone', ''))}")
    return {"ok": True}


async def _refresh_after_import(account_id: str) -> None:
    """Import 之后延迟再查，别在秒级内二次打 login 接口。

    手机端那次登录本身就消耗了一次 autoLogin；如果服务端立刻用同一个公网出口
    再请求一次，移动风控会直接回 233031「登录请求过于频繁」，号码看起来像
    "抓到了但查询失败"。延迟一段时间可以把两个请求错开。
    """
    delay = settings.import_query_delay
    try:
        if delay:
            await asyncio.sleep(delay)
        await refresh_account(account_id)
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 - 后台任务失败不能影响请求
        pass


@app.post("/api/credentials/import")
async def api_import_credential(body: CredentialImportIn,
                                _token: None = Depends(require_token)) -> dict[str, Any]:
    """Manual or automatic App credential import; update by carrier + phone."""
    result, phone, _account_id = await _apply_credential_import(
        body.carrier, body.credential, body.phone, body.name)
    result["phone"] = phone
    result["query_delay_seconds"] = settings.import_query_delay
    return result


@app.post("/api/accounts/{account_id}/sms/send")
async def api_send_sms(account_id: str,
                       _token: None = Depends(require_token)) -> dict[str, Any]:
    account = store.account(account_id)
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    if account.get("carrier") != "telecom":
        raise HTTPException(status_code=400, detail="只有电信账号支持短信登录；移动和联通请使用 App 凭证")
    try:
        result = await service.send_telecom_sms(account)
    except CarrierError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    store.event("account_sms_sent",
                f"中国电信 {mask_phone(account.get('phone', ''))} 验证码已下发")
    return result


@app.post("/api/accounts/{account_id}/sms/login")
async def api_login_sms(account_id: str, body: SmsCodeIn,
                        _token: None = Depends(require_token)) -> dict[str, Any]:
    account = store.account(account_id)
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    if account.get("carrier") != "telecom":
        raise HTTPException(status_code=400, detail="只有电信账号支持短信登录；移动和联通请使用 App 凭证")
    try:
        result = await service.login_telecom_sms(account, body.code)
    except CarrierError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    store.event("account_sms_login", f"中国电信 {mask_phone(account.get('phone', ''))} 短信登录成功")
    await refresh_account(account_id, force=True)
    return result


@app.post("/api/accounts/{account_id}/refresh")
async def api_refresh_account(account_id: str, force: bool = True,
                              _token: None = Depends(require_token)) -> dict[str, Any]:
    return await refresh_account(account_id, force=force)


@app.post("/api/cookie")
async def api_set_cookie(body: CookieIn,
                         _token: None = Depends(require_token)) -> dict[str, Any]:
    """Compatibility/auto-capture endpoint: create or update one mobile account."""
    try:
        value, phone = parse_credential(body.cookie.strip())
    except AuthExpired as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    existing = next((a for a in store.accounts()
                     if a.get("carrier") == "mobile" and a.get("phone") == phone), None)
    if existing:
        store.update_account(existing["id"], credential=value, phone=phone)
        account_id = existing["id"]
    else:
        account = store.add_account(
            name=f"中国移动 {mask_phone(phone)}", carrier="mobile",
            phone=phone, credential=value)
        account_id = account["id"]
    store.event("credential_imported", f"导入移动 autoLogin 凭证 {mask_phone(phone)}")
    asyncio.create_task(refresh_account(account_id, force=True))
    return status_payload()


@app.delete("/api/cookie")
async def api_clear_cookie(_token: None = Depends(require_token)) -> dict[str, Any]:
    store.set_cookie("")
    store.data["snapshot"] = None
    store.save()
    return status_payload()


@app.post("/api/refresh")
async def api_refresh(_token: None = Depends(require_token)) -> dict[str, Any]:
    return await refresh_once()


@app.post("/api/config")
async def api_config(body: ConfigIn,
                     _token: None = Depends(require_token)) -> dict[str, Any]:
    if body.interval_minutes is not None:
        store.data["interval_minutes"] = body.interval_minutes
    if body.proxy is not None:
        store.data["proxy"] = body.proxy.strip()
    if body.wecom_webhook is not None:
        webhook = body.wecom_webhook.strip()
        if webhook and not valid_webhook(webhook):
            raise HTTPException(status_code=400, detail="企业微信 Webhook 格式不正确")
        store.set_wecom_webhook(webhook)
    if body.wecom_enabled is not None:
        store.data["wecom_enabled"] = body.wecom_enabled
    if body.wecom_warning_months is not None:
        store.data["wecom_warning_months"] = body.wecom_warning_months
    if body.wecom_cooldown_hours is not None:
        store.data["wecom_cooldown_hours"] = body.wecom_cooldown_hours
    for key in ("wecom_corp_id", "wecom_allowed_users", "wecom_admin_user"):
        value = getattr(body, key, None)
        if value is not None:
            store.data[key] = value.strip()
    # 回调 Token / EncodingAESKey：前端留空表示「不修改」，不能被空字符串覆盖
    for key in ("wecom_app_token", "wecom_app_aes_key"):
        value = getattr(body, key, None)
        if value is not None and value.strip():
            store.data[key] = value.strip()
    if body.wecom_agent_id is not None:
        agent_id = body.wecom_agent_id.strip()
        if agent_id and not agent_id.isdigit():
            raise HTTPException(status_code=400, detail="AgentID 必须是数字")
        store.data["wecom_agent_id"] = agent_id
    if body.wecom_app_secret:
        store.set_wecom_app_secret(body.wecom_app_secret)
    next_api_base = store.wecom_api_base()
    if body.wecom_api_base is not None:
        try:
            next_api_base = normalize_api_base(body.wecom_api_base)
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
    next_proxy = store.wecom_proxy()
    if body.wecom_proxy is not None:
        try:
            next_proxy = normalize_proxy(body.wecom_proxy)
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
    if next_proxy and next_api_base:
        raise HTTPException(
            status_code=400,
            detail="「出站代理」和「API 中转地址」只能填一个：走现成代理就把中转地址清空",
        )
    store.data["wecom_api_base"] = next_api_base
    store.set_wecom_proxy(next_proxy)
    if body.wecom_public_base is not None:
        public_base = body.wecom_public_base.strip().rstrip("/")
        for suffix in ("/api/wecom/callback", "/wecom/callback"):
            if public_base.lower().endswith(suffix):
                public_base = public_base[: -len(suffix)].rstrip("/")
                break
        if public_base and not public_base.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="回调地址必须以 http:// 或 https:// 开头")
        if public_base and is_private_base(public_base):
            raise HTTPException(
                status_code=400,
                detail="回调地址不能是局域网/本机地址（企业微信服务器访问不到），请填 Lucky 的外网域名",
            )
        store.data["wecom_public_base"] = public_base
    aes_key = str(store.data.get("wecom_app_aes_key") or "")
    if aes_key and len(aes_key) != 43:
        raise HTTPException(status_code=400, detail="EncodingAESKey 应为 43 位字符")
    store.save()
    return status_payload()


@app.post("/api/notifications/wecom/test")
async def api_test_wecom(_token: None = Depends(require_token)) -> dict[str, str]:
    webhook = store.wecom_webhook()
    if not webhook:
        raise HTTPException(status_code=400, detail="请先保存企业微信机器人 Webhook")
    try:
        await send_wecom(webhook, "## ✅ 话费监控通知测试\n> 企业微信机器人已连接成功。")
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    return {"message": "企业微信测试通知发送成功"}


async def _handle_wecom_command(cfg: dict[str, str], user: str, command: str) -> None:
    try:
        # 直接使用最近一次查询保存下来的余额，不再实时触发运营商查询，
        # 避免企业微信里频繁点菜单导致账号被风控。
        accounts = status_payload()["accounts"]
        content = format_balances(accounts) if command == "balances" else format_low_balances(accounts)
        await send_app_text(cfg, user, content)
        store.event("wecom_app_reply", f"用户 {user} 查询{('全部余额' if command == 'balances' else '余额不足')}")
    except Exception as err:
        store.event("wecom_app_failed", f"用户 {user}: {err}", level="warning")
        try:
            await send_app_text(cfg, user, "查询失败：" + str(err))
        except Exception:
            pass


@app.get("/api/wecom/callback")
@app.get("/wecom/callback")
async def wecom_callback_verify(request: Request) -> PlainTextResponse:
    cfg = app_config(store)
    if not app_configured(store):
        raise HTTPException(status_code=503, detail="企业微信应用尚未配置")
    params = request.query_params
    signature = params.get("msg_signature", "")
    timestamp = params.get("timestamp", "")
    nonce = params.get("nonce", "")
    echostr = params.get("echostr", "")
    if not verify_signature(cfg, signature, timestamp, nonce, echostr):
        raise HTTPException(status_code=403, detail="签名验证失败")
    try:
        echo = build_echo(cfg, echostr)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    return PlainTextResponse(echo)


@app.post("/api/wecom/callback")
@app.post("/wecom/callback")
async def wecom_callback(request: Request) -> PlainTextResponse:
    cfg = app_config(store)
    if not app_configured(store):
        raise HTTPException(status_code=503, detail="企业微信应用尚未配置")
    params = request.query_params
    signature = params.get("msg_signature", "")
    timestamp = params.get("timestamp", "")
    nonce = params.get("nonce", "")
    body = b""
    encrypted = ""
    try:
        body = await request.body()
        message = parse_callback_xml(body)
        encrypted = message.get("Encrypt", "")
        if not encrypted:
            raise ValueError("回调缺少 Encrypt 字段")
        if not verify_signature(cfg, signature, timestamp, nonce, encrypted):
            raise ValueError("签名验证失败")
        try:
            fields = parse_callback_xml(decrypt_message(cfg["aes_key"], encrypted))
        except ValueError as err:
            raise ValueError(f"AES 解密失败：{err}") from err
    except ValueError as err:
        detail = (f"企业微信回调被拒：{err}"
                  f"（body={len(body)}B encrypt={len(encrypted)}B sig={'有' if signature else '无'}）")
        logger.warning(detail)
        try:
            store.event("wecom_callback_rejected", detail, level="warning")
        except Exception:
            pass
        raise HTTPException(status_code=403, detail=str(err)) from err
    user = fields.get("FromUserName", "")
    logger.info("企业微信回调已接收：user=%s type=%s event=%s key=%s",
                user, fields.get("MsgType", ""), fields.get("Event", ""),
                fields.get("EventKey", ""))
    message_id = fields.get("MsgId", "")
    if message_id and message_id in _seen_wecom_messages:
        return PlainTextResponse("success")
    if message_id:
        _seen_wecom_messages.add(message_id)
        if len(_seen_wecom_messages) > 1000:
            _seen_wecom_messages.clear()
            _seen_wecom_messages.add(message_id)
    if fields.get("MsgType") == "text" and command_for_content(fields.get("Content", "")):
        if not allowed_user(cfg, user):
            return PlainTextResponse("success")
        asyncio.create_task(_handle_wecom_command(cfg, user, command_for_content(fields["Content"])))
    elif fields.get("MsgType") == "event" and fields.get("Event") == "click":
        command = command_for_key(fields.get("EventKey", ""))
        if command and allowed_user(cfg, user):
            asyncio.create_task(_handle_wecom_command(cfg, user, command))
    return PlainTextResponse("success")


@app.post("/api/notifications/wecom/app/check")
async def api_check_wecom_app(_token: None = Depends(require_token)) -> dict[str, str]:
    """只验证凭证与出口 IP（拉一次 access_token），不发消息。"""
    cfg = app_config(store)
    if not (cfg.get("corp_id") and cfg.get("secret")):
        raise HTTPException(status_code=400, detail="请先填写企业 ID（CorpID）和应用 Secret")
    try:
        info = await check_api(cfg)
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    return {"message": f"接口连通，出口：{info['exit']}"}


@app.post("/api/notifications/wecom/app/test")
async def api_test_wecom_app(_token: None = Depends(require_token)) -> dict[str, str]:
    cfg = app_config(store)
    if not app_configured(store):
        raise HTTPException(status_code=400, detail="请先完整配置企业微信应用")
    if not cfg["admin_user"]:
        raise HTTPException(status_code=400, detail="请先填写接收测试消息的成员 UserID")
    try:
        await send_app_text(cfg, cfg["admin_user"],
                            "话费监控企业微信应用已连接成功。\n点击应用底部菜单「一键查询」或「余额不足」即可查询。")
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    return {"message": f"测试消息已发送（出口经 {api_base(cfg)}）"}


@app.post("/api/notifications/wecom/app/menu")
async def api_create_wecom_app_menu(_token: None = Depends(require_token)) -> dict[str, str]:
    """把「一键查询 / 余额不足查询」部署为企业微信应用底部菜单。"""
    cfg = app_config(store)
    if not app_configured(store):
        raise HTTPException(status_code=400, detail="请先完整配置企业微信应用")
    try:
        info = await create_app_menu(cfg)
    except Exception as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    return {"message": "菜单已部署：" + "、".join(info["buttons"]) + "（重新打开企业微信应用即可看到）"}


@app.get("/api/balance")
async def api_balance() -> dict[str, Any]:
    for account in store.accounts():
        if account.get("snapshot"):
            return account["snapshot"]
    return {}


@app.get("/api/events")
async def api_events() -> list[dict[str, Any]]:
    return store.data.get("events") or []


@app.get("/api/probe")
async def api_probe() -> dict[str, Any]:
    return await asyncio.to_thread(
        probe_maintenance, store.data.get("proxy") or "", settings.request_timeout)


# ---------------------------------------------------------------- capture helper

def _capture_cert_path() -> Path | None:
    """Locate the mitmproxy CA generated by the optional capture container."""
    candidates = (
        os.getenv("CAPTURE_CERT_PATH", ""),
        "/capture-certs/mitmproxy-ca-cert.pem",
        str(Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"),
    )
    for raw in candidates:
        if not raw:
            continue
        path = Path(raw).expanduser()
        if path.is_file():
            return path
    return None


def _capture_port(name: str, default: int) -> int:
    try:
        return max(1, min(65535, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


@app.get("/api/capture/info")
async def api_capture_info() -> dict[str, Any]:
    """Public helper metadata: no credentials involved, usable from a plain link."""
    return {
        "proxy_port": _capture_port("CAPTURE_PROXY_PORT", 8888),
        "web_port": _capture_port("CAPTURE_WEB_PORT", 10010),
        "cert_available": _capture_cert_path() is not None,
        "docker_available": docker_available(),
    }


@app.get("/api/capture/container")
async def api_capture_container(_token: None = Depends(require_token)) -> dict[str, Any]:
    """Query capture container state (start/stop is driven from the dashboard)."""
    return await capture_status()


@app.post("/api/capture/container/{action}")
async def api_capture_container_action(
    action: str, _token: None = Depends(require_token)) -> dict[str, Any]:
    if action not in ("start", "stop"):
        raise HTTPException(status_code=400, detail="只支持 start / stop")
    try:
        return await set_capture(action)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.get("/api/capture/cert")
async def api_capture_cert() -> FileResponse:
    """Download the CA certificate the phone must trust for App credential capture."""
    path = _capture_cert_path()
    if path is None:
        raise HTTPException(
            status_code=404,
            detail="证书尚未生成：请先在面板「抓包助手」启动抓包容器，等待约 10 秒后重试")
    return FileResponse(
        path, filename="mitmproxy-ca-cert.pem",
        media_type="application/x-x509-ca-cert")


# ------------------------------------------------------------ ADB auto refresh

async def _phonehub_view() -> dict[str, Any]:
    """Panel status block for the optional PhoneHub phone-control backend."""
    enabled = phonehub.enabled()
    view: dict[str, Any] = {
        "enabled": enabled,
        "url": phonehub.url() if enabled else "",
        "host": phonehub.host() if enabled else "",
        "ok": False,
        "error": "",
        "devices": [],
    }
    if not enabled:
        return view
    try:
        devices = await phonehub.devices()
    except phonehub.PhoneHubError as err:
        view["error"] = str(err)
        return view
    view["ok"] = True
    view["devices"] = [{
        "label": str(d.get("label") or ""),
        "serial": str(d.get("serial") or ""),
        "state": str(d.get("state") or ""),
        "model": str(d.get("model") or ""),
        "ip": str(d.get("ip") or ""),
        "battery": d.get("battery"),
    } for d in devices]
    return view


@app.get("/api/capture/adb/status")
async def api_adb_status(_token: None = Depends(require_token)) -> dict[str, Any]:
    """Whether phone control is available and the current/last auto-refresh job."""
    return {
        "available": adb_refresh.available(),
        "via_phonehub": adb_refresh.via_phonehub(),
        "package": adb_refresh.MOBILE_PACKAGE,
        "max_age_days": _adb_env_int("ADB_MAX_AGE_DAYS", 11, 1, 60),
        "phonehub": await _phonehub_view(),
        "job": _adb_public(adb_job),
    }


def _require_adb() -> None:
    if not adb_refresh.available():
        raise HTTPException(
            status_code=400,
            detail="当前镜像未安装 adb，且未配置 PhoneHub：请先更新镜像，或在容器环境变量里配置 PHONEHUB_URL / PHONEHUB_TOKEN")


async def _resolve_account_address(account: dict[str, Any]) -> str:
    """号码对应手机：优先手工填写的 ADB 地址，否则按号码名匹配 PhoneHub 设备编号。"""
    address = _clean_adb_address(account.get("adb_address"))
    if address:
        return address
    if phonehub.enabled():
        try:
            devices = await phonehub.devices()
        except phonehub.PhoneHubError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        name = str(account.get("name") or "").strip()
        device = next((d for d in devices
                       if str(d.get("label") or "").strip().lower() == name.lower()), None)
        if device is None:
            raise HTTPException(
                status_code=400,
                detail=(f"号码「{name}」没填 ADB 地址，PhoneHub 里也没有同名手机：请在 PhoneHub 里"
                        f"添加编号为「{name}」的手机，或在本号码「编辑」里填 ADB 地址"))
        state = str(device.get("state") or "")
        if state != "device":
            raise HTTPException(
                status_code=400,
                detail=(f"PhoneHub 里手机「{name}」当前离线或未授权（{state or 'offline'}）："
                        "请先检查手机 WiFi、充电和无线调试是否正常"))
        try:
            return adb_refresh.normalize_address(str(device.get("serial") or device.get("ip") or ""))
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
    raise HTTPException(
        status_code=400,
        detail="这个号码还没填 ADB 地址：请点该号码的「编辑」，填上手机的 ADB 地址（如 192.168.31.101:5555）")


@app.post("/api/capture/adb/test")
async def api_adb_test(body: AdbAccountIn,
                       _token: None = Depends(require_token)) -> dict[str, Any]:
    """Probe one phone: model, Android version, App installed, screen state."""
    _require_adb()
    account = store.account(body.account_id)
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    address = await _resolve_account_address(account)
    try:
        info = await adb_refresh.test_device(address)
    except adb_refresh.AdbError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    tip = "屏幕已点亮" if info.get("awake") else "屏幕当前熄灭（任务会自动唤醒）"
    proxy_note = f"，当前代理 {info['proxy']}" if info.get("proxy") else ""
    via = "已通过 PhoneHub 连通" if adb_refresh.via_phonehub() else "已连通"
    return {
        "ok": True,
        "info": info,
        "message": (f"{via} {info.get('address') or address}（{info.get('model') or '未知机型'}"
                    f"，Android {info.get('android') or '?'}），中国移动 App 已安装，{tip}{proxy_note}"),
    }


@app.post("/api/capture/adb/cert")
async def api_adb_push_cert(body: AdbAccountIn,
                            _token: None = Depends(require_token)) -> dict[str, Any]:
    """Push the mitmproxy CA to the phone and open the CA-install settings page."""
    _require_adb()
    account = store.account(body.account_id)
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    address = await _resolve_account_address(account)
    cert_path = _capture_cert_path()
    if cert_path is None:
        raise HTTPException(
            status_code=404,
            detail="证书尚未生成：请先在抓包助手点「启动抓包容器」，等约 10 秒后再推")
    try:
        dest = await adb_refresh.push_cert(address, str(cert_path))
    except adb_refresh.AdbError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    return {
        "ok": True,
        "message": (f"证书已推到手机 {dest}，并已打开系统安全设置。请用远程控制进入"
                    "「加密与凭据 → 安装证书 → CA 证书」选择该文件确认（每台只需一次）"),
    }


@app.post("/api/capture/adb/refresh")
async def api_adb_refresh(body: AdbRefreshIn, request: Request,
                          _token: None = Depends(require_token)) -> dict[str, Any]:
    """Start a sequential re-capture job over ADB (auto starts/stops the capture container)."""
    global adb_job, adb_job_task
    _require_adb()
    if adb_job and adb_job.get("running"):
        raise HTTPException(status_code=409, detail="已有自动重抓任务在运行，请等它结束")
    proxy_host = (body.proxy_host or "").strip()
    if not proxy_host and phonehub.enabled():
        # 用 PhoneHub 控制手机时，PhoneHub 地址里的 IP 通常就是 NAS 局域网 IP
        proxy_host = phonehub.host()
    proxy_host = (proxy_host or (request.url.hostname or "")).strip().strip("[]")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,80}", proxy_host):
        raise HTTPException(
            status_code=400,
            detail="「手机要连的抓包地址」请填 NAS 的局域网 IP（例如 192.168.31.200）")

    if body.account_ids:
        selected: list[dict[str, Any]] = []
        for account_id in body.account_ids:
            account = store.account(account_id)
            if account and account.get("carrier") == "mobile" and account not in selected:
                selected.append(account)
        if not selected:
            raise HTTPException(status_code=400, detail="请选择要重抓的中国移动号码")
    else:
        max_age = _adb_env_int("ADB_MAX_AGE_DAYS", 11, 1, 60)
        selected = [a for a in store.accounts()
                    if a.get("carrier") == "mobile" and _adb_account_needs_refresh(a, max_age)]
        if not selected:
            raise HTTPException(
                status_code=400, detail="没有到期的中国移动凭证；如需强刷请在列表里勾选号码")
    resolved: list[tuple[dict[str, Any], str, str]] = []
    for account in selected:
        try:
            resolved.append((account, await _resolve_account_address(account), ""))
        except HTTPException as err:
            resolved.append((account, "", str(err.detail)))
    if not any(address for _account, address, _error in resolved):
        raise HTTPException(
            status_code=400,
            detail=resolved[0][2] or "所选号码都没有可用的手机（请填 ADB 地址或在 PhoneHub 添加同名手机）")

    container = await capture_status()
    if not container.get("available"):
        raise HTTPException(
            status_code=400, detail=container.get("message") or "Docker 不可用，无法联动抓包容器")
    started = False
    if not container.get("running"):
        result = await set_capture("start")
        if not result.get("running"):
            raise HTTPException(status_code=400, detail=result.get("message") or "启动抓包容器失败")
        started = True

    port = _capture_port("CAPTURE_PROXY_PORT", 8888)
    items = [{
        "account_id": a["id"],
        "name": a.get("name") or "",
        "phone": a.get("phone") or "",
        "address": address,
        "resolve_error": error,
        "model": "",
        "status": "pending",
        "message": "等待中",
        "credential_before": a.get("credential_set_at"),
        "started_at": None,
        "finished_at": None,
    } for a, address, error in resolved]
    adb_job = {
        "id": uuid.uuid4().hex[:8],
        "running": True,
        "started_by_job": started,
        "proxy_host": proxy_host,
        "proxy": f"{proxy_host}:{port}",
        "items": items,
        "started_at": time.time(),
        "finished_at": None,
        "summary": "",
    }
    store.event("adb_refresh_started",
                f"开始自动重抓 {len(items)} 个移动号码（手机代理 {adb_job['proxy']}）")
    adb_job_task = asyncio.create_task(_run_adb_job(adb_job))
    return {"job": _adb_public(adb_job)}


async def _wait_adb_capture(item: dict[str, Any], timeout: float) -> bool:
    """Wait until the account's credential is replaced by the capture addon."""
    started = time.monotonic()
    clicked = 0
    while time.monotonic() - started < timeout:
        await asyncio.sleep(ADB_POLL_SECONDS)
        account = store.account(item["account_id"]) or {}
        if account.get("credential_set_at") != item.get("credential_before"):
            return True
        # 登录页停留时，尝试点「一键登录 / 本机号码」（先勾协议）；点不到就等用户远程控制。
        if clicked < 3 and time.monotonic() - started >= 7 + clicked * 9:
            clicked += 1
            try:
                hit = await adb_refresh.tap_login(item["address"])
            except Exception:  # noqa: BLE001 - 点击只是锦上添花
                hit = ""
            if hit:
                item["message"] = f"已点击「{hit}」，等待抓到登录请求…"
    return False


async def _run_adb_job(job: dict[str, Any]) -> None:
    """Execute one auto-refresh job: one phone at a time, always restore its proxy."""
    ok_count = 0
    fail_count = 0
    timeout = float(_adb_env_int("ADB_CAPTURE_TIMEOUT", 60, 10, 180))
    try:
        if job.get("started_by_job"):
            # 容器刚启动，等 mitmweb 把 8888 端口和插件挂好。
            await asyncio.sleep(8)
        for item in job["items"]:
            if job.get("cancel"):
                item["status"] = "skipped"
                item["message"] = "已取消"
                continue
            item["status"] = "running"
            item["started_at"] = time.time()
            raw_address = item.get("address") or ""
            if not raw_address:
                item["status"] = "failed"
                item["message"] = item.get("resolve_error") or (
                    "未填写 ADB 地址（编辑该号码填写，如 192.168.31.101:5555）")
                item["finished_at"] = time.time()
                fail_count += 1
                continue
            address = ""
            proxy_set = False
            try:
                address = adb_refresh.normalize_address(raw_address)
                item["address"] = address
                item["message"] = ("通过 PhoneHub 连接手机…" if adb_refresh.via_phonehub()
                                   else "连接手机 ADB…")
                item["model"] = await adb_refresh.connect(address)
                item["message"] = "唤醒屏幕并设置代理…"
                await adb_refresh.wake(address)
                await adb_refresh.set_proxy(address, job["proxy"])
                proxy_set = True
                item["message"] = "冷启动中国移动 App…"
                await adb_refresh.force_stop(address)
                await adb_refresh.launch(address)
                item["message"] = "等待 App 登录并抓包…"
                if await _wait_adb_capture(item, timeout):
                    item["status"] = "success"
                    item["message"] = "已抓到新凭证并更新（稍后自动验证余额）"
                    ok_count += 1
                else:
                    item["status"] = "failed"
                    item["message"] = ("没抓到登录请求：请确认这台手机已装证书（第 2 步）、"
                                       "App 已登录本机号码，并在抓包期间看一眼手机界面"
                                       "（验证码/风控验证/弹窗需要人工处理）")
                    fail_count += 1
            except adb_refresh.AdbError as err:
                item["status"] = "failed"
                item["message"] = str(err)
                fail_count += 1
            except Exception as err:  # noqa: BLE001 - 单台手机失败不能中断整批
                item["status"] = "failed"
                item["message"] = f"自动重抓异常：{type(err).__name__}: {err}"
                fail_count += 1
            finally:
                if address:
                    if proxy_set:
                        try:
                            await adb_refresh.clear_proxy(address)
                        except Exception:  # noqa: BLE001 - 清理失败不覆盖主结果
                            pass
                    try:
                        await adb_refresh.force_stop(address)
                    except Exception:  # noqa: BLE001
                        pass
                item["finished_at"] = time.time()
    except asyncio.CancelledError:
        raise
    except Exception as err:  # noqa: BLE001
        store.event("adb_refresh_error", f"自动重抓异常：{type(err).__name__}: {err}",
                    level="error")
    finally:
        job["running"] = False
        job["finished_at"] = time.time()
        job["summary"] = f"成功 {ok_count} 个，失败 {fail_count} 个"
        try:
            store.event("adb_refresh_done", f"自动重抓完成：{job['summary']}",
                        level="info" if not fail_count else "warning")
        except Exception:  # noqa: BLE001
            pass
        if job.get("started_by_job"):
            try:
                await set_capture("stop")
            except Exception:  # noqa: BLE001
                pass
