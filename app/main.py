"""HTTP API, dashboard and scheduler for the multi-carrier balance monitor."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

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


class AccountUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=40)
    owner_name: str | None = Field(default=None, max_length=40)
    monthly_fee: float | None = Field(default=None, ge=0, le=100000)
    phone: str | None = Field(default=None, max_length=20)
    credential: str | None = Field(default=None, max_length=8000)
    password: str | None = Field(default=None, max_length=100)
    interval_minutes: int | None = Field(default=None, ge=30, le=1440)
    enabled: bool | None = None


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
    account = store.add_account(
        name=body.name or f"{LABELS[body.carrier]} {mask_phone(phone)}",
        carrier=body.carrier, phone=phone, credential=credential,
        password=body.password, owner_name=body.owner_name.strip(),
        monthly_fee=body.monthly_fee, interval_minutes=body.interval_minutes)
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
