"""Enterprise WeChat group robot notifications with persisted deduplication."""
from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlparse

import aiohttp

from .insights import account_insights
from .store import Store


def valid_webhook(value: str) -> bool:
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return (parsed.scheme == "https" and parsed.hostname == "qyapi.weixin.qq.com"
            and parsed.path == "/cgi-bin/webhook/send" and bool(parsed.query))


async def send_wecom(webhook: str, content: str) -> None:
    if not valid_webhook(webhook):
        raise ValueError("请输入完整的企业微信机器人 Webhook 地址")
    payload = {"msgtype": "markdown", "markdown": {"content": content}}
    timeout = aiohttp.ClientTimeout(total=15)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.post(webhook, json=payload) as response:
            result = await response.json(content_type=None)
    if result.get("errcode") != 0:
        raise ValueError(f"企业微信发送失败：{result.get('errmsg') or result.get('errcode')}")


def _cooldown_key(account: dict[str, Any], kind: str) -> str:
    return f"{account.get('id')}:{kind}:{time.strftime('%Y-%m')}"


def _due(store: Store, key: str) -> bool:
    state = store.data.setdefault("notification_state", {})
    try:
        hours = float(store.data.get("wecom_cooldown_hours") or 6)
    except (TypeError, ValueError):
        hours = 6
    return time.time() - float(state.get(key) or 0) >= max(1, hours) * 3600


def _mark_sent(store: Store, key: str) -> None:
    store.data.setdefault("notification_state", {})[key] = time.time()
    store.save()


def build_account_message(account: dict[str, Any], kind: str,
                          warning_months: int = 1) -> str:
    view = account
    insight = account_insights(view, warning_months)
    name = view.get("name") or view.get("phone") or "未命名号码"
    phone = str(view.get("phone") or "")
    masked = phone[:3] + "****" + phone[-4:] if len(phone) >= 7 else phone
    owner = view.get("owner_name") or "未填写"
    snapshot = view.get("snapshot") or {}
    balance = snapshot.get("balance")
    balance_text = f"¥{float(balance):.2f}" if balance is not None else "暂无"
    if kind == "offline":
        title = "⚠️ 号码查询掉线提醒"
        detail = f"状态：{insight['status_label']}\n错误：{view.get('last_error') or '无'}"
    else:
        title = "⚠️ 手机余额不足提醒"
        detail = (f"月租：¥{insight['monthly_fee']:.2f}\n"
                  f"预计可用至：{insight['available_until'] or '无法计算'}\n"
                  f"约可支撑：{insight['months_left'] if insight['months_left'] is not None else '--'} 个月")
    return (f"## {title}\n> 备注：**{name}**\n> 手机号：{masked}\n"
            f"> 实名人：{owner}\n> 余额：**{balance_text}**\n{detail}")


async def notify_account(store: Store, account: dict[str, Any]) -> None:
    if not store.data.get("wecom_enabled"):
        return
    if account.get("status") == "rate_limited":
        # 风控冷却属暂时状态，不发掉线预警，避免被误读成掉号。
        return
    webhook = store.wecom_webhook()
    if not webhook:
        return
    warning_months = int(store.data.get("wecom_warning_months") or 1)
    insight = account_insights(account, warning_months)
    kind = "offline" if insight["offline"] else ("low_balance" if insight["low_balance"] else "")
    if not kind:
        return
    key = _cooldown_key(account, kind)
    if not _due(store, key):
        return
    content = build_account_message(account, kind, warning_months)
    try:
        await send_wecom(webhook, content)
    except Exception as err:
        store.event("wecom_notification_failed", str(err), level="warning")
        return
    _mark_sent(store, key)
    store.event("wecom_notification_sent", f"{account.get('name') or account.get('phone')} {kind}")
