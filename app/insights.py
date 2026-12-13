"""Derived account insights used by the dashboard and notifications."""
from __future__ import annotations

import calendar
from datetime import date
from typing import Any

OFFLINE_STATUSES = {
    "auth_expired", "network", "protocol_drift", "unknown", "maintenance",
    "rate_limited",
}
STATUS_LABELS = {
    "healthy": "正常",
    "pending": "等待查询",
    "auth_expired": "凭证失效",
    "maintenance": "运营商维护",
    "rate_limited": "登录频繁·冷却中",
    "network": "网络异常",
    "protocol_drift": "接口异常",
    "unknown": "未知错误",
    "disabled": "已停用",
}


def add_months(value: date, months: int) -> date:
    index = value.year * 12 + value.month - 1 + max(0, months)
    year, month_zero = divmod(index, 12)
    month = month_zero + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


def account_insights(account: dict[str, Any], warning_months: int = 1) -> dict[str, Any]:
    snapshot = account.get("snapshot") or {}
    balance = snapshot.get("balance")
    try:
        balance_num = float(balance) if balance is not None else None
    except (TypeError, ValueError):
        balance_num = None
    try:
        monthly_fee = float(account.get("monthly_fee") or 0)
    except (TypeError, ValueError):
        monthly_fee = 0.0

    months_left: float | None = None
    full_months: int | None = None
    available_until: str | None = None
    low_balance = False
    if balance_num is not None and monthly_fee > 0:
        months_left = round(max(0.0, balance_num) / monthly_fee, 2)
        full_months = int(max(0.0, balance_num) // monthly_fee)
        target = add_months(date.today(), full_months)
        available_until = f"{target.year}年{target.month}月"
        low_balance = balance_num < monthly_fee * (warning_months + 1)

    status = account.get("status") or "pending"
    offline = status in OFFLINE_STATUSES and account.get("enabled", True)
    return {
        "owner_name": str(account.get("owner_name") or ""),
        "monthly_fee": monthly_fee,
        "months_left": months_left,
        "full_months": full_months,
        "available_until": available_until,
        "low_balance": low_balance,
        "offline": offline,
        "status_label": STATUS_LABELS.get(status, status),
        "alert_level": "danger" if low_balance or status == "auth_expired" else (
            "warning" if offline or status == "pending" else "normal"),
    }
