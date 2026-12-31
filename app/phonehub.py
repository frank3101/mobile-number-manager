"""PhoneHub（局域网多机控制平台）客户端。

手机已经在 PhoneHub（phone-control 容器）里接入并保持在线时，自动重抓不再
自己跑 ``adb connect``（容器与 PhoneHub 的 ADB 密钥不同，会被手机判成
unauthorized），而是把「设代理 / 冷启动 App / 点击一键登录 / 读界面」这些
操作通过 PhoneHub 的 HTTP 接口下发。

通过环境变量启用（两个都填才生效）：

``PHONEHUB_URL``   如 ``https://192.168.31.200:16666``（PhoneHub 默认自签证书）
``PHONEHUB_TOKEN`` 即 PhoneHub 的登录密码（``HUB_PASSWORD``）
``PHONEHUB_VERIFY_TLS`` 设为 ``true`` 时校验 HTTPS 证书（默认不校验自签证书）
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp


class PhoneHubError(RuntimeError):
    """PhoneHub 调用失败（消息可直接展示给用户）。"""


def _url() -> str:
    return os.getenv("PHONEHUB_URL", "").strip().rstrip("/")


def _token() -> str:
    return os.getenv("PHONEHUB_TOKEN", "").strip()


def url() -> str:
    """当前配置的 PhoneHub 地址（未配置时为空）。"""
    return _url()


def enabled() -> bool:
    """是否配置了 PhoneHub 接管手机操作。"""
    return bool(_url() and _token())


def host() -> str:
    """PhoneHub 地址里的主机名（一般就是 NAS 的局域网 IP）。"""
    url = _url()
    if not url:
        return ""
    if "://" not in url:
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").strip("[]")
    except ValueError:
        return ""


def _verify_tls() -> bool:
    return os.getenv("PHONEHUB_VERIFY_TLS", "").strip().lower() in ("1", "true", "yes", "on")


def normalize_url(raw: str) -> str:
    """校验并规范化 PhoneHub 地址（缺协议默认补 https://）。"""
    value = str(raw or "").strip().rstrip("/")
    if not value:
        return ""
    if "://" not in value:
        value = "https://" + value
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("PhoneHub 地址格式应为 http(s)://IP:端口，例如 https://192.168.31.200:16666")
    return value


def _connector() -> aiohttp.TCPConnector:
    return aiohttp.TCPConnector(ssl=None if _verify_tls() else False)


def _hint(exc: BaseException) -> str:
    text = (str(exc) or type(exc).__name__).strip()
    low = text.lower()
    if any(k in low for k in ("refused", "timed out", "timeout", "unreachable",
                              "no route", "connect", "cannot connect", "name or service")):
        return (f"连不上 PhoneHub（{_url() or '未配置'}）：请确认 PhoneHub 容器在运行，"
                f"地址端口正确且与号码管理面板在同一局域网（{text[:80]}）")
    return f"PhoneHub 请求失败：{text[:120]}"


async def _request(method: str, path: str, *, json_body: dict[str, Any] | None = None,
                   timeout: float = 20) -> Any:
    base, token = _url(), _token()
    if not base or not token:
        raise PhoneHubError("未配置 PhoneHub：请设置环境变量 PHONEHUB_URL 与 PHONEHUB_TOKEN")
    try:
        async with aiohttp.ClientSession(
                connector=_connector(),
                timeout=aiohttp.ClientTimeout(total=timeout)) as session:
            async with session.request(
                    method, f"{base}{path}", params={"token": token}, json=json_body) as resp:
                text = await resp.text()
                if resp.status >= 400:
                    raise PhoneHubError(
                        f"PhoneHub 返回 HTTP {resp.status}：{(text or '').strip()[:160]}")
    except PhoneHubError:
        raise
    except Exception as exc:  # noqa: BLE001 - aiohttp 异常统一转成人话
        raise PhoneHubError(_hint(exc)) from exc
    if not text:
        return {}
    try:
        return json.loads(text)
    except ValueError as exc:
        raise PhoneHubError(
            f"PhoneHub 返回的不是 JSON（可能地址填成了别的服务）：{(text or '').strip()[:80]}") from exc


async def devices() -> list[dict[str, Any]]:
    """读取 PhoneHub 当前设备台账（含在线状态、机型、电量）。"""
    data = await _request("GET", "/api/state", timeout=12)
    items = data.get("devices") if isinstance(data, dict) else None
    return items if isinstance(items, list) else []


async def reconnect() -> None:
    """让 PhoneHub 立刻巡检并重连全部手机。"""
    await _request("POST", "/api/reconnect", timeout=40)


async def shell(serial: str, command: str, timeout: float = 15) -> str:
    """在指定 PhoneHub 手机上执行 shell 命令，返回输出文本。"""
    serial = str(serial or "").strip()
    data = await _request("POST", "/api/shell",
                          json_body={"serials": [serial], "command": command},
                          timeout=max(float(timeout), 10) + 15)
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, dict) or serial not in results:
        raise PhoneHubError("PhoneHub 没有返回这台手机的执行结果（手机可能已离线）")
    return str(results.get(serial) or "")


async def push_file(serial: str, local_path: str) -> str:
    """把本地文件推到手机（PhoneHub 统一放到 /sdcard/Download/PhoneHub），返回手机路径。"""
    base, token = _url(), _token()
    if not base or not token:
        raise PhoneHubError("未配置 PhoneHub：请设置环境变量 PHONEHUB_URL 与 PHONEHUB_TOKEN")
    path = Path(local_path)
    if not path.is_file():
        raise PhoneHubError(f"要推送的文件不存在：{path.name}")
    form = aiohttp.FormData()
    form.add_field("serials", json.dumps([serial]))
    form.add_field("file", path.read_bytes(), filename=path.name,
                   content_type="application/octet-stream")
    try:
        async with aiohttp.ClientSession(
                connector=_connector(),
                timeout=aiohttp.ClientTimeout(total=45)) as session:
            async with session.post(f"{base}/api/push", params={"token": token},
                                    data=form) as resp:
                text = await resp.text()
                if resp.status >= 400:
                    raise PhoneHubError(
                        f"PhoneHub 推送文件失败（HTTP {resp.status}）：{(text or '').strip()[:120]}")
    except PhoneHubError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise PhoneHubError(_hint(exc)) from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise PhoneHubError("PhoneHub 推送文件返回格式异常") from exc
    result = str((data.get("results") or {}).get(serial) or "")
    if not result.startswith("OK"):
        raise PhoneHubError(f"PhoneHub 推送文件失败：{result[:120] or '无返回'}")
    if "→" in result:
        return result.split("→", 1)[1].strip()
    return f"/sdcard/Download/PhoneHub/{path.name}"
