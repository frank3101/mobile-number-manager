"""Control the capture container through the host Docker socket.

Works only when the app runs in Docker with /var/run/docker.sock mounted.
On Windows local runs (no socket) every function returns a clear 'unavailable'
state so the UI can degrade gracefully instead of throwing an error.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import aiohttp

SOCKET_PATH = os.getenv("DOCKER_SOCKET", "/var/run/docker.sock")
CAPTURE_CONTAINER = os.getenv("CAPTURE_CONTAINER", "mobile-number-manager-capture")
_BASE = "http://docker"


def docker_available() -> bool:
    return Path(SOCKET_PATH).exists()


async def _docker(method: str, path: str, *, payload: dict[str, Any] | None = None) -> tuple[int, Any]:
    connector = aiohttp.UnixConnector(path=SOCKET_PATH)
    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        async with session.request(method, f"{_BASE}{path}", json=payload) as resp:
            text = await resp.text()
            try:
                data = __import__("json").loads(text) if text else None
            except ValueError:
                data = text[:300]
            return resp.status, data


def _unavailable() -> dict[str, Any]:
    return {
        "available": False,
        "state": "unavailable",
        "running": False,
        "message": "当前不是 Docker 环境（未检测到 docker.sock）。请在飞牛 NAS 的 Docker 部署中使用此按钮。",
    }


async def capture_status() -> dict[str, Any]:
    """Return running state of the capture container."""
    if not docker_available():
        return _unavailable()
    try:
        status, data = await _docker("GET", f"/containers/{CAPTURE_CONTAINER}/json")
    except (OSError, aiohttp.ClientError, TimeoutError):
        return {
            "available": False,
            "state": "error",
            "running": False,
            "message": "无法连接 Docker 服务，请检查 /var/run/docker.sock 是否正确挂载。",
        }
    if status == 404:
        return {
            "available": True,
            "state": "missing",
            "running": False,
            "message": "抓包容器尚未创建，请在 NAS 执行一次 docker compose up -d。",
        }
    if status != 200:
        return {
            "available": True,
            "state": "error",
            "running": False,
            "message": f"Docker 返回 HTTP {status}",
        }
    state = (data or {}).get("State") or {}
    running = bool(state.get("Running"))
    return {
        "available": True,
        "state": "running" if running else "stopped",
        "running": running,
        "message": "抓包容器运行中" if running else "抓包容器已停止",
    }


async def set_capture(action: str) -> dict[str, Any]:
    """Start or stop the capture container."""
    if action not in ("start", "stop"):
        raise ValueError("action must be 'start' or 'stop'")
    if not docker_available():
        return _unavailable()
    try:
        status, data = await _docker("POST", f"/containers/{CAPTURE_CONTAINER}/{action}")
    except (OSError, aiohttp.ClientError, TimeoutError) as err:
        return {
            "available": False,
            "state": "error",
            "running": False,
            "message": f"操作失败：{type(err).__name__}",
        }
    # Docker returns 204 for start, 204 for stop, 304 if already in target state.
    if status == 404:
        return {
            "available": True,
            "state": "missing",
            "running": False,
            "message": "抓包容器不存在，请在 NAS 执行 docker compose up -d。",
        }
    if status not in (200, 204, 304):
        detail = data if isinstance(data, str) else f"HTTP {status}"
        return {"available": True, "state": "error", "running": False,
                "message": f"操作失败：{detail}"}
    return await capture_status()
