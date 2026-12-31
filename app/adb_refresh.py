"""ADB-driven credential re-capture for dedicated Android phones.

Each mobile account can store the wireless-ADB address of the phone that holds
its SIM (``adb_address``).  For a refresh job the NAS temporarily routes that
phone's HTTP proxy to the capture container, cold-starts the China Mobile App,
waits until the mitmproxy addon has imported the fresh ``autoLogin`` envelope,
then clears the proxy again.  Everything here is best-effort shell control;
failures raise :class:`AdbError` with an actionable Chinese hint so the
dashboard can show the operator what to tap via remote control.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import xml.etree.ElementTree as ET
from typing import Any

from . import phonehub

ADB_BIN = os.getenv("ADB_BIN", "adb")
MOBILE_PACKAGE = os.getenv(
    "ADB_MOBILE_PACKAGE", "com.greenpoint.android.mc10086.activity")
DEFAULT_ADB_PORT = 5555

_ADDRESS_RE = re.compile(r"^(?P<host>[A-Za-z0-9][A-Za-z0-9._\-]{0,63})(?::(?P<port>\d{1,5}))?$")
_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
# 只点明确的登录按钮，绝不点「同意」类文字（会跳转协议页）。
LOGIN_TEXTS = ("一键登录", "本机号码", "同意并登录", "同意协议并登录", "立即登录")


class AdbError(RuntimeError):
    """ADB command or device interaction failed (message is user-facing)."""


def available() -> bool:
    """可用的手机控制方式：PhoneHub 已配置，或镜像自带 adb。"""
    return phonehub.enabled() or shutil.which(ADB_BIN) is not None


def via_phonehub() -> bool:
    """当前是否把手机操作交给 PhoneHub（局域网群控平台）。"""
    return phonehub.enabled()


def normalize_address(raw: str) -> str:
    """Validate ``host`` / ``host:port`` and default the port to 5555."""
    value = str(raw or "").strip()
    if value.lower().startswith("adb://"):
        value = value[6:]
    value = value.rstrip("/")
    match = _ADDRESS_RE.match(value)
    if not match:
        raise ValueError("ADB 地址格式应为 IP 或 IP:端口，例如 192.168.31.101:5555")
    host = match.group("host")
    port = int(match.group("port") or DEFAULT_ADB_PORT)
    if not 1 <= port <= 65535:
        raise ValueError("ADB 端口必须在 1~65535 之间")
    return f"{host}:{port}"


async def _run(args: list[str], timeout: float = 15) -> tuple[int, str]:
    """Run an adb client command; never raises on non-zero exit code."""
    env = dict(os.environ)
    env.setdefault("HOME", "/root")
    try:
        proc = await asyncio.create_subprocess_exec(
            ADB_BIN, *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
        )
    except FileNotFoundError as exc:
        raise AdbError("当前镜像未安装 adb，请更新到包含 adb 的最新镜像") from exc
    except OSError as exc:
        raise AdbError(f"无法运行 adb：{exc}") from exc
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        raise AdbError(f"adb 命令超时（{timeout:.0f}s）：{' '.join(args[:2])}") from exc
    text = (out or b"").decode("utf-8", "replace").strip()
    return proc.returncode or 0, text


def _first_line(text: str) -> str:
    for line in (text or "").splitlines():
        line = line.strip()
        if line and not line.startswith("*"):
            return line
    return ""


def _connect_hint(output: str) -> str:
    low = (output or "").lower()
    if "refused" in low:
        return ("ADB 连接被拒绝：手机上的无线调试/ADB 端口没开，"
                "请在开发者选项里重新打开无线调试（或重新执行 adb tcpip 5555）")
    if "unauthorized" in low or "authentication" in low:
        return "ADB 未授权：请在手机上点「允许 USB 调试」（勾选始终允许）后再试"
    if any(k in low for k in ("no route", "timed out", "unreachable", "cannot connect",
                              "failed to connect", "host is down", "connection reset")):
        return ("连不上手机 ADB：请确认 ADB 地址正确、手机与 NAS 在同一局域网、"
                "手机未休眠断网（保持充电与 WiFi 常连）")
    return f"ADB 连接失败：{(_first_line(output) or '手机无响应')[:120]}"


def _same_device(device: dict[str, Any], address: str) -> bool:
    serial = str(device.get("serial") or "").strip()
    if serial == address:
        return True
    # PhoneHub 无线调试随机端口时台账序列号统一显示为 IP:5555，这里按 IP 兜底
    host = address.rsplit(":", 1)[0]
    return str(device.get("ip") or "").strip() == host and address.endswith(":5555")


async def _connect_via_phonehub(address: str) -> str:
    try:
        devices = await phonehub.devices()
        device = next((d for d in devices if _same_device(d, address)), None)
        if device is None or str(device.get("state") or "") != "device":
            # 台账里没有或显示离线时，先让 PhoneHub 立刻巡检重连一次再下结论
            await phonehub.reconnect()
            devices = await phonehub.devices()
            device = next((d for d in devices if _same_device(d, address)), None)
    except phonehub.PhoneHubError as err:
        raise AdbError(str(err)) from err
    if device is None:
        raise AdbError(
            f"PhoneHub 里找不到编号/地址为 {address} 的手机：请在 PhoneHub 设备台账里添加这台手机，"
            "或在本号码的「编辑」里改填 ADB 地址")
    state = str(device.get("state") or "")
    if state != "device":
        if state == "unauthorized":
            raise AdbError(
                "手机 ADB 未授权（PhoneHub 显示 unauthorized）：请在手机上点「允许 USB 调试」并勾选始终允许")
        raise AdbError(
            "PhoneHub 显示这台手机离线（offline）：请确认手机开着 WiFi、保持充电，且无线调试已开启")
    model = str(device.get("model") or "")
    if not model:
        model = _first_line(await shell(address, "getprop ro.product.model", timeout=8))
    return model


async def connect(address: str) -> str:
    """Connect to a wireless ADB device and return its model name."""
    address = normalize_address(address)
    if phonehub.enabled():
        return await _connect_via_phonehub(address)
    _, out = await _run(["connect", address], timeout=12)
    low = out.lower()
    if "connected to" not in low and "already connected" not in low:
        raise AdbError(_connect_hint(out))
    _, state = await _run(["-s", address, "get-state"], timeout=8)
    state_low = state.lower()
    if "unauthorized" in state_low or "unauthorized" in low:
        raise AdbError("ADB 未授权：请在手机上点「允许 USB 调试」（勾选始终允许）后再试")
    if state_low.strip() != "device":
        raise AdbError("ADB 设备状态异常（" + ((_first_line(state) or "无响应")[:80])
                       + "），请确认手机已开启无线调试且与 NAS 在同一局域网")
    _, model = await _run(["-s", address, "shell", "getprop ro.product.model"], timeout=8)
    return _first_line(model)


async def shell(address: str, command: str, timeout: float = 15) -> str:
    """Run a shell command on the device and return its combined output."""
    if phonehub.enabled():
        try:
            return await phonehub.shell(normalize_address(address), command, timeout=timeout)
        except phonehub.PhoneHubError as err:
            raise AdbError(str(err)) from err
    _, out = await _run(["-s", address, "shell", command], timeout=timeout)
    return out


async def _shell_last_line(address: str, command: str, timeout: float = 10) -> str:
    out = await shell(address, command, timeout=timeout)
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return lines[-1] if lines else ""


async def set_proxy(address: str, proxy: str) -> None:
    """Route the phone's global HTTP proxy to the capture container."""
    address = normalize_address(address)
    await shell(address, f"settings put global http_proxy {proxy}")
    got = await _shell_last_line(address, "settings get global http_proxy")
    if got.lower() != proxy.lower():
        raise AdbError(
            f"设置手机代理失败（读回 {got or '空'}），手机可能限制了 ADB 修改系统设置")


async def clear_proxy(address: str) -> None:
    """Remove the temporary HTTP proxy (safe to call even if it was never set)."""
    await shell(address, "settings put global http_proxy :0")


async def wake(address: str) -> None:
    """Wake the screen and dismiss a swipe-only keyguard (best effort)."""
    await shell(address, "input keyevent KEYCODE_WAKEUP", timeout=8)
    await shell(address, "wm dismiss-keyguard", timeout=8)
    await asyncio.sleep(0.5)


async def force_stop(address: str) -> None:
    await shell(address, f"am force-stop {MOBILE_PACKAGE}", timeout=8)


async def launch(address: str) -> None:
    """Cold-start the China Mobile App through the launcher intent."""
    out = await shell(
        address, f"monkey -p {MOBILE_PACKAGE} -c android.intent.category.LAUNCHER 1",
        timeout=15)
    low = out.lower()
    if "no activities found" in low or "monkey aborted" in low:
        raise AdbError(
            f"手机上没有找到中国移动 App（包名 {MOBILE_PACKAGE}），请确认已安装正式版")
    if "events injected" not in low:
        raise AdbError(f"启动中国移动 App 失败：{(_first_line(out) or '无输出')[:100]}")


async def _ui_dump(address: str) -> list[dict[str, Any]]:
    """Dump the current UI hierarchy, keeping the attributes needed for tapping."""
    await shell(address, "uiautomator dump /sdcard/adb_ui.xml", timeout=18)
    raw = await shell(address, "cat /sdcard/adb_ui.xml", timeout=10)
    start = raw.find("<?xml")
    if start < 0:
        start = raw.find("<hierarchy")
    if start < 0:
        return []
    raw = raw[start:]
    end = raw.rfind(">")
    if end < 0:
        return []
    try:
        root = ET.fromstring(raw[:end + 1])
    except ET.ParseError:
        return []
    nodes: list[dict[str, Any]] = []
    for node in root.iter("node"):
        match = _BOUNDS_RE.match(node.get("bounds") or "")
        if not match:
            continue
        x1, y1, x2, y2 = (int(v) for v in match.groups())
        nodes.append({
            "text": ((node.get("text") or "") + " " + (node.get("content-desc") or "")).strip(),
            "cls": node.get("class") or "",
            "checkable": str(node.get("checkable") or "").lower() == "true",
            "checked": str(node.get("checked") or "").lower() == "true",
            "x": (x1 + x2) // 2,
            "y": (y1 + y2) // 2,
        })
    return nodes


def _ui_login_button(nodes: list[dict[str, Any]]) -> dict[str, Any] | None:
    for keyword in LOGIN_TEXTS:
        for node in nodes:
            if keyword in node["text"]:
                return node
    return None


async def _ui_nodes(address: str) -> list[tuple[str, int, int]]:
    return [(n["text"], n["x"], n["y"]) for n in await _ui_dump(address) if n["text"]]


async def tap_login(address: str) -> str:
    """Best-effort tap of the one-key login button; returns the tapped text.

    新版登录页默认不勾选用户协议，直接点「一键登录」只会弹提示，所以先勾选
    界面上的复选框（checkable 且未选中），再点登录按钮。
    """
    try:
        nodes = await _ui_dump(address)
    except AdbError:
        return ""
    hit = _ui_login_button(nodes)
    if hit is None:
        return ""
    for node in nodes:
        if node["checkable"] and not node["checked"]:
            await shell(address, f"input tap {node['x']} {node['y']}", timeout=8)
            await asyncio.sleep(0.4)
            break
    await shell(address, f"input tap {hit['x']} {hit['y']}", timeout=8)
    return hit["text"][:30]


async def test_device(address: str) -> dict[str, Any]:
    """Connectivity probe used by the dashboard's 「测试」 button."""
    addr = normalize_address(address)
    model = await connect(addr)
    android = await _shell_last_line(addr, "getprop ro.build.version.release")
    pkg = await shell(addr, f"pm path {MOBILE_PACKAGE}", timeout=12)
    if "package:" not in pkg:
        raise AdbError(
            f"ADB 已连通（{model or '未知机型'}），但没找到中国移动 App（包名 {MOBILE_PACKAGE}）")
    power = await shell(addr, "dumpsys power | grep -m1 'mWakefulness='", timeout=10)
    proxy = await _shell_last_line(addr, "settings get global http_proxy")
    return {
        "address": addr,
        "model": model,
        "android": android,
        "awake": "Awake" in power,
        "proxy": "" if proxy.lower() in ("null", ":0") else proxy,
    }


CERT_DEST = "/sdcard/Download/mitmproxy-ca-cert.crt"


async def push_cert(address: str, cert_path: str) -> str:
    """Push the mitmproxy CA to the phone and open the security settings page."""
    addr = normalize_address(address)
    await connect(addr)
    if phonehub.enabled():
        try:
            remote = await phonehub.push_file(addr, cert_path)
        except phonehub.PhoneHubError as err:
            raise AdbError(str(err)) from err
        await shell(addr, "am start -a android.settings.SECURITY_SETTINGS", timeout=10)
        return remote
    rc, out = await _run(["-s", addr, "push", cert_path, CERT_DEST], timeout=25)
    if rc != 0 and "pushed" not in out.lower() and "skipped" not in out.lower():
        raise AdbError(f"推送证书失败：{(_first_line(out) or '未知错误')[:100]}")
    await shell(addr, "am start -a android.settings.SECURITY_SETTINGS", timeout=10)
    return CERT_DEST
