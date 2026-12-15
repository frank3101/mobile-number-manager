"""Enterprise WeChat application callback and text-message integration."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import struct
import secrets
import time
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlencode, urlsplit

import aiohttp
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DEFAULT_API_BASE = "https://qyapi.weixin.qq.com"
# 出口 IP 不在「可信IP」时企业微信返回的错误码
IP_DENIED_CODES = {60020, 60021}
_TOKEN_CACHE: dict[str, tuple[str, float]] = {}
_SEEN_MESSAGES: set[str] = set()


def app_config(store: Any) -> dict[str, str]:
    return {
        "corp_id": str(store.data.get("wecom_corp_id") or "").strip(),
        "agent_id": str(store.data.get("wecom_agent_id") or "").strip(),
        "secret": store.wecom_app_secret(),
        "token": store.wecom_app_token(),
        "aes_key": store.wecom_app_aes_key(),
        "allowed_users": str(store.data.get("wecom_allowed_users") or "").strip(),
        "admin_user": str(store.data.get("wecom_admin_user") or "").strip(),
        "api_base": _safe_api_base(store.data.get("wecom_api_base")),
        "proxy": _safe_proxy(store.wecom_proxy()),
    }


def _safe_proxy(raw: Any) -> str:
    try:
        return normalize_proxy(str(raw or ""))
    except ValueError:
        return ""


def _safe_api_base(raw: Any) -> str:
    try:
        return normalize_api_base(str(raw or ""))
    except ValueError:
        return ""


def normalize_api_base(value: str) -> str:
    """空值=直连官方；也可填云服务器中转，如 http://1.2.3.4/qyapi。"""
    raw = (value or "").strip().rstrip("/")
    if not raw:
        return ""
    if not raw.startswith(("http://", "https://")):
        raise ValueError("API 代理地址必须以 http:// 或 https:// 开头")
    return raw


def normalize_proxy(value: str) -> str:
    """正向代理（家里/云服务器上现成的 http 代理）。

    支持 http://47.112.14.225（自动补 :80）、http://user:pass@host:port。
    """
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("出站代理只支持 http:// 代理（socks5 需要额外依赖，未启用）")
    host = parsed.hostname
    if not host:
        raise ValueError("出站代理地址缺少主机，例如 http://47.112.14.225")
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default_port
    auth = ""
    if parsed.username:
        auth = parsed.username + (":" + (parsed.password or "") if parsed.password else "") + "@"
    return f"{parsed.scheme}://{auth}{host}:{port}"


def is_private_base(url: str) -> bool:
    """局域网 / 本机地址（企业微信服务器访问不到，不能当回调前缀）。"""
    host = (urlsplit(url).hostname or "").strip().lower()
    if not host or host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_private or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def mask_proxy(value: str) -> str:
    """回传前端时隐藏代理密码。"""
    raw = (value or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "已配置"
    if not parsed.hostname:
        return "已配置"
    if not parsed.username:
        return raw
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{parsed.username}:***@{parsed.hostname}{port}"


def exit_mode(cfg: dict[str, str]) -> str:
    """出站方式：proxy=正向代理 / relay=中转地址 / direct=直连官方。"""
    if str(cfg.get("proxy") or "").strip():
        return "proxy"
    if api_base(cfg) != DEFAULT_API_BASE:
        return "relay"
    return "direct"


def exit_label(cfg: dict[str, str]) -> str:
    mode = exit_mode(cfg)
    if mode == "proxy":
        return f"正向代理 {mask_proxy(cfg.get('proxy', ''))}"
    if mode == "relay":
        return f"经服务器 {api_base(cfg)}"
    return "直连 qyapi.weixin.qq.com"


def api_base(cfg: dict[str, str]) -> str:
    return str(cfg.get("api_base") or "").rstrip("/") or DEFAULT_API_BASE


def app_configured(store: Any) -> bool:
    cfg = app_config(store)
    return all(cfg[k] for k in ("corp_id", "agent_id", "secret", "token", "aes_key"))


def _signature(token: str, timestamp: str, nonce: str, encrypted: str = "") -> str:
    values = sorted([token, timestamp, nonce, encrypted])
    return hashlib.sha1("".join(values).encode()).hexdigest()


def verify_signature(cfg: dict[str, str], signature: str, timestamp: str,
                     nonce: str, encrypted: str = "") -> bool:
    expected = _signature(cfg["token"], timestamp, nonce, encrypted)
    return bool(signature) and hmac.compare_digest(expected, signature)


def decrypt_message(aes_key: str, encrypted: str) -> bytes:
    try:
        key = base64.b64decode(aes_key + "=", validate=True)
        if len(key) != 32:
            raise ValueError("AES Key 长度不正确")
        blob = base64.b64decode(encrypted, validate=True)
        if not blob or len(blob) % 16:
            raise ValueError("密文长度不正确")
        decipher = Cipher(algorithms.AES(key), modes.CBC(key[:16])).decryptor()
        padded = decipher.update(blob) + decipher.finalize()
        # 企业微信按 32 字节块做 PKCS7 填充，填充值可能是 17~32，
        # 不能用标准的 16 字节 unpadder（会误判为非法填充），这里手动校验。
        pad = padded[-1] if padded else 0
        if pad < 1 or pad > 32 or pad > len(padded) or padded[-pad:] != bytes([pad]) * pad:
            raise ValueError("填充校验失败")
        plain = padded[:-pad]
        if len(plain) < 20:
            raise ValueError("消息内容不完整")
        length = struct.unpack("!I", plain[16:20])[0]
        if length > len(plain) - 20:
            raise ValueError("消息长度校验失败")
        message = plain[20:20 + length]
        message.decode("utf-8")
        return message
    except Exception as err:
        raise ValueError(f"企业微信回调解密失败：{err}") from err


def encrypt_message(aes_key: str, message: str) -> str:
    key = base64.b64decode(aes_key + "=", validate=True)
    if len(key) != 32:
        raise ValueError("EncodingAESKey 长度不正确")
    raw = message.encode()
    framed = secrets.token_bytes(16) + struct.pack("!I", len(raw)) + raw + secrets.token_bytes(16)
    # 与官方一致：按 32 字节块填充，填充值 1~32
    pad = 32 - (len(framed) % 32)
    padded = framed + bytes([pad]) * pad
    cipher = Cipher(algorithms.AES(key), modes.CBC(key[:16])).encryptor()
    blob = cipher.update(padded) + cipher.finalize()
    return base64.b64encode(blob).decode()


def parse_callback_xml(raw: bytes) -> dict[str, str]:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as err:
        raise ValueError("企业微信回调 XML 无效") from err
    return {child.tag: child.text or "" for child in root}


def command_for_content(content: str) -> str:
    text = content.strip().replace(" ", "")
    if text in {"一键查询", "查询余额", "所有余额", "话费查询"}:
        return "balances"
    if text in {"余额不足", "余额不足查询", "欠费查询", "不足10元", "低余额"}:
        return "low"
    return ""


# 企业微信应用底部菜单（click 按钮），点击后回调到本面板
# 注意：企业微信限制按钮名称不超过 16 字节，中文最多 5 个字
MENU_BUTTONS = (
    {"type": "click", "name": "一键查询", "key": "BALANCE_ALL"},
    {"type": "click", "name": "余额不足", "key": "BALANCE_LOW"},
)
MENU_KEY_COMMANDS = {
    "BALANCE_ALL": "balances",
    "BALANCE_LOW": "low",
    "一键查询": "balances",
    "余额不足": "low",
    "余额不足查询": "low",
}


def command_for_key(event_key: str) -> str:
    """菜单 click 事件的 EventKey → 查询命令。"""
    return MENU_KEY_COMMANDS.get((event_key or "").strip(), "")


def menu_payload() -> dict[str, Any]:
    return {"button": [dict(item) for item in MENU_BUTTONS]}


async def create_app_menu(cfg: dict[str, str]) -> dict[str, Any]:
    """在企业微信自建应用里创建「一键查询 / 余额不足查询」两个菜单。"""
    if not cfg.get("agent_id"):
        raise ValueError("请先配置企业微信 AgentID")
    token = await get_access_token(cfg)
    query = urlencode({"access_token": token, "agentid": cfg["agent_id"]})
    result = await _api_post(cfg, "/cgi-bin/menu/create?" + query, menu_payload())
    if result.get("errcode") != 0:
        raise _api_error("部署企业微信菜单", result)
    return {"ok": True, "buttons": [item["name"] for item in MENU_BUTTONS]}


def allowed_user(cfg: dict[str, str], user: str) -> bool:
    raw = cfg.get("allowed_users") or ""
    allowed = {v.strip() for v in raw.replace("，", ",").replace("|", ",").split(",") if v.strip()}
    return not allowed or user in allowed


def format_balances(accounts: list[dict[str, Any]]) -> str:
    lines = []
    for account in sorted(accounts, key=lambda a: str(a.get("name") or "")):
        name = str(account.get("name") or "未命名")
        phone = str(account.get("phone") or "未填写")
        snapshot = account.get("snapshot") or {}
        balance = snapshot.get("balance")
        if balance is None:
            suffix = "暂无（查询异常）" if account.get("status") != "healthy" else "暂无"
        else:
            suffix = f"{float(balance):.2f}元"
        lines.append(f"【{name}】{phone}，余额：{suffix}")
    return "\n".join(lines) if lines else "暂无号码，请先在监控面板添加。"


def format_low_balances(accounts: list[dict[str, Any]]) -> str:
    low = []
    for account in accounts:
        balance = (account.get("snapshot") or {}).get("balance")
        if balance is not None and float(balance) < 10:
            low.append(account)
    if not low:
        return "暂无余额不足10元的手机号。"
    lines = []
    for account in sorted(low, key=lambda a: float((a.get("snapshot") or {}).get("balance") or 0)):
        balance = float((account.get("snapshot") or {}).get("balance") or 0)
        lines.append(f"【{account.get('name') or '未命名'}】，手机号：{account.get('phone')}，余额：{balance:.2f}元")
    return "\n".join(lines)


async def _api_post(cfg: dict[str, str], path: str, payload: dict[str, Any]) -> dict[str, Any]:
    timeout = aiohttp.ClientTimeout(total=15)
    url = api_base(cfg) + path
    proxy = str(cfg.get("proxy") or "").strip() or None
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, json=payload, proxy=proxy) as response:
                result = await response.json(content_type=None)
    except aiohttp.ClientHttpProxyError as err:
        raise ValueError(
            f"代理拒绝建立 HTTPS 隧道（HTTP {err.status}）：{mask_proxy(proxy or '')}"
            "｜该端口上的服务很可能不是标准转发代理，请改填「API 代理地址」走云服务器中转"
        ) from err
    except aiohttp.ClientError as err:
        if proxy:
            raise ValueError(
                f"出站代理不可用（{mask_proxy(proxy)}）：{err}"
                "｜请确认代理端口已放行，且代理允许访问 qyapi.weixin.qq.com"
            ) from err
        raise ValueError(f"连不上企业微信接口（{api_base(cfg)}）：{err}") from err
    if not isinstance(result, dict):
        raise ValueError("企业微信接口返回无效")
    return result


def _api_error(action: str, result: dict[str, Any]) -> ValueError:
    code = result.get("errcode")
    msg = str(result.get("errmsg") or code)
    if code in IP_DENIED_CODES:
        msg += ("｜出口 IP 不在「可信IP」内：请在应用设置里把「API 代理」填成云服务器中转地址"
                "（如 http://云服务器IP/qyapi），并把该 IP 加进企业微信后台的「企业可信IP」")
    return ValueError(f"{action}失败：{msg}")


async def get_access_token(cfg: dict[str, str]) -> str:
    if not all(cfg.get(k) for k in ("corp_id", "secret")):
        raise ValueError("请先配置企业微信 CorpID 和应用 Secret")
    cache_key = hashlib.sha256(
        (cfg["corp_id"] + ":" + cfg["secret"] + ":" + api_base(cfg)
         + ":" + str(cfg.get("proxy") or "")).encode()).hexdigest()
    cached = _TOKEN_CACHE.get(cache_key)
    if cached and cached[1] > time.time() + 120:
        return cached[0]
    result = await _api_post(cfg, "/cgi-bin/gettoken",
                             {"corpid": cfg["corp_id"], "corpsecret": cfg["secret"]})
    if result.get("errcode") != 0 or not result.get("access_token"):
        raise _api_error("获取企业微信 access_token", result)
    token = str(result["access_token"])
    _TOKEN_CACHE[cache_key] = (token, time.time() + int(result.get("expires_in") or 7200))
    return token


async def send_app_text(cfg: dict[str, str], user: str, content: str) -> None:
    if not cfg.get("agent_id"):
        raise ValueError("请先配置企业微信 AgentID")
    token = await get_access_token(cfg)
    result = await _api_post(cfg, "/cgi-bin/message/send?" + urlencode({"access_token": token}), {
        "touser": user, "msgtype": "text", "agentid": int(cfg["agent_id"]),
        "text": {"content": content}, "safe": 0,
    })
    if result.get("errcode") != 0:
        raise _api_error("企业微信消息发送", result)


async def check_api(cfg: dict[str, str]) -> dict[str, Any]:
    """拉一次 access_token，验证凭证与出口 IP 是否可用。"""
    token = await get_access_token(cfg)
    return {
        "ok": True,
        "api_base": api_base(cfg),
        "proxy": mask_proxy(cfg.get("proxy") or ""),
        "mode": exit_mode(cfg),
        "exit": exit_label(cfg),
        "token_masked": token[:6] + "…",
    }


def build_echo(cfg: dict[str, str], echostr: str) -> str:
    return decrypt_message(cfg["aes_key"], echostr).decode()
