"""Enterprise WeChat application callback and text-message integration."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import secrets
import time
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlencode

import aiohttp
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

API_BASE = "https://qyapi.weixin.qq.com/cgi-bin"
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
    }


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
        decipher = Cipher(algorithms.AES(key), modes.CBC(key[:16])).decryptor()
        padded = decipher.update(blob) + decipher.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        if len(plain) < 20:
            raise ValueError("消息内容不完整")
        length = struct.unpack("!I", plain[16:20])[0]
        message = plain[20:20 + length]
        if len(message) != length:
            raise ValueError("消息长度校验失败")
        return message
    except Exception as err:
        raise ValueError("企业微信回调解密失败，请检查 EncodingAESKey") from err


def encrypt_message(aes_key: str, message: str) -> str:
    key = base64.b64decode(aes_key + "=", validate=True)
    if len(key) != 32:
        raise ValueError("EncodingAESKey 长度不正确")
    raw = message.encode()
    framed = secrets.token_bytes(16) + struct.pack("!I", len(raw)) + raw + secrets.token_bytes(16)
    padded = padding.PKCS7(128).padder()
    padded_data = padded.update(framed) + padded.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(key[:16])).encryptor()
    blob = cipher.update(padded_data) + cipher.finalize()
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


def allowed_user(cfg: dict[str, str], user: str) -> bool:
    raw = cfg.get("allowed_users") or ""
    allowed = {v.strip() for v in raw.replace("，", ",").replace("|", ",").split(",") if v.strip()}
    return not allowed or user in allowed


def format_balances(accounts: list[dict[str, Any]]) -> str:
    lines = []
    for account in sorted(accounts, key=lambda a: str(a.get("name") or "")):
        phone = str(account.get("phone") or "未填写")
        snapshot = account.get("snapshot") or {}
        balance = snapshot.get("balance")
        if balance is None:
            suffix = "暂无（查询异常）" if account.get("status") != "healthy" else "暂无"
        else:
            suffix = f"{float(balance):.2f}元"
        lines.append(f"{phone}，余额：{suffix}")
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


async def _api_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    timeout = aiohttp.ClientTimeout(total=15)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.post(f"{API_BASE}{path}", json=payload) as response:
            result = await response.json(content_type=None)
    if not isinstance(result, dict):
        raise ValueError("企业微信接口返回无效")
    return result


async def get_access_token(cfg: dict[str, str]) -> str:
    if not all(cfg.get(k) for k in ("corp_id", "secret")):
        raise ValueError("请先配置企业微信 CorpID 和应用 Secret")
    cache_key = hashlib.sha256((cfg["corp_id"] + ":" + cfg["secret"]).encode()).hexdigest()
    cached = _TOKEN_CACHE.get(cache_key)
    if cached and cached[1] > time.time() + 120:
        return cached[0]
    result = await _api_post("/gettoken", {"corpid": cfg["corp_id"], "corpsecret": cfg["secret"]})
    if result.get("errcode") != 0 or not result.get("access_token"):
        raise ValueError(f"获取企业微信 access_token 失败：{result.get('errmsg') or result.get('errcode')}")
    token = str(result["access_token"])
    _TOKEN_CACHE[cache_key] = (token, time.time() + int(result.get("expires_in") or 7200))
    return token


async def send_app_text(cfg: dict[str, str], user: str, content: str) -> None:
    if not cfg.get("agent_id"):
        raise ValueError("请先配置企业微信 AgentID")
    token = await get_access_token(cfg)
    result = await _api_post("/message/send?" + urlencode({"access_token": token}), {
        "touser": user, "msgtype": "text", "agentid": int(cfg["agent_id"]),
        "text": {"content": content}, "safe": 0,
    })
    if result.get("errcode") != 0:
        raise ValueError(f"企业微信消息发送失败：{result.get('errmsg') or result.get('errcode')}")


def build_echo(cfg: dict[str, str], echostr: str) -> str:
    return decrypt_message(cfg["aes_key"], echostr).decode()
