"""AES-CBC response decoding and the wx.10086.cn anti-bot fingerprint header.

Protocol constants are derived from the public repository
yahooor/cn-carrier-monitor (MIT), docs/协议基线.md section 5.
"""
from __future__ import annotations

import base64
import binascii
import random
import re
import time

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

WX_AES_KEY = b"1234123412ABCDEF"
WX_AES_IV = b"ABCDEF1234123412"
LRSBHBG8_VALUE = "ZS93dUFVa2kzaEpQSjM0SG55MUFDdz09"
FP_HEADER_NAME = "e76ccba5165fa9b4966ad82a0088e520"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: str) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> str:
    if not data or len(data) % 16:
        raise ValueError("ciphertext length is not a multiple of the block size")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(data) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()
    return plain.decode("utf-8")


def decrypt_payload(text: str, key: bytes = WX_AES_KEY,
                    iv: bytes = WX_AES_IV) -> str:
    """The portal returns hex- or base64-encoded AES-CBC ciphertext."""
    if not text:
        return text
    stripped = re.sub(r"\s+", "", text)
    candidates: list[bytes] = []
    if len(stripped) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", stripped):
        try:
            candidates.append(binascii.unhexlify(stripped))
        except (ValueError, binascii.Error):
            pass
    if len(stripped) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", stripped):
        try:
            padded = stripped.replace("-", "+").replace("_", "/")
            candidates.append(base64.b64decode(padded + "=" * (-len(padded) % 4)))
        except (ValueError, binascii.Error):
            pass
    for blob in candidates:
        try:
            return aes_cbc_decrypt(key, iv, blob)
        except (ValueError, UnicodeDecodeError):
            continue
    return text


def gen_fingerprint(ua: str = UA, screen_w: int = 1920,
                    screen_h: int = 1080) -> str:
    """Reproduce the portal's `e76ccba...` header (no hardware binding)."""
    bits: list[int] = []
    acc = 0
    for ch in ua:
        bits.insert(0, ord(ch) & 255)
        if len(bits) >= 4:
            chunk = 0
            for i in range(4):
                chunk |= bits[i] << (8 * i)
            acc ^= chunk
            bits = []
    if bits:
        chunk = 0
        for i, value in enumerate(bits):
            chunk |= value << (8 * i)
        acc ^= chunk
    acc &= 0xFFFFFFFF

    screen = str(screen_w * screen_h)
    screen_hex = (
        format(int(screen), "x")
        if re.match(r"\d{5,}", screen)
        else str(31242 * random.random()).replace(".", "")[:8]
    )
    rand = str(random.random()).replace(".", "")[:7] or "0"
    tail = "".join(str(random.randint(0, 9)) for _ in range(15))
    return "-".join([
        format(int(time.time() * 1000), "x"),
        rand,
        format(acc, "x"),
        screen_hex,
        tail,
    ])
