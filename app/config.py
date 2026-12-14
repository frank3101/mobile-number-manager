"""Environment driven configuration.

All values can be overridden through docker-compose.yml environment block.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        value = default
    return max(minimum, min(maximum, value))


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path(os.getenv("DATA_DIR", "/data"))
    state_file: Path = data_dir / "state.json"
    interval_minutes: int = _int("INTERVAL_MINUTES", 60, 30, 1440)
    request_timeout: int = _int("REQUEST_TIMEOUT", 25, 5, 120)
    proxy: str = os.getenv("PROXY", "").strip()
    api_token: str = os.getenv("API_TOKEN", "").strip()
    state_key: str = os.getenv("STATE_KEY", "").strip()
    # 导入 App 凭证后，延迟多少秒才发起首次查询。
    # 手机端那次登录刚消耗过 autoLogin，同一公网出口秒级再请求会被移动判定
    # 为「登录请求过于频繁」(233031)，所以默认等 10 分钟再查。
    import_query_delay: int = _int("IMPORT_QUERY_DELAY", 600, 0, 7200)
    host: str = os.getenv("HOST", "0.0.0.0")
    port: int = _int("PORT", 10086, 1, 65535)

    @property
    def interval_seconds(self) -> int:
        return self.interval_minutes * 60


settings = Settings()
