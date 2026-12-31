FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# adb 客户端用于「自动重抓」：通过无线 ADB 控制专用手机开代理/冷启动 App。
RUN apt-get update \
    && (apt-get install -y --no-install-recommends adb \
        || apt-get install -y --no-install-recommends android-tools-adb) \
    && rm -rf /var/lib/apt/lists/*

COPY app/ ./app/
# 图标以 base64 文本入库，构建时还原为二进制（避免仓库内二进制文件）
RUN python -c "import base64,pathlib; d=pathlib.Path('app/static'); [( (d/n).write_bytes(base64.b64decode((d/(n+'.b64')).read_text())) if (d/(n+'.b64')).exists() else None) for n in ('icon.png','favicon.ico')]"
RUN mkdir -p /data && chmod 700 /data

EXPOSE 10086
VOLUME ["/data"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "10086"]
