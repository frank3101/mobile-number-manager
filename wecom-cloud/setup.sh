#!/bin/bash
# 云服务器一键安装「企微 API 出站中转」（需 root）
# 把本目录三个文件放到云服务器同一目录后执行： sudo bash setup.sh
# 只占 8080，不碰 80 端口上已有的微信代理
set -e
cd "$(dirname "$0")"

mkdir -p /opt/wecom-relay
cp wecom_relay.py /opt/wecom-relay/
cp wecom-relay.service /etc/systemd/system/wecom-relay.service

systemctl daemon-reload
systemctl enable wecom-relay
systemctl restart wecom-relay

sleep 1
echo "----------------------------------------"
systemctl status wecom-relay --no-pager -l | head -12
echo "本机出口 IP（填到企业微信「企业可信IP」）:"
curl -s --max-time 8 https://ifconfig.me || curl -s --max-time 8 https://api.ipify.org
echo ""
echo "自检: curl http://127.0.0.1:\${RELAY_PORT:-8080}/health"
