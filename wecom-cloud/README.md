# 企业微信互通 · 出站中转（路 A：回调走 Lucky）

两个方向彻底分开：

```
① 回调（入站）：企业微信 ──> Lucky（你家动态公网 IP）──> NAS 面板 :10086/api/wecom/callback
② 调用（出站）：NAS ──> 云服务器 :8080/qyapi/... ──> qyapi.weixin.qq.com
                              出口 IP = 47.112.14.225 = 企业微信「企业可信IP」
```

云服务器**只承担 ②**：一个几百行的 Python 脚本，占 8080，不碰 80 上的微信代理，
不需要 SSH 隧道，NAS 上不用装任何东西。

## 0. 先试「不装中转」

80 端口上那个微信代理如果支持 `CONNECT`（标准 HTTP 转发代理都支持），
**什么都不用装**：面板第 3 步「出站代理」填 `http://47.112.14.225`（不写端口就是 80），
「API 中转地址」留空，直接点「检测连通」。

先在 NAS 上验一条：

```bash
docker exec -i mobile-number-manager python - <<'PY'
import asyncio, aiohttp
async def main():
    async with aiohttp.ClientSession() as s:
        async with s.post("https://qyapi.weixin.qq.com/cgi-bin/gettoken",
                          json={"corpid": "x", "corpsecret": "y"},
                          proxy="http://47.112.14.225", timeout=15) as r:
            print(r.status, (await r.text())[:120])
asyncio.run(main())
PY
```

- 返回 `200 {"errcode":40013,...}` → 隧道通了（凭证是我瞎填的，40013 正常）→ 走上面这条路，下面第 1 节全部跳过。
- 返回 `403` / `405` / `Proxy CONNECT aborted` / 超时 → 那个端口不是通用转发代理，按第 1 节装中转。

## 1. 云服务器（只装出站中转）

```bash
# 上传本目录三个文件
scp wecom_relay.py wecom-relay.service setup.sh root@47.112.14.225:/root/wecom/
ssh root@47.112.14.225 'cd /root/wecom && bash setup.sh'
```

- 80 端口继续给微信代理，中转固定监听 **8080**。
- 安全组放行 **TCP 8080**（建议只放行你家宽带的出口 IP；至少不要对全网无脑开放）。
- 自检：`curl http://47.112.14.225:8080/health` → `ok`
- `setup.sh` 会打印本机出口 IP，就是填进「企业可信IP」的那个。

## 2. 企业微信后台

| 位置 | 值 |
|---|---|
| 应用 → 接收消息 → URL | `http://Lucky的域名:端口/api/wecom/callback`（如 `http://mobilie.cyx828.top:8888/api/wecom/callback`） |
| Token / EncodingAESKey | 应用里随机生成，与面板填一致 |
| 开发者接口 → 企业可信IP | `47.112.14.225`（只填 IP，不带端口） |

非 80 端口要在 URL 里带端口号，这是企业微信允许的。

## 3. 面板「企业微信互通」

| 字段 | 值 |
|---|---|
| CorpID / AgentID / Secret | 自建应用详情页 |
| 回调 Token / EncodingAESKey | 同上，两边一致 |
| 公网访问前缀 | `http://mobilie.cyx828.top:8888`（用来生成回调地址，方便复制） |
| **出站代理** | `http://47.112.14.225`（走现成代理时填这个，不写端口=80） |
| **API 中转地址** | `http://47.112.14.225:8080/qyapi`（只有装中转时才填；与上一行**只能填一个**） |
| 接收测试消息的 UserID | 你自己的成员账号 |

保存后依次点「检测连通」→「发送测试消息」。

## 排错

| 现象 | 原因 |
|---|---|
| 后台保存 URL 提示验证失败 | Lucky 反代没通（先 `curl http://域名:端口/api/wecom/callback` 看是否 403） |
| `60020 not allow to access from your ip` | 可信IP 没填 `47.112.14.225`，或「出站代理 / API 中转地址」都空着（仍在直连家宽） |
| `代理拒绝建立 HTTPS 隧道（HTTP 403/405）` | 80 端口那个服务不是普通转发代理，改用第 1 节的中转 |
| `出站代理不可用` | 代理端口没放行，或代理只允许特定来源 IP |
| `连不上企业微信接口（http://…/qyapi）` | 中转没起：`systemctl status wecom-relay`、`journalctl -u wecom-relay -f` |
| 回调能进但回复没反应 | 面板日志里搜 `[wecom]`，看解密是否成功（AESKey 不一致会报解密失败） |

## 以后别的项目也要接企微

这台中转是通用的：`/qyapi/*` 原样代理。新项目只要把 API 根地址换成
`http://47.112.14.225:8080/qyapi`，可信IP 不用再改。
