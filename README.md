# 多运营商话费余额监控（Docker 单服务）

一个服务管理多个手机号，支持 **中国移动、中国联通、中国电信**。每个号码独立查询、独立缓存、独立失败退避；提供 Web 面板与 HTTP API，可部署在 Windows 或飞牛 NAS。

## 长期使用方案

| 运营商 | 配置材料 | 会话失效后 | 维护成本 |
|---|---|---|---|
| 中国移动 | App 冷启动 `autoLogin` 请求体 | 重新抓一次；平时服务自动重放登录 | 低，通常只需偶尔更新凭证 |
| 中国联通 | App 登录凭证（`token_online` + `appId` + cookies） | 通过 `onLine.htm` 自动续期。2026-12-12 已用 App 13.2 实测余额、消费、流量和语音查询 | 低 |
| 中国电信 | 手机号 + 短信验证码 | 短信登录保存 token 并自动续用。2026-12-14 已实测短信登录及余额查询 | 低至中 |

**不是每台手机都要抓包。** 每个移动/联通号码首次配置一次 App 凭证即可，之后换手机、换电脑都不用重抓。苹果/安卓只影响首次抓包难度，不影响服务运行。电信号码不需要抓包，在面板添加后点「短信登录」即可。

统一配置方式：**移动 = App 凭证，联通 = App 凭证，电信 = 短信登录**。联通短信登录入口已移除——实测会跳转到失效的活动页面无法收码，联通请统一使用 App 凭证。

默认每 60 分钟查询一次，最低允许 30 分钟。号码很多时保持 **60 分钟** 更稳妥，降低风控概率。

## 手机号管理平台看板与企业微信通知

- 每个号码可设置 **备注编号、实名人、每月月租**；这些资料只用于本地展示，不会发送给运营商。
- 填写月租后自动计算 **约可支撑月数** 和 **余额可用至（年/月）**。余额不足预警月数可在「通知与全局设置」调整，默认不足 2 个月月租时提醒。
- 顶部预警区、红色卡片和筛选器用于快速定位低余额、凭证失效、网络或接口异常号码，适合 10～30 个号码集中管理。
- 企业微信群机器人：在群里选择「添加群机器人」取得 Webhook，粘贴到面板「通知与全局设置」，保存后可点「发送测试」。
- 欠费和掉线通知按号码与类型去重，默认同类通知冷却 6 小时；Webhook 与查询凭证一样加密保存。

### 企业微信应用互通：一键查询 / 余额不足

群机器人只能发送通知，不能接收查询命令。双向互通需使用企业微信自建应用：

1. 在企业微信管理后台创建自建应用，记录 **CorpID、AgentID、应用 Secret**。
2. 在应用的「接收消息」中设置 **API 接收消息**：Token 和 EncodingAESKey 使用后台生成的值。
3. 回调 URL 填写 `https://你的公网域名/api/wecom/callback`。本地 `127.0.0.1` 不能用于企业微信回调；NAS 部署需配置反向代理和 HTTPS，且企业微信服务器能访问该地址。
4. 在面板「通知与全局设置 → 企业微信应用互通」填写以上配置、接收测试消息的成员 UserID，保存后点「测试应用消息」。
5. 在企业微信打开该应用，发送 `一键查询` 或 `余额不足`。也可在应用菜单中配置两个按钮，分别发送这两条文字。

返回示例：

```text
13900000001，余额：88.50元
13900000002，余额：26.30元
```

```text
【A01】，手机号：13900000001，余额：8.20元
【B02】，手机号：13900000002，余额：9.99元
```

`一键查询` 会强制刷新所有启用号码后返回最新余额；`余额不足` 同样刷新后返回余额严格小于 10 元的号码。为避免重复查询，同一 MsgId 只处理一次。留空允许查询的成员 UserID 表示应用可见成员均可查询，生产使用建议填写 UserID 白名单。应用 Secret、Token、EncodingAESKey 均加密保存，Secret 留空表示不修改。

## Windows 本地试运行

1. 双击 `run-windows.bat`。
2. 浏览器打开 <http://127.0.0.1:10086>。
3. 在左侧选择运营商、填写号码和凭证，保存后自动查询。
4. 按 `Ctrl+C` 停止服务。

脚本会自动创建/复用 `.venv`、安装依赖，并生成 `.state_key` 用于加密本地保存的凭证。**请备份 `.state_key`**，丢失后已加密的凭证无法恢复。

如果 10086 被占用：

```bat
set PORT=18086
run-windows.bat
```

然后打开 <http://127.0.0.1:18086>。

## 飞牛 NAS（fnOS）部署

主程序镜像托管在 GitHub Container Registry（GHCR），**直接拉镜像即可，不用上传源码、不用本地构建**。只需另外下载 3 个小的文本配置文件（抓包容器要用）。

1. SSH 登录飞牛，新建项目目录并下载配置文件：

   ```bash
   mkdir -p /vol1/1000/docker/mobile-number-manager/tools && cd /vol1/1000/docker/mobile-number-manager
   BASE=https://raw.githubusercontent.com/frank3101/mobile-number-manager/main
   curl -fsSL $BASE/docker-compose.yml -o docker-compose.yml
   curl -fsSL $BASE/openssl-legacy.cnf -o openssl-legacy.cnf
   curl -fsSL $BASE/tools/auto_login_capture.py -o tools/auto_login_capture.py
   ```

   > 没有 `curl` 也可在 GitHub 仓库页面逐个下载这三个文件，放到对应位置。

2. 生成加密密钥与访问令牌：

   ```bash
   # STATE_KEY（凭证加密密钥，妥善保存，丢失需重新抓包）
   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   # API_TOKEN（面板登录令牌）
   openssl rand -hex 24
   ```

3. 在该目录新建 `.env`，内容如下（`STATE_KEY` 用上一步生成的值）：

   ```ini
   STATE_KEY=你生成的Fernet密钥
   API_TOKEN=你生成的令牌
   INTERVAL_MINUTES=60
   ```

4. 拉取镜像并启动：

   ```bash
   docker compose pull mobile-number-manager
   docker compose up -d
   ```

   > 若提示 GHCR 拉取私有镜像失败，见下方「GHCR 访问权限」。

5. 浏览器打开 `http://<飞牛NAS的IP>:10086`，用第 2 步的 `API_TOKEN` 登录。打不开时检查 NAS 防火墙是否放行 10086、容器是否运行、端口是否冲突。

`127.0.0.1` 永远指向浏览器所在机器。Docker 在 NAS 上时，要用 **NAS 的局域网 IP** 访问。

**GHCR 访问权限**：若仓库设为私有，`docker compose pull` 会报 `unauthorized`。先在 GitHub → Settings → Developer settings → Personal access tokens 生成带 `read:packages` 权限的 token，然后在飞牛执行 `echo <token> | docker login ghcr.io -u frank3101 --password-stdin` 再拉取。若仓库是公开的直接拉取即可，无需登录。

**本地构建（可选）**：如需改代码后自行构建，把源码传到飞牛，在目录内执行 `docker compose up -d --build mobile-number-manager`。官方镜像与源码功能一致。

### 状态与数据

状态文件为 `./data/state.json`，重建容器不会丢。启用 `STATE_KEY` 后凭证以密文保存；密钥、状态文件、`./capture-certs/`（含 CA 私钥）都不要外传。迁移/备份时这三个要一起带上，且 `STATE_KEY` 必须一致，否则凭证无法解密、需要重新抓包。

## Docker 环境自动抓包（移动 / 联通首次配置）

抓包容器默认**不随 `docker compose up -d` 启动**（compose 里用 `profiles: ["capture"]` 隔离），平时保持停止，需要抓包时**在面板点按钮启停**，不用登录 NAS 敲命令：

1. 面板右上角点「**抓包助手**」→ 第 0 步点「**启动抓包容器**」（状态变绿即成功；停止也在这里点）。
2. 手机连同一个 WiFi → WiFi 代理填 **NAS 的 IP:8888** → 浏览器打开 `http://mitm.it` 安装证书（iPhone 装完要在「证书信任设置」里再信任一次）→ **彻底关闭并重新打开**移动 / 联通 App 登录。
3. 容器识别到成功登录后自动把凭证写回面板，「最近事件」出现 `导入…App 登录凭证` 即完成，**不需要手动复制 base64**。

> 按钮能工作是因为主容器挂载了 `/var/run/docker.sock`（compose 已配置）。这等价于把宿主机 Docker 控制权交给容器，只建议在自己可信的 NAS 上使用；本机 Windows 运行 `run-windows.bat` 时没有该 socket，按钮会显示「当前不是 Docker 环境」并自动禁用，不影响其他功能。

面板「抓包助手」会自动显示 NAS IP、代理端口和证书下载链接。Android 7+ 默认不信任用户证书，抓包建议用 iPhone。详细步骤和排错见 [抓包配置指南.md](抓包配置指南.md)。

### 自动重抓（ADB，专用安卓手机）

移动 App 凭证约 12 天会报 `213245 登录已过期`，需要重新抓包。如果每个移动号都有一台常开的安卓手机并开了无线 ADB（`adb connect 手机IP:5555` 能连上），可在面板里自动化：

1. 每台手机先手动完成一次上面的第 1~2 步（设代理、装并信任 mitmproxy 证书），确认能抓到明文登录请求；
2. 在「编辑号码」里填写该手机对应的 **ADB 地址**（如 `192.168.31.101:5555`，只填 IP 默认端口 5555）；
3. 抓包助手第 4 步会列出所有移动号码，点「**测试**」确认 ADB 已连通、中国移动 App 已安装（首次可用「推证书」把 CA 推到手机 `/sdcard/Download/` 并打开系统安全设置，再用远程控制确认安装）；
4. 勾选要重抓的号码 → 点「**开始自动重抓**」。面板会自动启停抓包容器，依次对每台手机：设全局代理 → 唤醒屏幕 → 冷启动中国移动 App → 需要时自动点「一键登录 / 本机号码」→ 等到抓包容器导入新凭证 → 清除代理。单台失败不影响其他手机，结果逐条展示。

说明：自动重抓依赖镜像内的 `adb` 客户端（Dockerfile 已安装）和手机与 NAS 在同一局域网；手机锁屏带密码/PIN 时任务无法自动解锁，需先设成无锁屏或滑动解锁。代理只在该号码执行期间临时开启，结束（成功或失败）都会恢复，但任务进行时该手机会短暂断网。

**接入 PhoneHub（局域网多机控制平台）**：如果手机已经接入同一局域网里的 PhoneHub（`phone-control` 容器，带无线 ADB 台账），在 `docker-compose.yml` 的无角色环境变量里填上 `PHONEHUB_URL=https://192.168.31.200:16666` 和 `PHONEHUB_TOKEN=<PhoneHub 登录密码>` 后重建主容器即可：

- 手机操作改由 PhoneHub 下发（主容器不再自己 `adb connect`，避免另一套 ADB 密钥导致 `unauthorized`）；
- 不用逐个填 ADB 地址：按「**号码名 = 手机编号**」自动匹配（如号码 `B03` → PhoneHub 手机 `B03`），在号码「编辑」里填了 ADB 地址的仍优先按地址；
- 抓包助手第 4 步会显示 PhoneHub 在线状态与每台移动号码匹配到的手机；未匹配到的号码需要在 PhoneHub 添加同编号手机或手填地址；
- 「手机要连的抓包地址」留空时默认用 `PHONEHUB_URL` 里的 IP；点击登录时会先勾选用户协议复选框再点「一键登录」。

电信不用抓包，添加后点该行「短信登录」即可。

## 添加号码（统一方式）

- **中国移动**：运营商选「中国移动」，粘贴 App 冷启动 `autoLogin` 请求体，手机号可留空（从凭证解析）。
- **中国联通**：运营商选「中国联通」，填写手机号并粘贴 App 登录凭证（见下节）。联通**不支持短信登录**，请勿再尝试发码。
- **中国电信**：运营商选「中国电信」，只需填写手机号和备注，保存后在该号码操作列点「短信登录」，按提示输入 6 位验证码；登录成功会保存 token 并自动查询。

备注名称可填「A01」「B02」等，方便区分多个号码。配置好后平时无需操作，凭证失效会显示在对应号码上，不影响其他号码。

## 联通 App 登录凭证导入（联通唯一方式）

联通官方短信入口会跳转到失效的活动页面，因此统一使用 App 已登录的会话：

1. 在联通卡片点「App凭证」，或在添加号码时选择 **中国联通** 并粘贴凭证。
2. 填写该号码的 11 位手机号。
3. 粘贴登录成功响应 JSON，至少包含 `token_online`，建议同时包含 `appId`、`cookies`。也支持直接粘贴 `token_online` 原文，但缺少 `appId` 时续期成功率较低。
4. 点「保存并查询」。导入会替换此号码的旧会话，凭证加密保存，并立即尝试查询/续期。

可用格式：

```json
{
  "token_online": "登录响应中的值",
  "appId": "登录请求中的 appId",
  "cookies": "a=1; b=2",
  "desmobile": "13000000000"
}
```

**自动抓包（推荐）**：保持面板运行，启动 `run-auto-capture.bat`，手机代理设置不变。完全关闭并重新打开联通 App，完成一次正常登录。工具会识别 `m.client.10010.com/mobileService/login.htm`、`radomLogin.htm` 的成功响应，以及新版 `loginxhm.10010.com` / `loginxx.10010.com` 的 `mobileService/onLine.htm`（从请求体读取 `token_online`/`appId`，从响应或 `c_mobile` Cookie 读取手机号）。新版响应中的 `desmobile` 可能是 `enc_...` 加密值，不影响导入。抓包窗口显示 `unicom App credential imported successfully` 即完成。若响应和 Cookie 都没有手机号，请使用面板手工导入并填写手机号。

App 凭证与手机端共享会话，可能因手机再次登录而失效；失效后重新导入即可，不要高频重试。凭证仅用于本人或已获授权号码的低频自查。

## 添加移动号码

### 自动抓取（Docker 部署请用上面的「Docker 环境自动抓包」）

Windows 本地试运行时：

1. 先运行 `run-windows.bat`，保持面板打开。
2. 运行 `run-auto-capture.bat`。
3. 手机与电脑同一 WiFi，代理设为 `电脑IP:8888`，安装并信任 mitmproxy 证书。
4. 完全划掉中国移动 App，再重新打开。
5. 抓包窗口显示 `AutoLogin imported successfully` 后，回面板查看。

自动模式会把 `autoLogin` 请求体直接导入面板，不需要手工复制 base64。详细证书步骤见 [抓包配置指南.md](抓包配置指南.md)。

### 手工抓取

抓包界面找到：

```text
POST https://client.app.coc.10086.cn/biz-orange/LN/uamrandcodelogin/autoLogin
```

复制该请求的 **请求体**，粘贴到面板「移动 autoLogin 请求体」。手机号会自动解析。

> `wx.10086.cn` 网页网厅长期显示升级公告，当前基本不可用，不要再走网页 Cookie 方案。

## 多账号行为

- 每个号码独立保存余额、消费、流量、积分、套餐和错误状态。
- 某个号码失败不会阻塞其他号码。
- 认证失败：按间隔退避，避免空转刷风控。
- 运营商维护/限流：1 小时后重试。
- 网络/接口异常：首次约 5 分钟后重试，逐步退避至最长 6 小时；已有余额会继续保留展示。
- 移动业务查询遇到 TLS 握手失败会自动换连接重试最多 3 次；`autoLogin` 不盲目重放，避免触发频繁登录风控。偶发 `SSLV3_ALT_HANDSHAKE_FAILURE` 不代表凭证失效，无需重新抓包。
- 可在卡片上单独「查询」「编辑」「删除」。
- 编辑时凭证/密码留空表示不修改。

## 配置

| 变量 | 默认值 | 说明 |
|---|---|---|
| `PORT` | `10086` | 宿主机端口 |
| `CAPTURE_PROXY_PORT` | `8888` | 手机代理端口（抓包容器） |
| `CAPTURE_WEB_PORT` | `10010` | 抓包管理页端口（排错用） |
| `INTERVAL_MINUTES` | `60` | 全局查询间隔，最小 30 分钟 |
| `REQUEST_TIMEOUT` | `25` | 单次请求超时（秒） |
| `PROXY` | 空 | 固定出口代理 |
| `API_TOKEN` | 空 | 设置后写接口需要 `X-API-Token` |
| `STATE_KEY` | 空 | Fernet 密钥，加密保存所有账号凭证 |

Windows 本地脚本会自动使用项目目录下的 `.state_key`。迁移到 NAS 时建议重新录入号码和凭证，不要把 Windows 的 `data/state.json` 直接复制过去。

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/status` | 所有账号状态与统计 |
| GET | `/api/accounts` | 所有账号状态与统计 |
| POST | `/api/accounts` | 添加号码 |
| PUT | `/api/accounts/{id}` | 修改号码、凭证、间隔、启用状态 |
| DELETE | `/api/accounts/{id}` | 删除号码 |
| POST | `/api/accounts/{id}/refresh` | 查询指定号码 |
| POST | `/api/refresh` | 查询全部到期号码 |
| POST | `/api/credentials/import` | 导入移动 autoLogin 或联通 App 登录凭证（按运营商+手机号更新） |
| POST | `/api/cookie` | 兼容自动抓包：导入移动凭证 |
| POST | `/api/config` | 修改全局间隔/代理 |
| GET | `/api/balance` | 返回第一个有结果的号码快照（兼容旧接口） |
| GET | `/api/events` | 最近事件 |

写接口在设置 `API_TOKEN` 后需要请求头 `X-API-Token`。

## 测试

```bash
python -m venv .venv
. .venv/Scripts/activate
pip install -r requirements.txt
pytest -q
```

测试为离线契约测试，不请求运营商接口。联通/电信协议移植自上游项目，仍需用你的真实账号验证一次完整查询。

## 边界与合规

- 仅用于**本人或已获授权号码的低频自查**，请勿批量查号、商用或高频轮询。
- 服务密码、autoLogin 请求体都等价于账号登录凭证，不要发给他人或提交 Git。
- 运营商接口可能随版本升级变化；遇到「接口异常」时保留事件记录再排查，不要盲目重复导入凭证。

## 许可与来源

项目代码使用 MIT 许可。协议实现参考：

- [yahooor/cn-carrier-monitor](https://github.com/yahooor/cn-carrier-monitor)
- [margrop/ha-china-mobile](https://github.com/margrop/ha-china-mobile)
- [MaYIHEI/paperclip](https://github.com/MaYIHEI/paperclip)
