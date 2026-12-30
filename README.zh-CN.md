# orca-e2ee-relay

[English](./README.md) | [简体中文](./README.zh-CN.md)

轻量级、零外部依赖的多租户 WebSocket 盲中继服务，用于让位于 NAT/防火墙后的 Orca 宿主机与远程 Orca 客户端（桌面端/移动端）安全互联，全程不解密端到端加密（E2EE）流量。

## 为什么需要它

Orca 官方中继服务已明确禁用了**电脑对电脑（computer-to-computer）**的中继连接。如果你想从一台电脑（例如家里的 Mac 或随身笔记本）远程连接另一台位于 NAT 后的 Orca 电脑主机（例如办公室工作站），官方中继已经不再可用。

在自己的服务器上自建 `orca-e2ee-relay`，即可重新获得稳定、自主可控的**电脑对电脑**（同时兼容移动端对电脑）远程 Orca 配对能力：支持多租户通道隔离，且全程保持端到端加密，中继服务器看不到任何明文内容。

## 架构概览

```
+-------------------+       TLS + WS (出站)           +------------------------+       TLS + WS       +-------------------+
|  宿主机 (NAT 后)   | ------------------------------> |  Caddy / 反向代理       | <------------------- |  远程客户端        |
|                   |   /orca-e2ee-relay/host         |  relay.example.com     |  /orca-e2ee-relay/c/ |  (桌面端 / 移动端) |
|  connector.mjs    |   X-Relay-Auth: <HOST_SECRET>   +-----------+------------+      <CHANNEL_ID>    +-------------------+
|       |           |                                             | HTTP/1.1 Upgrade (127.0.0.1:3399)
|  127.0.0.1:6768   |                                             v
|  本地 Orca WS     |                                 +------------------------+
+-------------------+                                 |  relay.mjs             |
                                                      |  按通道隔离的空闲池      |
                                                      |  盲字节流双向透传        |
                                                      +------------------------+
```

1. **宿主机预热连接池**：宿主机上的 `client/connector.mjs` 主动出站建立 TLS/WebSocket 连接到 `/orca-e2ee-relay/host`，通过 1 字节心跳（`0x00`）维持少量空闲连接。
2. **按通道认领**：远程客户端升级 `/orca-e2ee-relay/c/<CHANNEL_ID>` 时，`relay.mjs` 仅从**该通道专属空闲池**取出一条宿主机连接并下发 1 字节认领信号（`0x01`）。
3. **本地桥接**：`connector.mjs` 连接本地 Orca WebSocket 端口（默认 `127.0.0.1:6768`，失败时自动扫描 `6768-6780`），回传 `0x02`（就绪）后直接双向 `pipe` 原始字节流。
4. **全程 E2EE 盲转发**：完成 `101 Switching Protocols` 后，中继不解析也不解密任何 WebSocket 帧，端到端加密严格保持在宿主机与配对客户端之间。

## 多租户通道隔离

- 每个租户拥有独立的 256 位随机十六进制 `channelId` 与 `hostSecret`。
- 空闲宿主机连接池、等待队列与活跃桥接统计全部严格按 `channelId` 分区，绝不跨通道串线。
- `relay.mjs` 每 2 秒自动检测 `channels.json`（按 inode/mtime/size）热加载。吊销通道（`revoke`）或轮换密钥（`rotate`）会立即断开该通道旧空闲连接并取消等待队列，无需重启服务，也不影响其他租户。
- 支持通过 `RELAY_ENV_FILE` 兼容单租户环境变量配置（`CHANNEL_ID` + `HOST_SECRET`）。

## 服务端快速部署

仅需 **Node.js 18+**（全部使用内置模块，无需 `npm install`）。

### 1. 安装文件

```bash
sudo mkdir -p /opt/orca-e2ee-relay /etc/orca-e2ee-relay
sudo chmod 700 /etc/orca-e2ee-relay
sudo cp relay.mjs manage-channels.mjs run-watchdog.sh /opt/orca-e2ee-relay/
sudo chmod 700 /opt/orca-e2ee-relay/manage-channels.mjs /opt/orca-e2ee-relay/run-watchdog.sh
sudo cp .env.example /etc/orca-e2ee-relay/relay.env
sudo chmod 600 /etc/orca-e2ee-relay/relay.env
```

### 2. 创建租户通道

```bash
sudo /opt/orca-e2ee-relay/manage-channels.mjs add alice-mac
```

请妥善保存输出的 `CHANNEL_ID` 与 `HOST_SECRET`——`HOST_SECRET` **仅显示一次**，服务端仅以 SHA-256 哈希写入 `/etc/orca-e2ee-relay/channels.json`（权限 `0600`）。

### 3. 启动中继

直接运行或通过自带的 `flock` 守护脚本启动：

```bash
node /opt/orca-e2ee-relay/relay.mjs
# 或后台守护运行：
nohup /opt/orca-e2ee-relay/run-watchdog.sh >/dev/null 2>&1 &
```

本机健康检查（仅回环接口可访问）：

```bash
curl -s http://127.0.0.1:3399/internal-health
```

### 4. Caddy 反向代理配置示例

使用 Caddy 终结 TLS，并将 `/orca-e2ee-relay/*` 反代至 `127.0.0.1:3399`：

```caddyfile
relay.example.com {
    handle /orca-e2ee-relay/* {
        reverse_proxy 127.0.0.1:3399 {
            flush_interval -1
            transport http {
                versions 1.1
            }
        }
    }
}
```

> 请**不要**将 `/internal-health` 暴露到公网反代中；`relay.mjs` 本身也会拒绝非回环地址或携带 `X-Forwarded-For` / `Forwarded` / `X-Real-IP` 代理头的请求。

## 通道管理（`manage-channels.mjs`）

所有子命令均支持 `--json`，并可通过环境变量 `RELAY_CHANNELS_FILE` 指定注册表路径：

```bash
# 查看通道列表（不输出完整 channelId 与密钥哈希）
./manage-channels.mjs list [--json]

# 新增隔离通道（仅一次性输出 CHANNEL_ID 和 HOST_SECRET）
./manage-channels.mjs add <label> [--json]

# 轮换 HOST_SECRET（保持 CHANNEL_ID 不变，热加载后立即踢掉旧空闲连接）
./manage-channels.mjs rotate <label-or-channelId> [--json]

# 立即吊销通道（断开空闲连接，后续宿主机/客户端握手返回 401）
./manage-channels.mjs revoke <label-or-channelId> [--json]
```

## 宿主机配置（`client/`）

在运行 Orca 的宿主机上：

1. 创建 `~/.config/orca-relay/relay.env`（权限 `600`）：

```env
RELAY_HOST=relay.example.com
RELAY_PORT=443
RELAY_HOST_PATH=/orca-e2ee-relay/host
CHANNEL_ID=<your-64-hex-channel-id>
HOST_SECRET=<your-64-hex-host-secret>
LOCAL_ORCA_HOST=127.0.0.1
LOCAL_ORCA_PORT=6768
POOL_SIZE=3
```

2. 启动出站连接器：

```bash
node client/connector.mjs
```

3. 生成或轮换指向该中继通道的 Orca 配对链接/二维码：

```bash
./client/show-or-rotate-pairing.sh
```

该脚本会调用 `orca pair --address "wss://relay.example.com/orca-e2ee-relay/c/<CHANNEL_ID>"`（并透传额外命令行参数）。

## 安全模型

- **端到端加密不被破坏**：`relay.mjs` 在 WebSocket 升级后仅作盲字节流管道，不持有配对密钥，也无法读取明文消息。
- **密钥哈希落盘 + 常量时间比对**：`channels.json` 仅存储 `secretHashSha256`（权限 `0600`，原子重命名写入），鉴权全程使用 `crypto.timingSafeEqual`。
- **零明文日志**：日志仅记录连接序号、通道标签、8 位通道前缀、池数量与状态码，绝不打印完整 `CHANNEL_ID`、`HOST_SECRET`、请求头或业务载荷。
- **纵深防御健康检查**：`/internal-health` 仅接受无反代头的本机回环请求。

## 目录结构

| 文件 | 说明 |
| --- | --- |
| `relay.mjs` | 多租户 WebSocket 盲中继服务端 |
| `manage-channels.mjs` | 通道列表/新增/轮换/吊销 CLI |
| `run-watchdog.sh` | 基于 `flock` 的单实例自动拉起守护脚本 |
| `client/connector.mjs` | 宿主机出站预热连接器，桥接本地 Orca |
| `client/show-or-rotate-pairing.sh` | 一键调用 `orca pair` 生成中继配对地址 |
| `.env.example` | 服务端与宿主机配置模板 |

## 开源协议

[MIT](./LICENSE)
