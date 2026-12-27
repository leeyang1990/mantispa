# AGENTS.md — Mantispa AI Agent 部署、配置与运维手册

> 本文档面向 AI Coding / Ops Agent（Claude Code、Codex、Antigravity、Cursor 等），提供确定性、可直接执行的部署步骤、完整 HTTP API 契约、安全红线与验收回退路径。  
> **人类网页 UI 刻意保持极简安全，不暴露底层容器、反向代理或 SSH 文件结构；所有自动化编排请严格遵循本手册。**

---

## 1. 核心架构与安全红线（MANDATORY）

1. **零外部数据库与原子持久化**
   - 单进程 Python 3.11+ 标准库运行，无第三方运行依赖。
   - 监控状态与服务顺序存放在 `state/status.json`，代理节点与多端订阅密钥隔离存放在 `state/subs_vault.json`，下游订阅拉取遥测与拦截名单独立存放在 `state/sub_telemetry.json`，WebAuthn Passkey 公钥、TOTP 密钥及恢复码加盐哈希隔离存放在 `state/auth_vault.json`（未配置 Passkey/TOTP 时不创建，完全向后兼容单密码登录）。
   - 四者均通过临时文件 `0600` + `fsync` + 原子 `replace` 写入；**切勿手工热改正在运行容器的 `state/*.json`**，应始终通过 HTTP API 操作。
2. **目录权限与最小权限容器**
   - `private/`（`MONITOR_CONFIG`，容器内默认 `/private`）：挂载为 **只读 `:ro`**，目录权限 `0700`，内部文件严格 `0600`。全新部署仅需 `private/password`（16–128 字节随机字符串）。
   - `state/`（`MONITOR_STATE`，容器内默认 `/state`）：挂载为 **可写 `:rw`**，目录权限 `0700`，属主与容器运行 UID/GID 一致（默认 `99:100`）。
   - 容器强制非 root（`user: "99:100"`）、`read_only: true`、`cap_drop: [ALL]`、`security_opt: [no-new-privileges:true]`、`pids_limit: 96`、`mem_limit: 256m`。
3. **严禁密钥与凭证回显（Zero-Leak）**
   - **绝对禁止**在终端日志、聊天回复、Git 提交或临时文件中打印或持久化明文登录密码、会话 Cookie、`probe` 一次性安装令牌、`/sub/<token>` 完整订阅链接、节点 UUID/密码或 SSH 私钥。
   - 自动化脚本需使用 `curl -K` / 临时变量 / `mktemp`（权限 `0600`）并在结束后清理 Cookie Jar。
4. **严禁记录 `/sub/*` 与登录请求日志**
   - 反向代理（Caddy / Nginx / Cloudflare 日志规则）**必须关闭或丢弃 `/sub/*` 路径与查询参数日志**，且禁止记录 `/gate/login` 请求体。
   - `/health` 仅允许容器内 `127.0.0.1` 访问，**不得**通过反向代理暴露到公网。

---

## 2. 三种标准部署模式

> 官方多架构镜像（`linux/amd64` + `linux/arm64`）：`leeyang1990/mantispa:latest`（生产建议锁定版本标签如 `leeyang1990/mantispa:v1.6.0`）。  
> 下文所有公网域名与 IP 均为 RFC 占位符（`mantispa.example.com`、`198.51.100.x`、`203.0.113.x`、`192.0.2.x`），执行时请替换为用户实际值。

### 前置准备（所有模式通用）

```sh
mkdir -p /srv/mantispa && cd /srv/mantispa
umask 077
mkdir -p private state
# 仅在 password 不存在时生成；不要将密码写入日志或提交到仓库
python3 -c 'from pathlib import Path; import secrets; p=Path("private/password"); p.open("x").write(secrets.token_urlsafe(24)+"\n")'
chown -R 99:100 private state
chmod 700 private state
chmod 600 private/password
```

### 模式 A：本地 / 局域网直连预览（`server.py`）

适用场景：本机调试、无公网反向代理、仅本机回环访问。

```yaml
services:
  mantispa:
    image: leeyang1990/mantispa:v1.6.0
    container_name: mantispa
    user: "99:100"
    restart: unless-stopped
    environment:
      MONITOR_CONFIG: "/private"
      MONITOR_STATE: "/state"
      MONITOR_INGEST_URL: "http://127.0.0.1:8080"
      MONITOR_TRUST_PROXY: "0"
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./private:/private:ro
      - ./state:/state:rw
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    pids_limit: 96
    mem_limit: 256m
    stop_grace_period: 35s
```

### 模式 B：公网 HTTPS 反向代理模式（`nas_server.py` + Caddy / Nginx）

适用场景：NAS / Unraid / 云主机，通过反向代理终止 TLS 并支持远端 VPS 探针上报与多端订阅拉取。

- 启动命令必须覆写为：`command: ["python", "-B", "nas_server.py"]`
- **不要映射宿主机端口**（移除 `ports:`），仅与反向代理处于同一 Docker 用户自定义网络，由反代直连 `http://mantispa:8080`
- 环境变量：
  - `MONITOR_INGEST_URL=https://mantispa.example.com`（必须 `https://`，无末尾 `/`）
  - `MONITOR_PROXY=CaddyV2`（允许连接后端的反向代理容器名或内网 IP，支持逗号分隔多个代理；`nas_server.py` 使用带 30 秒 TTL 缓存、5 分钟 DNS 故障兜底与单飞刷新的 `socket.getaddrinfo` 校验来源 IP，并安全解析 `CF-Connecting-IP` → `X-Forwarded-For` 首跳合法 IP → `X-Real-IP` → socket 对端 IP）
  - `MONITOR_TRUST_PROXY=1`（信任反代覆写的转发 IP 请求头用于登录、订阅限流与下游设备监控；`server.py` 不可信直连下默认严格忽略转发头防伪造）
- 会话 Cookie 自动升级为 `__Secure-vps_monitor; Path=/gate/; HttpOnly; SameSite=Strict; Secure`，且所有 HTTPS 响应自动附加 `Strict-Transport-Security: max-age=31536000; includeSubDomains`（HSTS）。

#### 反向代理 23 条路径白名单（含 6 个 PWA 免登录静态路径与认证接口）

反向代理仅允许转发以下 **23 条路径**，其余一律返回 `404`（特别是禁止暴露 `/health`）：

| 分组 | 数量 | 精确路径 / 前缀 |
| --- | --- | --- |
| 应用壳静态资源 | 3 | `/`, `/site.css`, `/app.js` |
| PWA 安装资源（免登录） | 6 | `/manifest.webmanifest`, `/sw.js`, `/icon-192.png`, `/icon-512.png`, `/icon-maskable-512.png`, `/apple-touch-icon.png` |
| 管理与凭据认证接口（Cookie / Passkey / TOTP + `Origin`） | 10 | `/gate/login`, `/gate/logout`, `/gate/auth`, `/gate/auth/*`, `/gate/status`, `/gate/sources`, `/gate/services`, `/gate/install`, `/gate/subs`, `/gate/subs/*` |
| 只读探针上报（Bearer Token） | 3 | `/probe/agent.py`, `/probe/enroll`, `/probe/report` |
| 客户端订阅导出（高熵 Token） | 1 | `/sub/*` |

**Caddy 示例：**

```caddyfile
mantispa.example.com {
    # 禁止记录 /sub/<token> 与登录请求
    log {
        output discard
    }

    @allowed path / /site.css /app.js \
        /manifest.webmanifest /sw.js \
        /icon-192.png /icon-512.png /icon-maskable-512.png /apple-touch-icon.png \
        /gate/login /gate/logout /gate/auth /gate/auth/* /gate/status /gate/sources \
        /gate/services /gate/install /gate/subs /gate/subs/* \
        /probe/agent.py /probe/enroll /probe/report \
        /sub/*

    handle @allowed {
        reverse_proxy mantispa:8080 {
            header_up Host {http.request.host}
            header_up X-Forwarded-Proto https
            header_up X-Real-IP {remote_host}
        }
    }

    respond 404
}
```

**Nginx 关键配置片段：**

```nginx
location = /health { return 404; }

location ^~ /sub/ {
    access_log off;
    proxy_pass http://mantispa:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Real-IP $remote_addr;
}

# 其余白名单路径（/, /site.css, /app.js, 6 个 PWA 路径, /gate/*, /probe/*）同理转发上述三个请求头；
# location / { return 404; } 兜底拒绝未列入白名单的路径。
```

### 模式 C：Cloudflare Tunnel 零公网端口模式（`nas_server.py` + `cloudflared`）

适用场景：家庭宽带 / 无公网 IP / Unraid，零公网端口暴露。

1. 将 `mantispa` 与 `cloudflared` 放入同一 Docker 网络（如 `proxy-net`），`mantispa` 不暴露任何宿主机端口。
2. `mantispa` 环境变量与启动命令：
   - `command: ["python", "-B", "nas_server.py"]`
   - `MONITOR_PROXY=cloudflared`（填写实际 `cloudflared` 容器名）
   - `MONITOR_INGEST_URL=https://mantispa.example.com`
   - `MONITOR_TRUST_PROXY=1`
3. Cloudflare Zero Trust → Tunnel → Public Hostname 配置：
   - Hostname：`mantispa.example.com`
   - Service：`http://mantispa:8080`
   - Origin Request：保留原始 `Host`（不要改写 `httpHostHeader` 为 `mantispa:8080`），Cloudflare 边缘会自动注入 `X-Forwarded-Proto: https`。
4. **Cloudflare 自动化调用注意事项**：
   - `nas_server.py` 严格校验 `Host == mantispa.example.com`、`X-Forwarded-Proto == https`、POST 请求 `Origin == https://mantispa.example.com`。
   - Agent 通过公网域名调用接口或排查时，**务必携带标准 `User-Agent`**（如 `Mozilla/5.0 ...` 或 `curl/8.x`），避免空 UA 或部分 Python 默认 UA 触发 Cloudflare WAF / Bot Fight 拦截（`403` / `1010`）。
   - 建议在 Cloudflare WAF 中确认 `/probe/*` 与 `/sub/*` 未被托管质询（Managed Challenge）拦截，否则探针上报与订阅客户端无法通过 JS 质询。

---

## 3. 完整 HTTP API 速查（Agent 自动化编排）

### 3.1 公共请求约定

- **基础地址**：`BASE=https://mantispa.example.com`（本地模式为 `http://127.0.0.1:8080`）。
- **必填请求头**：
  - 所有 `POST` 请求必须带 `Origin: $BASE`（否则 `403`）。
  - 所有请求 `Host` 必须与 `$BASE` 一致。
  - 经 Cloudflare 访问时建议显式带 `-A "Mozilla/5.0 (compatible; MantispaOps/1.3)"`。
- **会话 Cookie**：
  - `server.py`：`vm_gate_8080`（`Path=/gate/; HttpOnly; SameSite=Strict`）
  - `nas_server.py`：`__Secure-vps_monitor`（同上并附加 `Secure`）
  - 使用独立临时 Cookie 文件：`JAR=$(mktemp) && chmod 600 "$JAR"`，任务结束后 `rm -f "$JAR"`。

### 3.2 登录、登出与只读状态

| 端点 | 方法 | Content-Type / 请求体 | 响应与说明 |
| --- | --- | --- | --- |
| `/gate/login` | `POST` | `text/plain`，Body 为密码（无额外引号，可带/不带换行） | 未开 TOTP 时 `200` 直接写入会话 Cookie；已开 TOTP 时返回 `200 {"requiresTotp": true, "challenge": "..."}`（不发 Cookie，需接着调用 `/gate/auth/totp/verify`）；仅 Passkey 模式返回 `403`；密码错误 `401`；按真实客户端 IP 限流 `429` |
| `/gate/logout` | `POST` | 空 Body | `200` 吊销当前会话并清空 Cookie |
| `/gate/auth/meta` | `GET` | —（未登录可读，严格校验 `Host`） | 仅返回布尔值 `{passkeyEnabled, passwordEnabled, totpEnabled}`，绝不泄露凭据 ID 或设备名 |
| `/gate/auth/passkey/login/options` | `POST` | 空 Body 或 `{}`（需 `Origin`） | 返回 WebAuthn `PublicKeyCredentialRequestOptions`（32 字节 120s 一次性挑战） |
| `/gate/auth/passkey/login/verify` | `POST` | `application/json` WebAuthn 断言 | 严格校验 `webauthn.get`、`challenge`、`origin`、`rpIdHash`、`UP`、`signCount`（允许 `0`，非零严格递增）与 `ES256`/`RS256` 公钥签名；通过后直接签发会话 Cookie，失败按真实 IP 限流 `429` |
| `/gate/auth/totp/verify` | `POST` | `application/json` `{challenge, code}` | 校验 6 位 RFC 6238 动态码（±1 步长 + 防重放）或一次性恢复码；通过后签发会话 Cookie，失败按真实 IP 限流 `429` |
| `/gate/auth` | `GET` | —（需登录） | 返回脱敏认证管理概览 `{passkeys, totp: {enabled, enabledAt, recoveryRemaining}, policy}` |
| `/gate/auth/passkey/register/options` | `POST` | 空 Body 或 `{}`（需登录 + `Origin`） | 返回 WebAuthn `PublicKeyCredentialCreationOptions`（支持 `ES256` `-7` 与 `RS256` `-257`） |
| `/gate/auth/passkey/register/verify` | `POST` | `application/json` `{name, credential}`（需登录） | 校验注册响应并将公钥原子持久化至 `state/auth_vault.json`（`0600`） |
| `/gate/auth/passkey/remove` | `POST` | `application/json` `{id, confirm: true}`（需登录） | 删除通行密钥；若开启仅 Passkey 登录且为最后一把密钥则返回 `409` 防锁死 |
| `/gate/auth/policy` | `POST` | `application/json` `{passwordDisabled: bool}`（需登录） | 切换是否关闭密码登录；至少存在 1 把已注册 Passkey 时才允许设为 `true` |
| `/gate/auth/totp/setup` | `POST` | 空 Body 或 `{}`（需登录） | 生成临时 20 字节 Base32 密钥与标准 `otpauth://` URI（确认前不生效） |
| `/gate/auth/totp/confirm` | `POST` | `application/json` `{code}`（需登录） | 验证 1 次有效 6 位动态码后激活 TOTP，并一次性返回 8 个随机恢复码（服务端仅存 PBKDF2 加盐哈希） |
| `/gate/auth/totp/disable` | `POST` | `application/json` `{password}` 或 `{code}`（需登录） | 验证当前密码或有效动态码/恢复码后关闭 TOTP |
| `/gate/status` | `GET` | — | 返回 `{now, source, cards, tcp, hosts, quotas, history, revision, storage_error, tcp_stale, localOnly}`；`cards` 严格按持久化排序返回 |
| `/gate/sources` | `GET` | — | 返回 `private/services/*.json` 中尚未加入监控的候选来源 `{sources, invalid, revision}` |
| `/gate/subs` | `GET` | — | 返回完整订阅控制台概览（脱敏，不含明文 Token/密码/UUID） |

**登录示例（不回显密码）：**

```sh
curl -fsS -c "$JAR" -X POST "$BASE/gate/login" \
  -H "Origin: $BASE" \
  -H "Content-Type: text/plain" \
  --data-binary "$(tr -d '\r\n' < /srv/mantispa/private/password)" >/dev/null
```

### 3.3 监控服务管理与排序（`POST /gate/services`）

- `Content-Type: application/json`，Body 上限 `8192` 字节。
- **乐观锁**：每次请求必须携带当前 `/gate/status` 返回的整数 `revision`；若服务端已更新则返回 `409 Conflict`（需重新 `GET /gate/status` 获取最新 `revision`）。
- 成功返回 `200`，响应体为最新 `/gate/status` 视图附加 `changed` 字段（增/改/删为服务 `id`，排序为 `"order"`）。

#### 1) 添加一键只读探针 VPS（推荐，全厂商通用）

```json
{
  "action": "add",
  "revision": 0,
  "kind": "vps",
  "push": true,
  "name": "Tokyo-Edge",
  "limit": 1000,
  "day": 1,
  "unlimited": false,
  "zone": "Asia/Shanghai",
  "direction": "both",
  "port": 443,
  "expires": "2027-01-01"
}
```
- `direction`：`both`（双向）/ `tx`（仅出站）/ `rx`（仅入站）；`unlimited: true` 时自动忽略 `limit`。
- `port`：`0` 关闭 TCP 延迟测量，`1-65535` 每分钟向探针上报的公网 IPv4 测 TCP 建连耗时。

#### 2) 添加纯 TCP 延迟监测 VPS

```json
{
  "action": "add",
  "revision": 1,
  "kind": "vps",
  "name": "SG-Relay",
  "connection": { "tcp": "198.51.100.10:443" },
  "expires": "2027-01-01"
}
```
- 目标 IP 必须为公网 IPv4（拒绝回环/私网/链路本地/保留段）。

#### 3) 添加 `private/services/*.json` 中发现的服务

先 `GET /gate/sources` 获取候选 `id`（形如 `p<16位hex>`），再提交：

```json
{
  "action": "add",
  "revision": 2,
  "id": "p0123456789abcdef",
  "kind": "vps",
  "name": "SSH-Host-01",
  "limit": 500,
  "day": 5
}
```

#### 4) 添加 JMS 流量监测服务

```json
{
  "action": "add",
  "revision": 3,
  "kind": "jms",
  "name": "JMS-Main",
  "day": 7,
  "connection": {
    "counter": "https://counter.example.invalid/members/getbwcounter.php?service=1000&id=EXAMPLE",
    "s1": "198.51.100.21:8443",
    "s2": "198.51.100.22:8443",
    "s3": "198.51.100.23:8443",
    "s4": "198.51.100.24:8443",
    "s5": "198.51.100.25:8443",
    "s801": "198.51.100.26:8443"
  }
}
```

#### 5) 编辑服务（`action: "edit"`）

携带 `id`、`kind`、`name`、`revision` 及需要更新的字段；对 `connection` 中留空的字段将保留服务端原值。

#### 6) 调整服务卡片排序（`action: "reorder"`，v1.3.0+）

```json
{
  "action": "reorder",
  "revision": 4,
  "order": ["svc_id_first", "svc_id_second", "svc_id_third"]
}
```
- `order` 为字符串数组，只允许包含当前实际存在的服务 ID，且**禁止重复**、**禁止未知 ID**、服务非空时禁止传空数组。
- 支持前缀排序：未在 `order` 中列出的现有服务会自动按原相对顺序追加到末尾，绝不会丢失任何服务。
- 立即原子持久化至 `state/status.json`，`/gate/status` 与总览页卡片顺序实时生效并在重启后严格保持（兼容只读 SSH、只读探针、纯 TCP 与 JMS 全部类型）。

#### 7) 移除服务（`action: "remove"`）

```json
{
  "action": "remove",
  "revision": 5,
  "id": "svc_id_to_remove",
  "confirm": true
}
```

### 3.4 获取一键只读探针安装命令（`POST /gate/install`）

适用于 Agent 添加 `push: true` 的 VPS 后，通过 SSH 登录目标 Linux 主机全自动部署只读探针：

```json
{ "id": "a0123456789abcdef0123" }
```
- 响应：`{"command": "..."}`。该命令内含 **10 分钟有效的一次性注册令牌** 与 `/probe/agent.py` 的 **SHA-256 校验**，通过 `stdin` 传给 `agent.py install`（不出现在命令行参数与 URL 中）。
- Agent 执行流程：`POST /gate/services` (`add`, `push: true`) → 取返回 `changed` 作为 `id` → `POST /gate/install` 获取 `command` → 通过 SSH 在目标 VPS 执行一次（不打印 `command` 原文）→ 等待 15–35 秒查 `GET /gate/status` 验证 `hosts[id].presence.status == "online"`。

### 3.5 可选：只读 SSH 采集目录规范（`private/`）

仅当用户明确要求面板主动 SSH 拉取（而非推荐的只读探针推送）时使用：

```text
private/                       # 0700，属主 99:100，容器内挂载 :ro
├── password                   # 0600，面板访问密码（16-128 字节）
├── known_hosts                # 0600，固定主机公钥（StrictHostKeyChecking=yes）
├── <identity>_ed25519         # 0600，只读采集专用 SSH 私钥
└── services/                  # 0700，可选扩展服务定义
    └── edge01.json            # 0600，文件名仅允许 [a-zA-Z0-9_-]{1,40}.json
```

`private/services/edge01.json` 最小示例：

```json
{
  "kind": "vps",
  "name": "Edge-01",
  "tcp": { "ip": "198.51.100.10", "port": 443 },
  "ssh": { "identity": "edge01", "user": "monitor_read", "port": 22 },
  "limit": 1000,
  "day": 1,
  "meta": { "region": "JP", "package": "1C1G" }
}
```

文件就绪后，通过 `GET /gate/sources` 发现其 `id`，再调用 `POST /gate/services` (`action: "add"`) 加入监控。

### 3.6 节点、上游订阅源与多端订阅管理（`/gate/subs/*` 与 `/sub/<token>`）

> 所有 `/gate/subs/*` 接口均为 `POST` + `Content-Type: application/json`（上限 72,000 字节），需已登录 Cookie 与 `Origin`。

| 端点 | 支持的 `action` 与核心字段 | 说明 |
| --- | --- | --- |
| `/gate/subs/nodes` | `import_uri` (`uri`, 可选 `name`/`vpsId`/`policy`)；`add` / `edit` (`protocol`: `vless`/`hysteria2`/`ss`, `name`, `server`, `port`, `sni`, `vpsId`, `policy`, 协议字段)；`toggle` (`id`)；`reorder` (`order`: `[id...]`)；`remove` (`id`, `confirm: true`) | 自建节点支持独立连接地址 `server` 与 TLS `sni`；`vpsId` 关联监控卡片 ID，`policy` 可选 `inherit`/`demote`/`keep`/`exclude` |
| `/gate/subs/upstreams` | `add` / `edit` (`name`, `url` 须公网 `https://`, `intervalMinutes`, `enabled`)；`toggle` (`id`)；`sync` (可选 `id`)；`remove` (`id`, `confirm: true`) | 定时同步上游订阅，内置 SSRF 拦截与失败缓存防雪崩 |
| `/gate/subs/profiles` | `add` / `edit` (`name`, `scope`: `all`/`selected`, `nodeIds`, `upstreamIds`, `autoIncludeNew`, `orderMode`: `global`/`custom`, `customOrder`, `policy`, `useGlobalTemplate`, `template`, `maxDevices`: `0–1000`, `limitAction`: `warn`/`block`, `allowSharedLink`: `true`/`false`)；`toggle` (`id`)；`reorder_nodes` (`id`, `order`)；`remove` (`id`, `confirm: true`) | 多订阅隔离管理，每套订阅拥有独立 32 字节高熵共享 Token、共享总链接开关（`allowSharedLink`）、独立 24h 设备上限与超限策略（`warn` 仅预警 / `block` 超限返回 `403`） |
| `/gate/subs/devices` | `add` (`subId`, `name`, `clientHint`: `auto`/`clash`/`shadowrocket`/`surge`/`singbox`, 可选 `note`, `enabled`)；`edit` (`subId`, `deviceId`, `name`/`clientHint`/`note`/`enabled`)；`toggle` (`subId`, `deviceId`, 可选 `enabled`)；`rotate` (`subId`, `deviceId`, `confirm: true`)；`remove` (`subId`, `deviceId`, `confirm: true`) | 每台真实设备独立高熵专属链接（`/sub/<device_token>`，无需改动反代白名单）；切换 IPv4/IPv6 或代理出口严格聚合为单行且只计 1 台设备；单设备停用/轮换/删除立即生效（返回 `403`），不影响同订阅下其他设备 |
| `/gate/subs/clients` | `block` / `unblock` (`subId`, `deviceKey`)；`alias` (`subId`, `deviceKey` 或 `deviceKeys`, `alias`)；`set_shared` (`subId`, `allowSharedLink`: `true`/`false`)；`clear` (`subId`, 可选 `keepBlocked: true/false`) | 下游设备监控、共享总链接开关、未命名记录中文别名设置与单设备手动拦截/解封，立即生效并原子持久化 |
| `/gate/subs/settings` | `policy` (`demote`/`keep`/`exclude`), `template`, 可选 `subId` | 更新全局或指定订阅的 VPS 异常联动策略与 Mihomo YAML 模板 |
| `/gate/subs/validate-template` | `template` | 离线校验 Mihomo YAML 模板语法与占位符（`{{PROXIES}}`, `{{PROXY_NAMES}}`, `{{CUSTOM_NAMES}}`, `{{UPSTREAM_NAMES}}`） |
| `/gate/subs/export-url` | `client` (`auto`/`shadowrocket`/`clash`/`surge`/`singbox`), 可选 `subId`, 可选 `deviceId` | 返回共享订阅 URL 或指定命名设备的专属订阅 URL（**切勿写入日志**） |
| `/gate/subs/rotate-token` | `confirm: true`, 可选 `subId` | 轮换共享总链接 Token，旧共享链接立即失效并重置共享遥测，保留已命名设备槽位不受影响 |

#### 下游设备「一机一专属链接」、出口自动识别与两级可控 Block 速查（v1.6.0+）

1. **为每台设备创建命名专属链接**（`POST /gate/subs/devices` + `POST /gate/subs/export-url`）：
   ```json
   { "action": "add", "subId": "s0123456789abcdef", "name": "Router OpenClash", "clientHint": "clash", "note": "Home Gateway" }
   { "subId": "s0123456789abcdef", "deviceId": "dev_0123456789ab", "client": "clash" }
   ```
   - 专属链接继续复用 `/sub/<device_token>` 路径前缀，与现有 Caddy / Nginx / Cloudflare Tunnel `/sub/*` 白名单 100% 兼容，**无需修改任何反代配置**。
   - 同一命名设备无论切换 IPv4/IPv6、Wi-Fi/5G、不同代理出口或客户端小版本升级，遥测始终严格按 `deviceId` 聚合并仅计为 **1 台** 24h 活跃设备（同时保留最多 8 条去重 `recentExits` 轨迹）。
   - 单设备支持独立开关（`action: "toggle"`）、独立轮换 Token（`action: "rotate"`, `confirm: true`）与删除（`action: "remove"`, `confirm: true`）；停用或删除后该设备拉取即刻返回 `403`，不影响同订阅下其他设备。
   - 当全部设备迁移至专属链接后，可通过 `POST /gate/subs/clients`（`{"action": "set_shared", "subId": "...", "allowSharedLink": false}`）关闭共享总链接（关闭后共享总链接返回 `403`）。
2. **纯本地已知出口 IP 智能翻译（零外联、零硬编码）**：
   - `GET /gate/subs` 返回的 `subscriptions[].devices[]`（含 `recentExits[]`）与 `subscriptions[].telemetry.clients[]` 均自动附加 `exitLabel` 与 `exitKind` 字段：
     - `known_vps`：命中当前实例受监控 VPS 的 IPv4/IPv6 或探针已上报 IP → `经 <服务名> · IPv4/IPv6`
     - `known_node`：命中订阅节点池中字面量 IP 节点 → `经节点 <节点名>`
     - `lan`：RFC1918 / `127.0.0.0/8` / `169.254.0.0/16` / `::1` / `fc00::/7` / `fe80::/10` → `局域网直连`
     - `public`：其他公网地址 → `公网 IPv4` / `公网 IPv6`（命名设备出现新的近期公网出口时额外标记 `isNewExit: true`）
3. **配置每条订阅的 24h 设备上限与超限策略**（`POST /gate/subs/profiles`）：
   ```json
   {
     "action": "edit",
     "id": "s0123456789abcdef",
     "maxDevices": 5,
     "limitAction": "block"
   }
   ```
   - `maxDevices: 0` 表示不限制（默认）；正整数表示 24 小时内允许的最大活跃真实设备数（每个已命名设备无论切换多少出口仅计 1 台；共享总链接未命名记录按别名或指纹去重计入）。
   - `limitAction: "warn"`（默认）：超限仅在 `GET /gate/subs` 的 `subscriptions[].telemetry.overLimit` 标记预警，不阻断拉取。
   - `limitAction: "block"`：已在 24 小时窗口内放行的活跃设备继续正常返回 `200`，超出上限的新设备返回 **`HTTP 403`**（`Cache-Control: no-store`）并记录 `limit_exceeded` 事件供审计。
4. **共享总链接别名、手动拉黑 / 解封与清空记录**（`POST /gate/subs/clients`）：
   ```json
   { "action": "alias",      "subId": "s0123456789abcdef", "deviceKey": "a1b2c3d4e5f60718", "alias": "Office Laptop" }
   { "action": "set_shared", "subId": "s0123456789abcdef", "allowSharedLink": false }
   { "action": "block",      "subId": "s0123456789abcdef", "deviceKey": "a1b2c3d4e5f60718" }
   { "action": "unblock",    "subId": "s0123456789abcdef", "deviceKey": "a1b2c3d4e5f60718" }
   { "action": "clear",      "subId": "s0123456789abcdef", "keepBlocked": false }
   ```
   - `block` 立即生效并释放其 24h 活跃名额，来自 `198.51.100.10` 等目标设备的共享总链接拉取即刻返回 `HTTP 403`；执行 `/gate/subs/rotate-token` 时会自动清空该订阅的共享总链接旧遥测与旧拦截名单，同时保留命名设备槽位。

**客户端直出端点（免登录，高熵 Token 鉴权）：**
- `GET /sub/<token>?client=shadowrocket`（Base64 URI）
- `GET /sub/<token>?client=clash`（Mihomo / Clash YAML）
- `GET /sub/<token>?client=surge`（Surge `.conf`）
- `GET /sub/<token>?client=singbox`（Sing-box 1.11+ JSON）
- 不传 `client` 时依据请求 `User-Agent` 自动识别客户端格式；响应头强制 `Cache-Control: no-store, no-cache, must-revalidate`。

---

## 4. 上线验收清单与回退路径

### 4.1 端到端验收清单（Agent 交付前逐项核验）

1. **容器安全与健康**：
   - `docker inspect` 确认非 root（`99:100`）、`ReadonlyRootfs: true`、`private/` 为 `:ro`、`state/` 为 `:rw`、权限均为 `0700`。
   - 容器内 `GET http://127.0.0.1:8080/health` 返回 `200`；公网 `GET $BASE/health` 返回 `404` 或 `403`。
2. **认证、HSTS 与 PWA 路由**：
   - 未登录 `GET $BASE/gate/status` 与 `GET $BASE/gate/auth` 返回 `401`；`GET $BASE/gate/auth/meta` 返回 `200` 且仅含 3 个布尔字段、无敏感信息。
   - HTTPS 反代模式下，确认响应头包含 `Strict-Transport-Security: max-age=31536000; includeSubDomains`、`Cache-Control: private, no-store`（敏感接口）以及 `Content-Security-Policy`（无任何外联域名）。
   - 未登录访问 `/`、`/manifest.webmanifest`、`/sw.js`、`/icon-192.png`、`/icon-512.png`、`/icon-maskable-512.png`、`/apple-touch-icon.png` 均返回 `200`，且 `/sw.js` 含 `Service-Worker-Allowed: /`。
3. **服务管理、排序与重启持久化**：
   - 登录后 `GET $BASE/gate/status` 返回 `200`，记录 `revision` 与当前 `cards` 顺序。
   - 调用 `POST $BASE/gate/services` 执行 `action: "reorder"` 调整顺序，确认返回 `200`、`revision + 1`、`cards` 按新顺序返回。
   - 重启容器（`docker compose restart mantispa`）后再次 `GET $BASE/gate/status`，确认 `cards` 顺序严格保持且无数据丢失。
4. **探针与订阅链路**：
   - 若已接入探针，验证 60 秒内 `hosts[id].presence.status` 变为 `online`。
   - 若已配置订阅，验证四端导出 `GET /sub/<token>?client=...` 返回 `200` 且非空，响应头含 `no-store`，且反代访问日志中 **0 条 `/sub/` 泄露记录**。
5. **收尾清理**：
   - 删除临时 Cookie Jar 与脚本临时文件，确认未在终端/回复中输出任何明文凭证。

### 4.2 凭据误锁紧急恢复（仅 Passkey 误锁 / 丢失 TOTP 与恢复码）

若因开启「仅允许通行密钥登录」后丢失全部 Passkey，或丢失 TOTP 验证器及全部一次性恢复码而无法登录网页控制台，**无需重置监控状态或订阅密钥库**，在宿主机按以下任一方式恢复即可：

- **方式一（推荐 · 环境变量软恢复，保留已注册 Passkey 列表）：**
  1. 在容器环境变量中临时增加 `MONITOR_AUTH_RESET=1` 并重启容器（`docker compose up -d`）；
  2. 启动时后端会自动将 `passwordDisabled` 恢复为 `false` 并关闭 TOTP 2FA；
  3. 立即使用 `private/password` 登录控制台，在「设置 → 安全与凭据认证」重新注册备用 Passkey 或重置 TOTP；
  4. **务必移除 `MONITOR_AUTH_RESET=1`** 并再次重启容器，避免后续重启重复关闭 2FA。
- **方式二（彻底清空认证库，回到初始单密码登录）：**
  ```sh
  docker compose stop mantispa
  rm -f /srv/mantispa/state/auth_vault.json
  docker compose start mantispa
  ```
  该操作仅删除 `state/auth_vault.json`，不会影响 `state/status.json`、`state/subs_vault.json` 与 `state/sub_telemetry.json`。

### 4.3 快速回退路径

```sh
# 1. 立即备份当前状态目录（保留 0700/0600 权限）
cp -a /srv/mantispa/state "/srv/mantispa/state.bak.$(date +%Y%m%d%H%M%S)"

# 2. 将 docker-compose.yml 中的镜像标签回退到上一个已知稳定版本（例如 v1.2.1）
# image: leeyang1990/mantispa:v1.2.1

# 3. 拉取并重建容器，验证 /health 与 /gate/status 恢复正常
docker compose pull && docker compose up -d --force-recreate
```
