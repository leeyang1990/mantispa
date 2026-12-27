<div align="center">

<img src="docs/assets/hero-banner.jpg" alt="Mantispa — Unified VPS Telemetry & Multi-Client Subscriptions" width="100%" />

<br />

# Mantispa（螳蛉）

**轻量级自托管 VPS 实时遥测监控与多端代理订阅一体化控制台**
<br />
*Unified VPS Telemetry & Multi-Client Subscriptions — Zero External Database, Zero Vendor Lock-in*

<p>
  <a href="https://github.com/leeyang1990/mantispa/actions/workflows/docker-publish.yml">
    <img src="https://github.com/leeyang1990/mantispa/actions/workflows/docker-publish.yml/badge.svg" alt="CI & Docker Hub Publish" />
  </a>
  <a href="https://hub.docker.com/r/leeyang1990/mantispa">
    <img src="https://img.shields.io/docker/v/leeyang1990/mantispa?sort=semver&label=Docker%20Hub&logo=docker&color=2496ED" alt="Docker Hub" />
  </a>
  <a href="https://hub.docker.com/r/leeyang1990/mantispa">
    <img src="https://img.shields.io/docker/pulls/leeyang1990/mantispa?label=Pulls&logo=docker&color=0ea5e9" alt="Docker Pulls" />
  </a>
  <img src="https://img.shields.io/badge/Multi--Arch-amd64%20%7C%20arm64-0ea5e9" alt="Multi-Arch amd64 / arm64" />
  <img src="https://img.shields.io/badge/Python-3.11%2B%20Zero%20Deps-10b981?logo=python&logoColor=white" alt="Python 3.11+ Zero Dependencies" />
  <img src="https://img.shields.io/badge/PWA-iOS%20%26%20Android%20Ready-6366f1" alt="PWA Ready" />
  <img src="https://img.shields.io/badge/Memory-~35%20MiB%20RSS-14b8a6" alt="~35 MiB RSS" />
</p>

<p>
  <a href="#为什么是-mantispa螳蛉">为什么是 Mantispa</a> ·
  <a href="#全厂商通用--开箱零配置成本">全厂商通用</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#3-步快速部署docker-compose">3 步快速部署</a> ·
  <a href="#ai-agent-自动部署与配置">AI Agent 自动部署</a> ·
  <a href="#架构与安全设计">架构与安全</a> ·
  <a href="#本地开发与测试">本地开发与测试</a>
</p>

</div>

---

## 为什么是 Mantispa（螳蛉）？

自然界中的 **螳蛉（*Mantispidae*）** 是一种罕见的跨界昆虫——它同时拥有**螳螂般的捕猎前足**（敏锐感知、精准锁定）与**脉翅目特有的透明网状翅脉**（轻盈透明、多路联通）。

在开源自托管领域，**VPS 监控探针**与**多端代理订阅聚合工具**长期各自为政：当某台主机意外失联或月流量即将耗尽时，监控面板发出了告警，客户端里的订阅列表却毫不知情，依然反复尝试连接失效节点。

**Mantispa** 将这两个割裂的世界合二为一：

- **前足 · 轻量遥测感知**：零依赖监测任意 Linux VPS 的在线状态、月流量余量、CPU / 内存 / 磁盘 / 负载、实时带宽与近 30 轮 TCP 延迟；
- **网翅 · 多端订阅编排**：管理自建多协议节点与上游订阅源，根据 VPS 实时监控健康度**自动将离线或超流节点沉底或排除**，并通过内存预编译快照以亚毫秒延迟直出至四大主流客户端。

---

## 全厂商通用 · 开箱零配置成本

> **不绑定任何 VPS 厂商专有 API，无需手改代码或手写 JSON 配置文件。**

Mantispa 面向所有标准 Linux VPS 与多协议节点设计，无论你的机器来自哪一家云服务商或独立机房，只要是标准 Linux（Ubuntu / Debian / Alpine / Rocky / CentOS 等，`x86_64` 与 `arm64` 均支持），均可**全程在网页界面内完成接入与管理**：

- **零手工配置文件**：全新容器仅需一个访问密码文件即可直接启动登录，不依赖任何预设主机列表或第三方商家账单配置；
- **三种零门槛接入方式（网页点选即用）**：
  1. **一键只读轻量探针**：在网页点击「添加服务」生成一次性带 SHA-256 校验的安装命令，在任意 Linux 主机执行一次即可自动上报系统遥测与网口流量，并按自定义**每月重置日 / 时区 / 双向或单向计费**自动核算剩余月流量；
  2. **纯 TCP 延迟监测**：无需登录目标主机，只需填入 `公网 IPv4:端口` 即可每分钟监测连通与延迟曲线；
  3. **多协议节点与任意上游聚合**：支持直接粘贴单条 `vless://`、`hy2://`、`hysteria2://`、`ss://` 链接一键解析导入，也支持挂载任意标准 HTTPS 上游订阅定时同步（含失败缓存兜底防雪崩）。

---

## 核心特性

| 维度 | 特性说明 |
| --- | --- |
| **极简轻量 · 零外部数据库** | Python 3.11+ 单进程运行，**零第三方 Python 运行依赖**、零前端构建工具链、零外部 CDN/字体；纯本地 JSON 原子持久化（`fsync + replace`），支持在设置页拖拽或按键自由调整所有监控服务卡片排序并即时同步总览页，容器常驻内存仅约 **35 MiB RSS**，适配 NAS / Unraid / 低配小鸡长期常驻。 |
| **监控健康度实时联动订阅** | 自建代理节点可一键关联受监控 VPS；当关联主机**离线**或**月流量耗尽**时，自动按订阅或节点策略执行 **沉底备用 / 保持原序 / 排除导出**，并内置**防空订阅兜底保护**，避免极端故障下返回空配置。 |
| **四端原生导出 + UA 自动识别** | 支持多套独立订阅配置（各自独立高熵 Token、节点范围、排序与模板），经内存预编译快照亚毫秒直出（本地实测 p95 `< 0.5 ms`）：<br>• **Shadowrocket / V2Ray**（Base64 URI 列表）<br>• **Clash / Mihomo / OpenClash**（YAML + 可视化代码抽屉实时语法校验）<br>• **Surge**（`.conf`，自动过滤不兼容协议并防 INI 注入）<br>• **Sing-box 1.11+**（现代 JSON，含 IPv6 与私网直连规则）<br>严格分离连接地址 `server` 与 TLS `sni`，并支持依据 `User-Agent` 自动匹配导出格式。 |
| **每台设备专属订阅链接 + 出口自动识别** | 支持为每台真实设备分配独立高熵命名专属链接（复用 `/sub/<token>` 零反代改动），无论切换 Wi-Fi / 5G / IPv4 / IPv6 或不同代理出口均按真实设备聚合不分裂且只计 1 台设备；内置**纯本地零外联已知出口 IP 智能翻译**（自动识别受监控 VPS、节点池与局域网出口，告别满屏裸 IP），并支持单设备独立启停/轮换、共享总链接开关、客户端聚合折叠视图及两级可控 24h 设备上限与 Block 拦截。 |
| **10 套整页级内置主题** | 不仅是换色，而是完整重塑布局、排版与交互语言：<br>• **旗舰主题（3 套）**：**液态玻璃（`glass`，默认）**、**暗夜曜石（`obsidian`，左侧导览栏）**、**瑞士精密（`swiss`，建筑网格线条）**<br>• **经典主题（7 套）**：卡片、真实终端、ASCII、活动监视器、机房监控墙、电子墨水、复古掌机 |
| **移动端适配 & PWA 桌面安装** | 手机端（375–430px）自动切换悬浮磨砂底部 Dock 与底部抽屉，零横向溢出；内置标准 Web App Manifest、高清无元数据 PNG 图标与零缓存敏感数据的极简 Service Worker，支持 **Android Chrome 安装应用**与 **iOS / iPadOS 添加到主屏幕**全屏独立运行，状态栏 `theme-color` 随 10 套主题自动同步。 |
| **极简高级登录页 · Passkey + TOTP 2FA** | 全新精雕暗夜通透玻璃登录舞台，针对 **仅 Passkey 一键登录**、**密码+Passkey 混合登录** 与 **TOTP 二步验证** 分别优化视觉层次与触控体验；零第三方依赖内置标准 **W3C WebAuthn Passkey**（支持 `ES256` / `RS256` 真公钥验签，原生兼容 Bitwarden Passkey、Apple 钥匙串、1Password 与 YubiKey）与 **RFC 6238 6 位 TOTP 动态码**（纯本地前端离线 SVG 二维码零外联、防重放步长记录、8 个一次性 PBKDF2 恢复码），HTTPS 反向代理下自动补齐 HSTS，并支持 `MONITOR_AUTH_RESET=1` 防误锁紧急恢复。 |
| **纵深安全隔离** | 强会话（`HttpOnly; SameSite=Strict`，HTTPS 反向代理下自动启用 `__Secure-` + `Secure` + HSTS）、按真实客户端 IP 实施登录/Passkey/TOTP 统一防爆破限流（`429`）、`Host`/`Origin` CSRF 防护、只读根文件系统、非 root 运行（`UID 99 / GID 100`）、`0600` 独立认证库（`auth_vault.json`）与订阅密钥库（`subs_vault.json`）、`/sub/<token>` 恒定时间比对与 `Cache-Control: no-store` 防泄露。 |

---

## 界面预览

> 以下全部界面截图均基于 **100% 合成的 RFC 演示数据**（`example.com` 占位域名）在高分视网膜屏下采集。

### 桌面端旗舰主题 · 液态玻璃（Liquid Glass · 默认）

<img src="docs/assets/preview-glass.png" alt="Mantispa 液态玻璃默认主题总览" width="100%" />

### 桌面端旗舰主题 · 暗夜曜石（Obsidian Dark · 左侧导览工作台）

<img src="docs/assets/preview-obsidian.png" alt="Mantispa 暗夜曜石左侧导览主题总览" width="100%" />

### 多端订阅与监控联动 · 离线自动沉底 & 四端一键导出

<img src="docs/assets/preview-subs.png" alt="Mantispa 多端订阅导出与 VPS 异常联动沉底预览" width="100%" />

### 移动端响应式 & PWA 独立应用（`390×844`）

<div align="center">
  <img src="docs/assets/preview-mobile.png" alt="Mantispa 移动端响应式与底部悬浮导航" width="320" />
</div>

---

## AI Agent 自动部署与配置

> **习惯用 Claude Code、Codex、Antigravity、Cursor 等 AI Agent 运维？**  
> 直接将本仓库地址或目录交给你的 AI Agent，并提示它阅读仓库根目录的 **[`AGENTS.md`](AGENTS.md)** 即可全自动完成容器部署（本地 / Caddy / Nginx / Cloudflare Tunnel）、权限加固、API 接入 VPS 探针、调整卡片排序、多端订阅编排与上线验收——网页 UI 依然保持极简安全，无需手写底层配置。

---

## 3 步快速部署（Docker Compose）

> Docker Hub 官方镜像为 **`leeyang1990/mantispa`**（`docker pull leeyang1990/mantispa:latest`），同时提供 `linux/amd64` 与 `linux/arm64` 多架构镜像。

### 第 1 步：创建目录并生成登录密码

```sh
mkdir -p mantispa && cd mantispa
umask 077
mkdir -p private state
python3 -c 'from pathlib import Path; import secrets; p=Path("private/password"); pw=secrets.token_urlsafe(24); p.open("x").write(pw+"\n"); print("登录密码:", pw)'
chown -R 99:100 private state
chmod 700 private state
chmod 600 private/password
```

> 密码文件要求 16–128 字节随机字符串，仅属主可读（`0600`）。如宿主机或 Unraid 使用其他非 root UID/GID，同步调整 `chown` 与 Compose 中的 `user:` 即可。

### 第 2 步：保存 `docker-compose.yml` 并启动

```yaml
services:
  mantispa:
    image: leeyang1990/mantispa:latest
    container_name: mantispa
    user: "99:100"
    restart: unless-stopped
    environment:
      MONITOR_CONFIG: "/private"
      MONITOR_STATE: "/state"
      # 本地直连预览保持默认；公网反向代理 HTTPS 请改为 https://monitor.example.com
      MONITOR_INGEST_URL: "http://127.0.0.1:8080"
      MONITOR_TRUST_PROXY: "0"
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./private:/private:ro
      - ./state:/state:rw
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 96
    mem_limit: 256m
    stop_grace_period: 35s
```

```sh
docker compose up -d
```

### 第 3 步：打开网页控制台，全程 UI 添加主机与订阅

1. 浏览器访问 `http://127.0.0.1:8080`，输入第 1 步生成的登录密码；
2. 点击 **「＋ 添加服务」**，添加任意厂商的 Linux VPS（复制一键探针安装命令或仅填 `IPv4:端口` 测 TCP 延迟）；
3. 切至 **「节点」** 与 **「订阅」** 标签页，添加自建代理节点或上游订阅源，复制对应客户端的专属订阅链接即可使用。

> 如需在 Unraid 上将目录挂载至 `/app/private` 与 `/app/state`，只需设置 `MONITOR_CONFIG=/app/private` 与 `MONITOR_STATE=/app/state`。

---

## 公网 HTTPS 反向代理部署（Caddy / Nginx）

当需要接收远端 VPS 探针上报、在公网安全访问控制台或让客户端拉取 `/sub/<token>` 订阅链接时，推荐使用镜像内置的反向代理专用入口 `nas_server.py`：

- 覆盖启动命令：`command: ["python", "-B", "nas_server.py"]`
- 设置 `MONITOR_INGEST_URL=https://monitor.example.com`
- 设置 `MONITOR_PROXY=CaddyV2`（反向代理所在容器名或内网 IP）
- 设置 `MONITOR_TRUST_PROXY=1`（信任反向代理覆写的 `X-Real-IP` 用于限流）

### Caddy 示例（含 6 个 PWA 静态路径与零日志防泄露）

```caddyfile
monitor.example.com {
    # 重要：切勿将 /sub/<token> 路径或登录请求体写入访问日志
    log {
        output discard
    }

    @allowed path / /site.css /app.js /manifest.webmanifest /sw.js \
        /icon-192.png /icon-512.png /icon-maskable-512.png /apple-touch-icon.png \
        /gate/* /probe/* /sub/*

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

### Nginx 路径白名单参考

如需使用 Nginx，请同样仅代理上述白名单路径（`/`, `/site.css`, `/app.js`, `/manifest.webmanifest`, `/sw.js`, `/icon-192.png`, `/icon-512.png`, `/icon-maskable-512.png`, `/apple-touch-icon.png`, `/gate/`, `/probe/`, `/sub/`），并对 `/sub/` 配置 `access_log off;` 以及转发 `Host`、`X-Forwarded-Proto https` 与 `X-Real-IP $remote_addr`。

---

## 环境变量说明

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `MONITOR_CONFIG` | `/private`（容器内） | 只读私有配置目录（仅需 `password`），目录 `0700`、文件 `0600` |
| `MONITOR_STATE` | `/state`（容器内） | 持久化状态目录（`status.json`、`subs_vault.json`、`sub_telemetry.json`、`auth_vault.json`），权限 `0700` |
| `MONITOR_INGEST_URL` | `http://127.0.0.1:8080` | 探针上报与订阅导出链接的公开根地址（公网部署须为 `https://`） |
| `MONITOR_PROXY` | `CaddyV2` | `nas_server.py` 模式下唯一允许连接后端的反向代理容器名/主机 |
| `MONITOR_TRUST_PROXY` | `0` | 设为 `1` 时读取可信反向代理转发的真实客户端 IP（`CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP`）用于限流与设备统计 |
| `MONITOR_AUTH_RESET` | `0` | 紧急恢复开关：设为 `1` 启动一次可恢复密码登录并关闭 TOTP 2FA（恢复后请立即移除） |
| `MONITOR_SUB_ALLOW_LOCAL` | `0` | 仅本地自动化测试用；设为 `1` 时允许上游订阅访问回环地址 |

### 升级与回滚

- **平滑升级**：`docker compose pull && docker compose up -d` 即可完成升级；`private/` 与 `state/` 持久化数据向后兼容（旧版单订阅库首次启动自动无损迁移至多订阅 v2）。
- **快速回滚**：先备份 `state/`，切回指定版本标签（如 `leeyang1990/mantispa:v1.2.1` 或 `sha-xxxxxxx`）后重建容器。

---

## 架构与安全设计

| 层级 | 设计实现 |
| --- | --- |
| **持久化与权限边界** | 监控状态位于 `state/status.json`，节点凭证与订阅 Token 隔离存储于 `state/subs_vault.json`，下游设备遥测存储于 `state/sub_telemetry.json`，Passkey 公钥与 TOTP 配置隔离存储于 `state/auth_vault.json`（均 `0600` 原子写入，目录 `0700`）；未启用 Passkey/TOTP 时不生成 `auth_vault.json`，老部署无缝兼容；前端 DOM、`/gate/auth/meta`、`/gate/status`、`/sub/*` 与 `GET /gate/subs` 永不回传明文密码、UUID、TOTP 密钥或完整 Token。 |
| **管理端认证与防 CSRF** | 支持单密码、Passkey（W3C WebAuthn Level 2：`ES256`/`RS256` 纯标准库公钥验签、120s 一次性挑战、`origin`/`rpIdHash`/`UP`/`signCount` 严格校验）与 RFC 6238 TOTP 2FA（防重放 + PBKDF2 一次性恢复码）；密码/Passkey/TOTP 统一按真实客户端 IP 限流防爆破（`429`）；会话 Cookie 严格设置 `HttpOnly; SameSite=Strict`（HTTPS 下启用 `__Secure-` + `Secure` + `Strict-Transport-Security` HSTS）；所有写操作校验 `Host` 与 `Origin`；严格 CSP（`default-src 'none'`，TOTP 二维码纯前端本地生成 SVG 零外联）。 |
| **订阅端点安全** | 每个订阅拥有独立 32 字节高熵 Token，采用 `secrets.compare_digest` 恒定时间比对、错误尝试限流 `429` 与 `Cache-Control: no-store`，支持一键刷新轮换 Token 且可单独停用。 |
| **出站防护与反注入** | 上游订阅默认仅允许公网 `https://` 并直连已解析校验的公网 IP（防 DNS 重绑定与 SSRF，单次上限 1 MiB）；严格防御 YAML、Surge INI 与控制字符注入。 |
| **PWA 隐私边界** | Service Worker 仅接管应用壳可安装性，明确旁路 `/gate/*`、`/sub/*`、`/probe/*` 且不调用 `CacheStorage` 缓存任何敏感数据；Manifest 与 4 套 PNG 图标开放无登录读取以便系统安装器校验。 |
| **容器最小权限** | `python:3.13-slim` 非 root 用户（`UID 99 / GID 100`）、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`、进程数与内存硬限额。 |

---

## 本地开发与测试

所有自动化测试均使用 RFC 占位符与临时隔离目录，绝不接触真实主机、真实节点或本机私有配置：

```sh
# 0. 克隆仓库
git clone https://github.com/leeyang1990/mantispa.git && cd mantispa

# 1. 全量单元、安全与 PWA 集成测试
python3 -B -Werror::ResourceWarning -m unittest -v

# 2. 前端脚本语法检查
node --check static/app.js && node --check static/sw.js

# 3. 仓库脱敏与密钥防泄漏扫描
python3 -B scripts/check_sanitized.py

# 4. Docker Compose 校验、构建与无外网隔离容器冒烟测试
docker compose config -q
docker build -t local/mantispa:verify .
python3 -B test_container.py local/mantispa:verify

# 5. 可选：Playwright 全 10 套主题 + 移动端 + PWA 回归测试
BROWSER_CHANNEL=chrome python3 -B browser_test.py
```
