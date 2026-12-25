# VPS Monitor

轻量级自托管 **VPS 流量监控 + 多端代理订阅管理** 一体化控制台。Python 3.11+ 单进程运行，零第三方 Python 运行依赖、零前端构建工具链、零外部 CDN/字体依赖，适合 Unraid / Docker / Linux 长期低占用常驻（常驻内存约 35 MiB RSS）。

---

## 核心特性

### 1. 一体化四视图旗舰控制台 & 10 套内置主题
- **总览（Overview）**：Bento 指标摘要 + VPS / JMS 流量余量、在线/离线判定、CPU/内存/磁盘/负载、实时上下行与近 30 轮 TCP 建连延迟对比。
- **节点（Nodes）**：管理自建代理节点（**VLESS** TLS/Vision/Reality、**Hysteria2**、**Shadowsocks**）与上游订阅源（自动定时同步 + 失败缓存兜底防雪崩），支持单条 URI 快速解析导入、拖拽/`↑↓` 排序、独立 `server` 与 TLS `sni` 字段严格分离。
- **订阅（Subscriptions）**：多订阅管理（各自独立高熵 Token、节点纳入范围、独立排序、监控异常联动策略与专属模板），支持 4 类客户端一等导出并经内存预编译快照毫秒级直出（本地实测 p95 `< 0.5 ms`）：
  - **Shadowrocket / V2Ray**（Base64 URI 列表）
  - **Clash / Mihomo / OpenClash**（YAML + 自定义模板与右侧滑出代码抽屉实时语法校验）
  - **Surge**（`.conf`，内置兼容过滤与防 INI 注入）
  - **Sing-box 1.11+**（现代 `.json` 配置，含 IPv6 与私网直连规则）
- **设置（Settings）**：服务管理、全局默认监控联动策略（`沉底` / `保持` / `排除`，内置防空兜底保护）与 10 套内置预设主题画廊：
  - **旗舰主题（3 套）**：**液态玻璃（`glass`，默认）**、**暗夜曜石（`obsidian`，左侧导览栏）**、**瑞士精密（`swiss`，建筑网格线条）**
  - **经典主题（7 套）**：卡片、真实终端、ASCII、活动监视器、机房监控墙、电子墨水、复古掌机
- **全端适配 & PWA 桌面安装**：桌面端宽屏工作台 + 手机端（375–430px）底部悬浮磨砂 Dock 与 iOS Bottom Sheet 抽屉，零横向溢出；内置标准 Web App Manifest、高清 PNG 图标与零缓存敏感数据的极简 Service Worker，支持 Android Chrome 安装应用与 iOS/iPadOS 添加到主屏幕全屏独立运行，状态栏颜色随 10 套主题自动同步。

### 2. 安全设计
- **独立密钥库与最小暴露**：节点凭证、上游订阅 URL 与各订阅独立 32 字节高熵 Token 隔离存储于 `MONITOR_STATE/subs_vault.json`（原子写入 + `0600` 权限，目录 `0700`），与 `status.json` 分离；`/gate/status`、`GET /gate/subs` 与前端 DOM 永不回传明文密码/UUID/Token。
- **双轨强鉴权**：管理会话采用 `HttpOnly; SameSite=Strict` Cookie（HTTPS 反向代理模式自动启用 `__Secure-` 与 `Secure`）、`Host`/`Origin` CSRF 校验与登录限流；导出端点 `/sub/<token>` 采用 SHA-256 恒定时间比对（`secrets.compare_digest`）、防爆破 `429` 与 `Cache-Control: no-store`。
- **出站防 SSRF 与防注入**：上游订阅默认仅允许公网 `https://`（直连已校验 IP 防 DNS 重绑定，单次上限 1 MiB）；严格防 YAML / Surge INI / 控制字符注入。
- **容器加固**：默认非 root 运行（`UID 99 / GID 100`，可通过构建参数或 `user:` 覆盖）、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`。

---

## 快速部署（Docker / Unraid）

### 1. 准备私有配置与状态目录

```sh
umask 077
mkdir -p private state
python3 -c 'from pathlib import Path; import secrets; p=Path("private/password"); p.open("x").write(secrets.token_urlsafe(24)+"\n")'
chown -R 99:100 private state
chmod 700 private state
chmod 600 private/password
```

> 密码文件为 `private/password`（16–128 字节随机字符串）。如需指定其他非 root UID/GID（如 Unraid 自定义用户），同步调整 `chown` 与 Compose 中的 `user:` 即可。

### 2. 使用 Docker Hub 镜像或本地构建启动

```sh
# 方式 A：使用 Docker Compose 本地构建并启动（仅监听宿主机 127.0.0.1:8080）
docker compose config -q
docker compose up -d --build
docker compose ps

# 方式 B：直接拉取 Docker Hub 多架构镜像（linux/amd64, linux/arm64）
# 将 <username> 替换为你的 Docker Hub 用户名
VPS_MONITOR_IMAGE=<username>/vps-monitor:latest docker compose up -d
```

- 默认将宿主机 `./private` 挂载至 `/private`（只读）、`./state` 挂载至 `/state`（读写）。
- 如 Unraid 模板偏好挂载至 `/app/private` 与 `/app/state`，只需设置环境变量 `MONITOR_CONFIG=/app/private` 与 `MONITOR_STATE=/app/state`。

### 3. 反向代理 HTTPS 模式（Unraid + Caddy 等）

镜像内置 `nas_server.py` 用于反向代理 HTTPS 站点：

- 覆盖启动命令：`command: ["python", "-B", "nas_server.py"]`
- 必设环境变量：
  - `MONITOR_INGEST_URL`：对外 HTTPS 站点根地址（例如 `https://monitor.example.com`）
  - `MONITOR_PROXY`：反向代理容器名（默认 `CaddyV2`）
  - `MONITOR_TRUST_PROXY`：是否在探针/订阅限流中读取反向代理覆写的 `X-Real-IP`（`0` 或 `1`）
- 反向代理需转发 `/`、`/site.css`、`/app.js`、`/manifest.webmanifest`、`/sw.js`、`/icon-192.png`、`/icon-512.png`、`/icon-maskable-512.png`、`/apple-touch-icon.png`、`/gate/*`、`/probe/*` 与 `/sub/*`（**切勿在访问日志中记录 `/sub/*` 路径或密码请求体**）。

---

## 环境变量说明

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `MONITOR_CONFIG` | `/private`（容器内） | 只读私有配置目录（含 `password`），权限 `0700` |
| `MONITOR_STATE` | `/state`（容器内） | 持久化状态目录（含 `status.json`、`subs_vault.json`），权限 `0700` |
| `MONITOR_INGEST_URL` | `http://127.0.0.1:8080` | 探针上报与订阅导出链接的公开根地址 |
| `MONITOR_PROXY` | `CaddyV2` | `nas_server.py` 模式下允许访问的反向代理主机/容器名 |
| `MONITOR_TRUST_PROXY` | `0` | 设为 `1` 时信任反向代理覆写的 `X-Real-IP` |
| `MONITOR_SUB_ALLOW_LOCAL` | `0` | 仅本地测试用；设为 `1` 时允许上游订阅访问回环 mock 地址 |

---

## 升级与回滚

- **平滑升级**：拉取新镜像后 `docker compose up -d` 即可；`private/` 与 `state/` 持久化数据自动兼容（旧版单订阅 `subs_vault.json` 首次启动无损迁移至多订阅 v2）。
- **快速回滚**：先备份 `state/`，切回上一个镜像 tag（如 `sha-xxxxxxx` 或 `vX.Y.Z`）后重建容器。

---

## 本地测试与验证

```sh
python3 -B -Werror::ResourceWarning -m unittest -v
node --check static/app.js
python3 -B scripts/check_sanitized.py
docker compose config -q
docker build -t local/vps-monitor:verify .
python3 -B test_container.py local/vps-monitor:verify
```

> 所有自动化测试均使用 RFC 占位符与临时隔离目录，不接触真实节点与真实配置。可选界面回归可安装 Playwright 后运行 `BROWSER_CHANNEL=chrome python3 -B browser_test.py`。
