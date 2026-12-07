<div align="center">

# OmniPulse

**轻量、单二进制的多机一体化运维与安全网络中枢**

集 **实时探针 · 集群防火墙联防 · 私有组网与内网端口转发 · 网站托管与泛域名证书 · Docker 编排管理 · 零端口 Web SSH · 多机网盘 · 代理部署 · IP 养护** 于一体的自托管控制面。

[![CI](https://github.com/HANLINGVABCN/omnipulse/actions/workflows/ci.yml/badge.svg)](https://github.com/HANLINGVABCN/omnipulse/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/HANLINGVABCN/omnipulse?include_prereleases&label=release)](https://github.com/HANLINGVABCN/omnipulse/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/HANLINGVABCN/omnipulse)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 三步极简部署

OmniPulse 分为 **中枢（Master）** 和 **子机（Agent）**：选一台最稳的 VPS 装一次中枢，其余所有机器都在网页里一键添加。

### 第 1 步：安装中枢（Master）

在你的主控 Linux VPS（支持 `amd64 / arm64`，建议 1C 1GB 及以上）上执行下面 **一行命令**：

```bash
curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/scripts/install-master.sh | sudo bash
```

脚本会自动完成下载、SHA256 校验、目录初始化和开机自启配置，过程中会交互式引导你设置 **登录账号、密码、端口**，按提示回车即可。

> **常用运维命令（同样一行搞定）**：
> - **升级中枢与子机包**：`curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/scripts/install-master.sh | sudo bash -s -- --upgrade`
> - **重新修改账号密码**：`cd /opt/omnipulse && sudo omnipulse setup --config /opt/omnipulse/configs/master.yaml && sudo systemctl restart omnipulse-master`
> - **卸载中枢**：`curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/scripts/install-master.sh | sudo bash -s -- --uninstall`

### 第 2 步：打开网页控制台

根据你在安装向导里选的访问方式，任选其一打开：

- **方式 A（推荐 · 绑定自己的域名 / 隐藏端口）**：向导里选「通过反代访问（仅监听 `127.0.0.1:端口`）」，然后用 **Cloudflare Tunnel** 或 **Nginx / Caddy** 反代到 `http://127.0.0.1:你的端口`（需支持 WebSocket），直接访问 `https://panel.example.com`。
- **方式 B（最快 · 直接用 IP 访问）**：向导里选「直连 `0.0.0.0`」，放行对应端口后直接在浏览器打开 `https://你的服务器IP:端口` 即可（自带自签名 HTTPS）。

### 第 3 步：一键接入所有子机（Agent）

无需手动传文件或写配置：

1. 登录网页控制台 → 进入 **「节点」** → 点击 **「＋ 添加机器」**；
2. 填一个机器备注名 → 复制生成的一键安装命令；
3. 粘贴到目标 VPS 执行，几秒后该机器自动加密上线（支持普通 VPS、NAT 小鸡、无公网 IP 机器）。
4. 以后中枢升级后，在网页里直接点 **「⬆️ 更新子机」** 即可完成热更新。

---

## 为什么选择 OmniPulse？

- **极低资源占用**：单文件纯 Go 静态二进制（零 CGO，内置 SQLite），按需加载外部组件，不开不占资源：

  | 部署角色 | 启用组件 | 常态内存 (RSS) | 常态 CPU / 负载 | 最低建议配置 |
  | --- | --- | --- | --- | --- |
  | **纯子机 (Agent)** | 5 秒探针 + 防火墙联防 + SSH 专线 | **~25 MB** | `< 1%` | 1C / 128 MB+ |
  | **全能子机 (Agent)** | Agent + EasyTier 组网 + 网盘 | **~85 MB** | `~2%` (Load `0.01`) | 1C / 512 MB+ |
  | **中枢主控 (Master)** | Master + 本机 Agent + Caddy + EasyTier + 网盘 + SSH + 隧道 | **~267 MB** | `~2%` (Load `0.02`) | 1C / 1 GB+ |

- **零入站端口安全架构**：子机全部主动出站连接中枢，Web SSH 终端与多机网盘均通过加密隧道转发，公网无需暴露 SSH 或文件管理端口。
- **开箱防误锁设计**：防火墙首次接管自动扫描并导入本机已有公网监听端口，全量下发前强制 `nft -c` 语法预检并支持 60 秒失联看门狗自动回滚。

---

## 核心功能全景

| 模块 | 核心能力 |
| --- | --- |
| **🖥️ 节点与 5 秒实时探针** | 5 秒级实时 CPU / Load / 内存 / 磁盘 / 上下行网速（重型探测自动 20 秒节流零额外 CPU 负担）；自动识别公网 IPv4/IPv6、Cloud VPC 独立公网 vs 真 NAT 小鸡、实时监听端口；单机/批量 OTA 原地热更新。 |
| **🛡️ 集群防火墙联防 (`nftables`)** | 拆分为 **端口管理（默认拒绝安全组）** 与 **严格白名单（支持独立任意 IP 例外端口）**；首次接管自动扫描导入公网监听端口防断联；规则指纹持久化，重启 0.5 秒跳过重复重刷且 `nice -n 10` 降权礼让业务。 |
| **🚫 自动封禁与十万级黑名单** | 6 维度自动封禁（多端口扫描、单端口高频撞击、诱饵端口秒封、SSH 爆破、Web 探测、分布式 `/24` C 段聚合、跨节点漫游联防、累犯升级至永久封禁）；兼容 `systemd-journald`；支持 $O(N \log N)$ 前缀折叠、分片下发、批量导入导出与 Spamhaus / FireHOL / Emerging Threats 定时订阅。 |
| **🕸️ 私有组网 (`EasyTier`) 与内网转发** | 全局自定义私网 CIDR（含一键事务迁移）、固定 IP（可手写）与动态 DHCP、手动指定 Relay 中继；强制开启 `--private-mode true` 与 `--relay-network-whitelist` 防蹭网；内置 **单机内网端口转发**（硬限制仅绑私网 IP `10.66.0.x`，把 `127.0.0.1` / Docker 服务暴露给组网与跨机建站反代，热生效不断网）。 |
| **🌐 网站托管 (`Caddy`) 与集群证书库** | 安装前可视化端口向导；支持反向代理、静态目录、域名跳转、Basic Auth 与跨机组网反代一键下拉；每站独立编辑页支持 **表单 ↔ 独立 Caddyfile 双向同步**；内置 5 项健康诊断、本地时区访问日志、**共享集群证书库**（纯 Go Cloudflare API Token ACME DNS-01 泛域名自动签发与 6 小时自动续签 + 手动 PEM）。 |
| **🐳 Docker 全能管理** | 容器启停/重启/日志/一键更新、**容器详情弹窗**（挂载卷、敏感环境变量自动脱敏、Host 网络识别、在线改重启策略、一键复制 AI 排错上下文）；自动发现并纳管宿主机外部 Compose 项目（含 `.omnipulse.bak` 自动备份与防误删保护）；镜像拉取与占用追踪。 |
| **💻 内置 Web SSH 终端与 AI MCP** | 通过本机 Unix Domain Socket 零独立端口内置托管；节点全走 **Agent 加密专线** 免密直连本机 SSH；主机增删改自动同步，统一 ED25519 免密公钥，并共用端口提供 `/shellpilot/<随机路径>/mcp` 供 AI 助手调用。 |
| **📁 多机文件与网盘** | 内嵌文件管理器并完整保留原生 WebDAV 认证与多云存储挂载流程，经 WSS 隧道透传访问，不暴露公网端口。 |
| **🚀 代理协议部署 (`sing-box`)** | 单机多协议生成、托管与订阅输出；支持自选端口与 SNI、NAT 端口段校验、启动前端口占用检测与防火墙联动放行确认。 |
| **🌍 IP 养护与送中修复 (`GeoPulse`)** | 多地域/多账号出口质量探测、浏览器指纹会话模拟、Google 送中检测与自动修复、差异告警、每日简报与 Telegram Bot 推送。 |
| **🔐 面板安全与前端体验** | 登录 + TOTP 二次验证、设备/IP 风控封禁（与集群 `nftables` 双向联动）、CC 限流、凭据加密存储与 SSRF 防护；全站 History API 路由、5 套主题明暗同步、静态资源 `immutable + gzip` 缓存、SPA 切页顶部进度条与闲置 GET 自动重试。 |

---

## 系统架构

```text
                      ┌─────────────────────────────────────────┐
  Browser / AI MCP ──▶│            OmniPulse Master             │
  (HTTPS / Tunnel)    │  • Web UI (SPA) + Auth/TOTP + Security  │
                      │  • SQLite (WAL) + Cert Library (DNS-01) │
                      │  • Embedded Web SSH (Unix Socket + MCP) │
                      │  • Binary & OTA Distribution (/dl/)     │
                      └───────────────────▲─────────────────────┘
                                          │ Outbound WSS (Zero Inbound Ports on Agents)
                 ┌────────────────────────┼────────────────────────┐
                 │                        │                        │
      ┌──────────┴──────────┐  ┌──────────┴──────────┐  ┌──────────┴──────────┐
      │   OmniPulse Agent   │  │   OmniPulse Agent   │  │   OmniPulse Agent   │
      │   (Public VPS)      │  │   (NAT / Behind FW) │  │   (Mesh Relay)      │
      │ • 5s SysMetrics     │  │ • 5s SysMetrics     │  │ • 5s SysMetrics     │
      │ • nftables Watchdog │  │ • Docker & Compose  │  │ • EasyTier Relay    │
      │ • Caddy Sites       │  │ • Mesh Port Forward │  │ • Mesh Port Forward │
      │ • Encrypted SSH Tun │  │ • WebDAV / Drive    │  │ • sing-box Proxy    │
      └──────────▲──────────┘  └──────────▲──────────┘  └──────────▲──────────┘
                 └────────────────────────┴────────────────────────┘
                        EasyTier Private Mesh (10.66.0.0/16)
                     + Per-Node Private-Only TCP/UDP Forwarding
```

---

<details>
<summary><strong>🛠️ 开发者：从源码手动编译与项目目录结构（点击展开）</strong></summary>

### 本地构建与测试

> 需要 Go 工具链（版本与 [`go.mod`](go.mod) 一致），纯 Go 实现无需 CGO。

```bash
git clone https://github.com/HANLINGVABCN/omnipulse.git
cd omnipulse

# 静态检查 & 全量竞态测试
make vet
make test-race

# 编译当前平台二进制
make build

# 交叉编译 Linux amd64 & arm64 并生成 checksums.sha256（输出至 dist/）
make build-all
```

### 项目目录结构

```text
.
├── cmd/omnipulse/              # CLI 入口 (setup / master / agent / init / check / version)
├── scripts/install-master.sh   # 中枢一键安装 / 升级 / 卸载脚本
├── deploy/                     # systemd 服务单元参考模板
├── internal/
│   ├── agent/                  # Agent 主循环、5s 实时指标、WSS 隧道与子系统协调
│   ├── binfetch/               # 从中枢 /dl/ 按架构拉取运行时二进制与 SHA256 校验
│   ├── browserfp/              # [GeoPulse] 浏览器指纹与会话模拟
│   ├── config/                 # 配置加载、校验与默认值
│   ├── diffalert/              # [GeoPulse] 出口差异告警引擎
│   ├── docker/                 # Docker 容器/镜像/Compose 管理与外部项目自动发现
│   ├── drive/                  # 内嵌文件管理器、WebDAV 与多云挂载
│   ├── egress/                 # 多出口拨号器
│   ├── firewall/               # nftables 规则渲染、自动扫描导入、十万级黑名单、传感器与看门狗
│   ├── maintainer/             # [GeoPulse] IP 养护与送中修复
│   ├── master/                 # HTTP/WSS 控制面、API、证书库/ACME、内置 Web UI (SPA)
│   ├── mesh/                   # EasyTier 托管、IPAM/DHCP 与单机私网 TCP/UDP 端口转发器
│   ├── metrics/                # Prometheus /metrics 指标导出
│   ├── notifier/               # 通知推送通道
│   ├── probe/                  # 出口质量与解锁探测套件
│   ├── protocol/               # Master ↔ Agent WSS 通信协议定义
│   ├── proxydeploy/            # sing-box 多协议生成与订阅输出
│   ├── security/               # 会话鉴权、TOTP、凭据加密、脱敏日志与 SSRF 防护
│   ├── sites/                  # Caddy 进程托管、单站/总配置管理、健康诊断与日志解析
│   ├── sshmgmt/                # SSH 端口/用户自动探测、ED25519 密钥与主机同步
│   └── storage/                # 纯 Go SQLite (WAL) 存储与迁移
└── .github/                    # GitHub Actions (CI / Release)、Issue/PR 模板、Dependabot
```

更多协作与测试规范请见 [`CONTRIBUTING.md`](CONTRIBUTING.md)，安全漏洞反馈请见 [`SECURITY.md`](SECURITY.md)。

</details>

---

## License

本项目基于 [MIT License](LICENSE) 开源。
