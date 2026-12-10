# 🔐 OmniPulse 本地 2FA 敲门助手

支持 **Windows / Linux / Android Termux**，纯 Python 3 标准库实现（零第三方依赖），本地加密保存 2FA 密钥，打开浏览器即可一键扫 IP 加白、设置每 X 小时定时自动运行。

## 快速开始

### 下载脚本
```bash
mkdir -p ~/omnipulse-knock-helper && cd ~/omnipulse-knock-helper
curl -fsSL -O https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/knock-helper/knock_helper.py
curl -fsSL -O https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/knock-helper/start.sh
chmod +x knock_helper.py start.sh
```

### 运行方式
- **Windows**：安装 Python 3 后双击 `start.bat`（自动打开 `http://127.0.0.1:19836`）。
- **Linux**：运行 `./start.sh --no-browser`，浏览器打开 `http://127.0.0.1:19836`。
- **Android Termux**：
  ```bash
  pkg install -y python
  termux-wake-lock
  ./start.sh --no-browser
  ```
  用手机浏览器打开 **`http://127.0.0.1:19836`**。

## 使用步骤（3 步搞定）
1. 点 **「⚙️ 设置」**：填入面板的敲门链接 + 你的 2FA 密钥（支持 Base32 或 `otpauth://`）→ 保存并核对实时 6 位验证码。
2. 点 **「📡 扫描加白」**：点 **「🔍 立即扫描全部出口 IP」** → 自动扫出国内真实 IPv4/IPv6 与海外/代理 IP → 全选或单选加白（自动同时解封黑名单）。
3. 点 **「⏰ 定时」**：打开定时开关、设好每隔几小时运行一次 → 保存即可后台自动跑。

## 安全机制
- **不存明文密钥**：Windows 使用系统原生 DPAPI 加密；Linux / Termux 使用 PBKDF2-SHA256 + Encrypt-then-MAC 加密保存（`0600` 权限）。
- **仅本机可访问**：强制只监听 `127.0.0.1`，带 `Host` / `Origin` 与随机 CSRF 令牌校验，前端永不回显明文密钥。
