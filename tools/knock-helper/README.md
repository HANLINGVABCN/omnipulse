# 🔐 OmniPulse 本地 2FA 自动敲门助手（Knock Helper）

专为 OmniPulse **2FA 隐身敲门白名单** 设计的跨平台本地配套工具，支持 **Windows / Linux / macOS / Android Termux**，**纯 Python 3 标准库实现，零第三方依赖**（无需 `pip install`，无需 `oathtool`）。

---

## ✨ 核心功能

- **🔒 密钥安全加密存储（绝不明文落盘）**
  - **Windows**：直接调用系统原生 **DPAPI（`CryptProtectData`）** 加密，绑定当前 Windows 登录用户，拷贝配置文件到其他机器也无法解密。
  - **Linux / macOS / Termux**：使用 `PBKDF2-HMAC-SHA256`（100,000 次迭代）+ **Encrypt-then-MAC 认证加密** 存入 `~/.omnipulse-knock/config.json`（强制 `0600` 权限），与独立随机主密钥文件分离。
  - **严格本机回环**：仅允许监听 `127.0.0.1`（默认 `http://127.0.0.1:19836`），所有 API 校验 `Host` / `Origin` 与随机 `X-Local-Token`（防 DNS Rebinding 与跨站请求）；前端保存后**永不回显明文密钥**，日志自动脱敏。
- **📡 多通道并发出口扫描**
  - 自动并发探测：**本机直连（强制绕过代理，扫真实宽带 IPv4 + IPv6）**、**系统默认代理（主力梯子）**，并支持手动新增任意数量自定义代理通道（支持 `http://` 与 `socks5://` / `socks5h://`，可一次同时扫出住宅代理 IP、主力梯子 IP 与真实宽带 IPv4/IPv6）。
  - 扫描结果去重聚合，支持 **全选 / 清空 / 单卡一键加白**，支持 IPv6 快捷切换 `单 IP (/128)`、`/64`、`/56`（IPv4 切单 IP、`/24`），并可同时自动移出 OmniPulse 全局黑名单。
- **🔗 完整链接实时预览**
  - 界面内置实时 6 位 2FA 验证码预览（方便核对密钥是否准确），并实时展示**完整敲门链接**（支持一键复制模板链接、复制此刻实时有效链接，或直接打开网页扫描工作台）。
- **⏰ 后台定时自动执行**
  - 可设置每 `X` 小时自动执行一次（支持 `0.5h / 1h / 3h / 6h / 12h / 24h` 等任意间隔），自由勾选定时任务自动上报哪些通道、IPv4/IPv6、以及是否开启「仅 IP 变化时才发请求」。

---

## 🚀 快速启动

### 1. 下载脚本（任选其一）

仅需下载本目录下的 `knock_helper.py`（Windows 可一并下载 `start.bat`，Linux/Termux 可一并下载 `start.sh`）：

```bash
# Linux / macOS / Termux 一键拉取单文件
mkdir -p ~/omnipulse-knock-helper && cd ~/omnipulse-knock-helper
curl -fsSL -O https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/knock-helper/knock_helper.py
curl -fsSL -O https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/knock-helper/start.sh
chmod +x knock_helper.py start.sh
```

### 2. 各平台启动方式

#### 🪟 Windows
1. 确保已安装 Python 3（安装时勾选 `Add Python to PATH`）。
2. 双击 **`start.bat`**，会自动在浏览器打开 `http://127.0.0.1:19836`。
3. 如需开机后台静默运行，可把 `pythonw.exe knock_helper.py --no-browser` 加入「启动」文件夹（`Win + R` 输入 `shell:startup`）。

#### 🐧 Linux
```bash
# 前台运行
./start.sh --no-browser
# 然后浏览器打开 http://127.0.0.1:19836 完成配置
```
如需后台常驻，可配合 `systemd --user` 或 `nohup ./start.sh --no-browser >/dev/null 2>&1 &`；也可配合系统 `cron` 使用无界面单次模式：
```bash
python3 ~/omnipulse-knock-helper/knock_helper.py --run-once
```

#### 📱 Android Termux
```bash
pkg update && pkg install -y python
termux-wake-lock
./start.sh --no-browser
```
保持 Termux 在后台（推荐安装 Termux:Boot 实现开机自启），用手机浏览器打开 **`http://127.0.0.1:19836`** 即可像 App 一样配置密钥、扫描 5G/WiFi 双栈与代理 IP、开启定时自动运行！

---

## ⚙️ 常用命令行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--port` | `19836` | 本地 Web 监听端口（固定仅绑 `127.0.0.1`） |
| `--data-dir` | `~/.omnipulse-knock` | 加密配置与日志存放目录 |
| `--no-browser` | 关闭 | 启动时不自动弹出浏览器（Linux / Termux 推荐） |
| `--run-once` | 关闭 | 无 Web 界面，按已保存的定时规则立即执行一次后退出（适合接 `cron`） |
