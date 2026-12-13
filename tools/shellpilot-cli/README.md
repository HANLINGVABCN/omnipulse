# ShellPilot CLI (`sp`)

轻量、零依赖的 ShellPilot 远程 SSH 自动化命令行客户端，供终端运维脚本与外部 AI Agent 安全调用。

- **AI 使用与安全指南**：[AGENT_GUIDE.md](./AGENT_GUIDE.md)
- **Linux / macOS 客户端**：[sp.sh](./sp.sh)
- **Windows PowerShell 客户端**：[sp.ps1](./sp.ps1)

## 安全设计原则
- **独立 CLI 令牌（`spcli_...`）**：与 MCP 静态连接密钥完全隔离，支持单独设置有效期、只读降权、限定机器子集以及随时单把吊销。
- **零密钥提示词**：发给 AI 的提示词中不包含任何密钥或随机路径，凭据仅保存在用户本机 `~/.config/shellpilot/cli.env`（Linux/macOS 权限 `600`；Windows 仅当前用户 ACL）。
- **防进程列表泄露**：`sp.sh` 通过 `curl -K -` 经 stdin 传入 `Authorization` 头，不在 `ps aux` 命令行中暴露令牌。
