# OmniPulse SSH CLI — AI Agent & Automation Guide

This guide teaches AI agents and automation scripts how to operate remote servers through **OmniPulse SSH CLI** (`op-ssh`), a stateless HTTP wrapper over OmniPulse's SSH tool runtime (sharing the same host scope, execution policy, command blacklist, and audit trail as MCP, with independent revocable `opcli_...` tokens).

## Mandatory Security Rules (MUST FOLLOW)

1. **NEVER read, print, echo, or transmit credentials**:
   - Do **NOT** read or display `~/.config/omnipulse/cli.env` (`%USERPROFILE%\.config\omnipulse\cli.env`).
   - Do **NOT** print `OP_SSH_URL` or `OP_SSH_TOKEN` in stdout, stderr, logs, or chat messages.
   - Do **NOT** hardcode `OP_SSH_URL` or `OP_SSH_TOKEN` into scripts, source files, or Git repositories.
2. **Always check before asking**:
   - Run `op-ssh check` first (or `pwsh`/`powershell` running `op-ssh.ps1 check` on Windows). `op-ssh check` only returns connection status, effective mode (`readonly` / `ask` / `auto` / `full`), and host count — it never exposes secrets.
3. **Credential setup ladder (when `op-ssh check` says unconfigured)**:
   - **Option 1 — Dedicated Secret Input UI (Best)**: If your agent client provides a dedicated secret-input dialog or environment-variable configuration prompt, ask the user to fill `OP_SSH_URL` and `OP_SSH_TOKEN` there so secrets never enter chat history.
   - **Option 2 — User Self-Configuration (Recommended)**: If no secret dialog is available, ask the user to configure credentials directly in their **own terminal** (either by running the one-line init command shown in OmniPulse Settings → `外部 Agent 联动 (MCP)` → `CLI`, or by running `op-ssh init` interactively themselves). Wait until the user confirms, then verify with `op-ssh check`.
   - **Option 3 — Ephemeral Sandbox Fallback (Only with Explicit User Authorization)**: Only when running in a stateless cloud sandbox with no local user terminal AND after the user explicitly authorizes it, advise the user to create a **short-lived (e.g. 1-hour), least-privilege (`readonly` or single-host)** CLI token in the panel, provide it temporarily, and revoke it immediately afterward.
4. **Safe automation scripts**:
   - Scripts you author should simply invoke `op-ssh exec ...` / `op-ssh hosts --json` (which automatically loads `cli.env` or `OP_SSH_URL`/`OP_SSH_TOKEN` from the environment).

---

## Quick Install

### Linux / macOS (`op-ssh`)

```bash
mkdir -p "$HOME/.local/bin"
curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/omnipulse-cli/op-ssh.sh -o "$HOME/.local/bin/op-ssh"
chmod +x "$HOME/.local/bin/op-ssh"
export PATH="$HOME/.local/bin:$PATH"
op-ssh check
```

Requirements: `bash`, `curl`, and `python3` (or `node`).

### Windows PowerShell (`op-ssh.ps1`)

```powershell
$dir = Join-Path $HOME ".local\bin"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/omnipulse-cli/op-ssh.ps1" -OutFile (Join-Path $dir "op-ssh.ps1")
& (Join-Path $dir "op-ssh.ps1") check
```

Requirements: Windows PowerShell 5.1+ or PowerShell 7+ (zero third-party dependencies).

---

## Configuration File & Environment Variables

Default config path (user-owned, `chmod 600` on Unix / user-only ACL on Windows):
- Linux / macOS: `~/.config/omnipulse/cli.env` (override with `OP_SSH_CONFIG`)
- Windows: `%USERPROFILE%\.config\omnipulse\cli.env` (override with `$env:OP_SSH_CONFIG`)

Format (written by the user via `op-ssh init` or the panel's local init command):
```env
OP_SSH_URL=https://<your-domain>/omnipulse-ssh/<secret-prefix>/cli
OP_SSH_TOKEN=opcli_<your-token>
```

Environment variables `OP_SSH_URL` and `OP_SSH_TOKEN` take precedence over `cli.env` when both are present.

---

## Command Reference

All commands support `--json` for structured JSON output suitable for `jq` or Python parsing.

### 1. Check connection & permissions
```bash
op-ssh check
op-ssh check --json
```

### 2. List authorized hosts (no credentials returned)
```bash
op-ssh hosts
op-ssh hosts --json
```
Prefer passing the returned host `id` (or unique `name`) to subsequent commands.

### 3. Execute a command on a single host
```bash
op-ssh exec <host> "<command>" [--timeout 60] [--max-output 16384] [--json]
```
- Without `--json`: writes remote `stdout` to stdout, `stderr` to stderr, and **exits with the remote command's exact exit code**.
- Example in a shell script:
  ```bash
  if op-ssh exec web-1 "systemctl is-active --quiet nginx"; then
    echo "nginx is healthy"
  fi
  ```

### 4. Execute commands in parallel across multiple hosts (up to 16)
```bash
op-ssh batch --json-input '[{"host":"web-1","command":"uptime"},{"host":"web-2","command":"uptime"}]'
# Or pipe JSON array via stdin:
cat tasks.json | sp batch --stdin
```

### 5. Read a remote text file (paginated)
```bash
op-ssh read <host> /etc/nginx/nginx.conf [--offset 0] [--limit 16384] [--json]
```

### 6. Write a remote file safely (preview first, then atomic write with SHA-256 check)
```bash
# Step 1: Preview diff and obtain expectedHash
op-ssh write <host> /etc/myapp/config.yaml --file ./config.yaml --json

# Step 2: Apply with expectedHash (creates automatic backup and verifies SHA-256)
op-ssh write <host> /etc/myapp/config.yaml --file ./config.yaml --apply --expected-hash <expectedHash> --json
```
Use `--stdin` instead of `--file` to read content from stdin.

### 7. Real-time host metrics (single host or all authorized hosts)
```bash
op-ssh metrics                # batch metrics for all authorized hosts
op-ssh metrics <host>         # single host metrics
op-ssh metrics <host> --json
```

### 8. One-shot system diagnostics (prefer over many separate commands)
```bash
op-ssh diagnose <host> [overview|cpu|memory|disk|network|service] [--unit <service>] [--json]
```

### 9. Service logs (journalctl, up to 500 lines)
```bash
op-ssh logs <host> nginx [--lines 100] [--since "1 hour ago"] [--json]
```

### 10. Interactive credential setup (for humans in their own terminal)
```bash
op-ssh init
```
Prompts for `OP_SSH_URL` and hidden `OP_SSH_TOKEN`, writes `cli.env` with `0600` permissions, and runs `op-ssh check`.

---

## Writing Reusable Automation Scripts

Example: Check disk usage across all authorized servers without exposing any secret:
```bash
#!/usr/bin/env bash
set -euo pipefail

for id in $(op-ssh hosts --json | python3 -c 'import json,sys; [print(h["id"]) for h in json.load(sys.stdin)["hosts"]]'); do
  echo "=== $id ==="
  op-ssh exec "$id" "df -h / | tail -n 1"
done
```
