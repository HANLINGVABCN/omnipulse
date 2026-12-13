# ShellPilot CLI — AI Agent & Automation Guide

This guide teaches AI agents and automation scripts how to operate remote servers through **ShellPilot CLI** (`sp`), a stateless HTTP wrapper over ShellPilot's SSH tool runtime (sharing the same host scope, execution policy, command blacklist, and audit trail as MCP, with independent revocable `spcli_...` tokens).

## Mandatory Security Rules (MUST FOLLOW)

1. **NEVER read, print, echo, or transmit credentials**:
   - Do **NOT** read or display `~/.config/shellpilot/cli.env` (`%USERPROFILE%\.config\shellpilot\cli.env`).
   - Do **NOT** print `SP_URL` or `SP_TOKEN` in stdout, stderr, logs, or chat messages.
   - Do **NOT** hardcode `SP_URL` or `SP_TOKEN` into scripts, source files, or Git repositories.
2. **Always check before asking**:
   - Run `sp check` first (or `pwsh`/`powershell` running `sp.ps1 check` on Windows). `sp check` only returns connection status, effective mode (`readonly` / `ask` / `auto` / `full`), and host count — it never exposes secrets.
3. **Credential setup ladder (when `sp check` says unconfigured)**:
   - **Option 1 — Dedicated Secret Input UI (Best)**: If your agent client provides a dedicated secret-input dialog or environment-variable configuration prompt, ask the user to fill `SP_URL` and `SP_TOKEN` there so secrets never enter chat history.
   - **Option 2 — User Self-Configuration (Recommended)**: If no secret dialog is available, ask the user to configure credentials directly in their **own terminal** (either by running the one-line init command shown in OmniPulse / ShellPilot Settings → `外部 Agent 联动 (MCP)` → `CLI`, or by running `sp init` interactively themselves). Wait until the user confirms, then verify with `sp check`.
   - **Option 3 — Ephemeral Sandbox Fallback (Only with Explicit User Authorization)**: Only when running in a stateless cloud sandbox with no local user terminal AND after the user explicitly authorizes it, advise the user to create a **short-lived (e.g. 1-hour), least-privilege (`readonly` or single-host)** CLI token in the panel, provide it temporarily, and revoke it immediately afterward.
4. **Safe automation scripts**:
   - Scripts you author should simply invoke `sp exec ...` / `sp hosts --json` (which automatically loads `cli.env` or `SP_URL`/`SP_TOKEN` from the environment).

---

## Quick Install

### Linux / macOS (`sp`)

```bash
mkdir -p "$HOME/.local/bin"
curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/shellpilot-cli/sp.sh -o "$HOME/.local/bin/sp"
chmod +x "$HOME/.local/bin/sp"
export PATH="$HOME/.local/bin:$PATH"
sp check
```

Requirements: `bash`, `curl`, and `python3` (or `node`).

### Windows PowerShell (`sp.ps1`)

```powershell
$dir = Join-Path $HOME ".local\bin"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/shellpilot-cli/sp.ps1" -OutFile (Join-Path $dir "sp.ps1")
& (Join-Path $dir "sp.ps1") check
```

Requirements: Windows PowerShell 5.1+ or PowerShell 7+ (zero third-party dependencies).

---

## Configuration File & Environment Variables

Default config path (user-owned, `chmod 600` on Unix / user-only ACL on Windows):
- Linux / macOS: `~/.config/shellpilot/cli.env` (override with `SP_CONFIG`)
- Windows: `%USERPROFILE%\.config\shellpilot\cli.env` (override with `$env:SP_CONFIG`)

Format (written by the user via `sp init` or the panel's local init command):
```env
SP_URL=https://<your-domain>/shellpilot/<secret-prefix>/cli
SP_TOKEN=spcli_<your-token>
```

Environment variables `SP_URL` and `SP_TOKEN` take precedence over `cli.env` when both are present.

---

## Command Reference

All commands support `--json` for structured JSON output suitable for `jq` or Python parsing.

### 1. Check connection & permissions
```bash
sp check
sp check --json
```

### 2. List authorized hosts (no credentials returned)
```bash
sp hosts
sp hosts --json
```
Prefer passing the returned host `id` (or unique `name`) to subsequent commands.

### 3. Execute a command on a single host
```bash
sp exec <host> "<command>" [--timeout 60] [--max-output 16384] [--json]
```
- Without `--json`: writes remote `stdout` to stdout, `stderr` to stderr, and **exits with the remote command's exact exit code**.
- Example in a shell script:
  ```bash
  if sp exec web-1 "systemctl is-active --quiet nginx"; then
    echo "nginx is healthy"
  fi
  ```

### 4. Execute commands in parallel across multiple hosts (up to 16)
```bash
sp batch --json-input '[{"host":"web-1","command":"uptime"},{"host":"web-2","command":"uptime"}]'
# Or pipe JSON array via stdin:
cat tasks.json | sp batch --stdin
```

### 5. Read a remote text file (paginated)
```bash
sp read <host> /etc/nginx/nginx.conf [--offset 0] [--limit 16384] [--json]
```

### 6. Write a remote file safely (preview first, then atomic write with SHA-256 check)
```bash
# Step 1: Preview diff and obtain expectedHash
sp write <host> /etc/myapp/config.yaml --file ./config.yaml --json

# Step 2: Apply with expectedHash (creates automatic backup and verifies SHA-256)
sp write <host> /etc/myapp/config.yaml --file ./config.yaml --apply --expected-hash <expectedHash> --json
```
Use `--stdin` instead of `--file` to read content from stdin.

### 7. Real-time host metrics (single host or all authorized hosts)
```bash
sp metrics                # batch metrics for all authorized hosts
sp metrics <host>         # single host metrics
sp metrics <host> --json
```

### 8. One-shot system diagnostics (prefer over many separate commands)
```bash
sp diagnose <host> [overview|cpu|memory|disk|network|service] [--unit <service>] [--json]
```

### 9. Service logs (journalctl, up to 500 lines)
```bash
sp logs <host> nginx [--lines 100] [--since "1 hour ago"] [--json]
```

### 10. Interactive credential setup (for humans in their own terminal)
```bash
sp init
```
Prompts for `SP_URL` and hidden `SP_TOKEN`, writes `cli.env` with `0600` permissions, and runs `sp check`.

---

## Writing Reusable Automation Scripts

Example: Check disk usage across all authorized servers without exposing any secret:
```bash
#!/usr/bin/env bash
set -euo pipefail

for id in $(sp hosts --json | python3 -c 'import json,sys; [print(h["id"]) for h in json.load(sys.stdin)["hosts"]]'); do
  echo "=== $id ==="
  sp exec "$id" "df -h / | tail -n 1"
done
```
