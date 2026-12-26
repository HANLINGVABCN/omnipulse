#!/usr/bin/env bash
# OmniPulse SSH CLI (op-ssh) — Lightweight zero-secret-leak client for OmniPulse CLI API
# Source: https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/omnipulse-cli
# License: MIT
set -euo pipefail

OP_SSH_CONFIG_PATH="${OP_SSH_CONFIG:-$HOME/.config/omnipulse/cli.env}"

die() {
  printf 'op-ssh error: %s\n' "$*" >&2
  exit 2
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

detect_json_runtime() {
  if command -v python3 >/dev/null 2>&1; then
    echo "python3"
  elif command -v node >/dev/null 2>&1; then
    echo "node"
  else
    die "python3 or node is required for safe JSON encoding/decoding"
  fi
}

load_config() {
  local env_url="${OP_SSH_URL:-}"
  local env_tok="${OP_SSH_TOKEN:-}"
  if [[ -f "$OP_SSH_CONFIG_PATH" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      [[ -z "$line" || "$line" == \#* ]] && continue
      if [[ "$line" == OP_SSH_URL=* && -z "$env_url" ]]; then
        env_url="${line#OP_SSH_URL=}"
        env_url="${env_url#\"}" ; env_url="${env_url%\"}"
        env_url="${env_url#\'}" ; env_url="${env_url%\'}"
      elif [[ "$line" == OP_SSH_TOKEN=* && -z "$env_tok" ]]; then
        env_tok="${line#OP_SSH_TOKEN=}"
        env_tok="${env_tok#\"}" ; env_tok="${env_tok%\"}"
        env_tok="${env_tok#\'}" ; env_tok="${env_tok%\'}"
      fi
    done < "$OP_SSH_CONFIG_PATH"
  fi
  OP_SSH_URL="${env_url%/}"
  OP_SSH_TOKEN="$env_tok"
}

require_config() {
  load_config
  if [[ -z "${OP_SSH_URL:-}" || -z "${OP_SSH_TOKEN:-}" ]]; then
    cat >&2 <<EOF
OmniPulse SSH CLI is not configured yet.
Expected config file: $OP_SSH_CONFIG_PATH (or environment variables OP_SSH_URL and OP_SSH_TOKEN).
Run 'op-ssh init' in your own terminal, or paste the one-line init command from OmniPulse -> MCP -> CLI.
Do NOT paste OP_SSH_TOKEN into AI chat history.
EOF
    exit 78
  fi
}

# Performs an authenticated HTTP call without exposing OP_SSH_TOKEN in process argv (`ps aux`).
http_call() {
  local method="$1"
  local endpoint="$2"
  local body="${3:-}"
  need_cmd curl
  local tmp_out tmp_code tmp_body=""
  tmp_out="$(mktemp)"
  if [[ -n "$body" ]]; then
    tmp_body="$(mktemp)"
    printf '%s' "$body" > "$tmp_body"
    if ! tmp_code="$(
      printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\nheader = "Accept: application/json"\n' "$OP_SSH_TOKEN" \
      | curl -sS --connect-timeout 10 --max-time 630 -X "$method" -K - --data-binary "@$tmp_body" -o "$tmp_out" -w '%{http_code}' "${OP_SSH_URL}${endpoint}"
    )"; then
      rm -f "$tmp_out" "$tmp_body"
      die "network request failed"
    fi
    rm -f "$tmp_body"
  else
    if ! tmp_code="$(
      printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/json"\n' "$OP_SSH_TOKEN" \
      | curl -sS --connect-timeout 10 --max-time 60 -X "$method" -K - -o "$tmp_out" -w '%{http_code}' "${OP_SSH_URL}${endpoint}"
    )"; then
      rm -f "$tmp_out"
      die "network request failed"
    fi
  fi
  HTTP_STATUS="$tmp_code"
  HTTP_BODY="$(cat "$tmp_out")"
  rm -f "$tmp_out"
}

cmd_init() {
  umask 077
  printf 'OmniPulse SSH CLI Interactive Setup (credentials stay local in %s)\n' "$OP_SSH_CONFIG_PATH"
  printf 'CLI Endpoint URL (OP_SSH_URL, e.g. https://panel.example.com/omnipulse-ssh/<prefix>/cli): '
  IFS= read -r input_url
  input_url="${input_url%/}"
  [[ -z "$input_url" ]] && die "OP_SSH_URL cannot be empty"
  printf 'CLI Token (OP_SSH_TOKEN, opcli_..., input hidden): '
  IFS= read -rs input_tok
  printf '\n'
  [[ -z "$input_tok" ]] && die "OP_SSH_TOKEN cannot be empty"
  mkdir -p "$(dirname "$OP_SSH_CONFIG_PATH")"
  chmod 700 "$(dirname "$OP_SSH_CONFIG_PATH")" 2>/dev/null || true
  {
    printf 'OP_SSH_URL=%s\n' "$input_url"
    printf 'OP_SSH_TOKEN=%s\n' "$input_tok"
  } > "$OP_SSH_CONFIG_PATH"
  chmod 600 "$OP_SSH_CONFIG_PATH"
  printf 'Saved credentials to %s (mode 600). Verifying connection...\n' "$OP_SSH_CONFIG_PATH"
  OP_SSH_URL="$input_url" OP_SSH_TOKEN="$input_tok" cmd_check 0
}

cmd_check() {
  local want_json="${1:-0}"
  require_config
  http_call GET "/check"
  if [[ "$want_json" == "1" ]]; then
    printf '%s\n' "$HTTP_BODY"
    [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
  fi
  local rt
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    python3 - "$HTTP_STATUS" "$HTTP_BODY" <<'PY'
import json, sys
code = int(sys.argv[1])
try:
    d = json.loads(sys.argv[2])
except Exception:
    print(f"CLI check failed (HTTP {code})", file=sys.stderr)
    sys.exit(1)
if code < 200 or code >= 300 or not d.get("ok"):
    print(f"CLI check failed (HTTP {code}): {d.get('error', 'unknown error')}", file=sys.stderr)
    sys.exit(1)
exp = d.get("expiresAt")
exp_str = f"expiresAt={exp}" if exp else "no-expiry"
print(f"OK | token={d.get('tokenName','')} | mode={d.get('mode','')} | hosts={d.get('hostsCount',0)} | {exp_str}")
PY
  else
    node -e '
const code = Number(process.argv[1]);
const d = JSON.parse(process.argv[2] || "{}");
if (code < 200 || code >= 300 || !d.ok) {
  console.error(`CLI check failed (HTTP ${code}): ${d.error || "unknown error"}`);
  process.exit(1);
}
console.log(`OK | token=${d.tokenName||""} | mode=${d.mode||""} | hosts=${d.hostsCount||0} | ${d.expiresAt ? "expiresAt="+d.expiresAt : "no-expiry"}`);
' "$HTTP_STATUS" "$HTTP_BODY"
  fi
}

cmd_hosts() {
  local want_json="${1:-0}"
  require_config
  http_call GET "/hosts"
  if [[ "$want_json" == "1" ]]; then
    printf '%s\n' "$HTTP_BODY"
    [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
  fi
  local rt
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    python3 - "$HTTP_STATUS" "$HTTP_BODY" <<'PY'
import json, sys
code = int(sys.argv[1])
d = json.loads(sys.argv[2] or "{}")
if code < 200 or code >= 300 or not d.get("ok"):
    print(d.get("error", f"HTTP {code}"), file=sys.stderr)
    sys.exit(1)
hosts = d.get("hosts") or []
if not hosts:
    print("(no authorized hosts)")
    sys.exit(0)
for h in hosts:
    print(f"{h.get('id','')}\t{h.get('name','')}\t{h.get('username','root')}@{h.get('host','')}:{h.get('port',22)}\t{h.get('group','')}")
PY
  else
    node -e '
const code = Number(process.argv[1]);
const d = JSON.parse(process.argv[2] || "{}");
if (code < 200 || code >= 300 || !d.ok) { console.error(d.error || `HTTP ${code}`); process.exit(1); }
for (const h of (d.hosts || [])) {
  console.log(`${h.id||""}\t${h.name||""}\t${h.username||"root"}@${h.host||""}:${h.port||22}\t${h.group||""}`);
}
' "$HTTP_STATUS" "$HTTP_BODY"
  fi
}

cmd_exec() {
  require_config
  local host="${1:-}" ; shift || true
  local command="${1:-}" ; shift || true
  [[ -z "$host" || -z "$command" ]] && die "usage: op-ssh exec <host> \"<command>\" [--timeout N] [--max-output N] [--json]"
  local timeout="" max_output="" want_json=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --timeout) timeout="${2:-}" ; shift 2 ;;
      --max-output) max_output="${2:-}" ; shift 2 ;;
      --json) want_json=1 ; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  local rt payload
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    payload="$(python3 - "$host" "$command" "$timeout" "$max_output" <<'PY'
import json, sys
obj = {"host": sys.argv[1], "command": sys.argv[2]}
if sys.argv[3]: obj["timeout"] = int(sys.argv[3])
if sys.argv[4]: obj["maxOutput"] = int(sys.argv[4])
print(json.dumps(obj))
PY
)"
  else
    payload="$(node -e '
const o = { host: process.argv[1], command: process.argv[2] };
if (process.argv[3]) o.timeout = Number(process.argv[3]);
if (process.argv[4]) o.maxOutput = Number(process.argv[4]);
console.log(JSON.stringify(o));
' "$host" "$command" "$timeout" "$max_output")"
  fi

  http_call POST "/exec" "$payload"
  if [[ "$want_json" == "1" ]]; then
    printf '%s\n' "$HTTP_BODY"
    [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
  fi
  if [[ "$rt" == "python3" ]]; then
    python3 - "$HTTP_STATUS" "$HTTP_BODY" <<'PY'
import json, sys
code = int(sys.argv[1])
d = json.loads(sys.argv[2] or "{}")
if code < 200 or code >= 300 or not d.get("ok"):
    print(d.get("error", f"HTTP {code}"), file=sys.stderr)
    sys.exit(1)
r = d.get("result") or {}
out = r.get("stdout") or ""
err = r.get("stderr") or ""
if out: sys.stdout.write(out)
if err: sys.stderr.write(err)
sys.exit(int(r.get("exitCode", 0)))
PY
  else
    node -e '
const code = Number(process.argv[1]);
const d = JSON.parse(process.argv[2] || "{}");
if (code < 200 || code >= 300 || !d.ok) { console.error(d.error || `HTTP ${code}`); process.exit(1); }
const r = d.result || {};
if (r.stdout) process.stdout.write(r.stdout);
if (r.stderr) process.stderr.write(r.stderr);
process.exit(Number(r.exitCode || 0));
' "$HTTP_STATUS" "$HTTP_BODY"
  fi
}

cmd_batch() {
  require_config
  local raw="" want_json=0 use_stdin=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json-input) raw="${2:-}" ; shift 2 ;;
      --stdin) use_stdin=1 ; shift ;;
      --json) want_json=1 ; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  if [[ "$use_stdin" == "1" ]]; then
    raw="$(cat)"
  fi
  [[ -z "$raw" ]] && die "usage: op-ssh batch --json-input '[{\"host\":\"...\",\"command\":\"...\"}]' [--json]"
  local rt payload
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    payload="$(python3 - "$raw" <<'PY'
import json, sys
v = json.loads(sys.argv[1])
if isinstance(v, list):
    v = {"commands": v}
print(json.dumps(v))
PY
)"
  else
    payload="$(node -e '
let v = JSON.parse(process.argv[1]);
if (Array.isArray(v)) v = { commands: v };
console.log(JSON.stringify(v));
' "$raw")"
  fi
  http_call POST "/batch" "$payload"
  printf '%s\n' "$HTTP_BODY"
  [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
}

cmd_read() {
  require_config
  local host="${1:-}" ; shift || true
  local rpath="${1:-}" ; shift || true
  [[ -z "$host" || -z "$rpath" ]] && die "usage: op-ssh read <host> <remote_path> [--offset N] [--limit N] [--json]"
  local offset="" limit="" want_json=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --offset) offset="${2:-}" ; shift 2 ;;
      --limit) limit="${2:-}" ; shift 2 ;;
      --json) want_json=1 ; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  local rt payload
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    payload="$(python3 - "$host" "$rpath" "$offset" "$limit" <<'PY'
import json, sys
o = {"host": sys.argv[1], "path": sys.argv[2]}
if sys.argv[3]: o["offset"] = int(sys.argv[3])
if sys.argv[4]: o["limit"] = int(sys.argv[4])
print(json.dumps(o))
PY
)"
  else
    payload="$(node -e '
const o = { host: process.argv[1], path: process.argv[2] };
if (process.argv[3]) o.offset = Number(process.argv[3]);
if (process.argv[4]) o.limit = Number(process.argv[4]);
console.log(JSON.stringify(o));
' "$host" "$rpath" "$offset" "$limit")"
  fi
  http_call POST "/read" "$payload"
  if [[ "$want_json" == "1" ]]; then
    printf '%s\n' "$HTTP_BODY"
    [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
  fi
  if [[ "$rt" == "python3" ]]; then
    python3 - "$HTTP_STATUS" "$HTTP_BODY" <<'PY'
import json, sys
code = int(sys.argv[1])
d = json.loads(sys.argv[2] or "{}")
if code < 200 or code >= 300 or not d.get("ok"):
    print(d.get("error", f"HTTP {code}"), file=sys.stderr)
    sys.exit(1)
sys.stdout.write((d.get("result") or {}).get("content") or "")
PY
  else
    node -e '
const code = Number(process.argv[1]);
const d = JSON.parse(process.argv[2] || "{}");
if (code < 200 || code >= 300 || !d.ok) { console.error(d.error || `HTTP ${code}`); process.exit(1); }
process.stdout.write((d.result || {}).content || "");
' "$HTTP_STATUS" "$HTTP_BODY"
  fi
}

cmd_write() {
  require_config
  local host="${1:-}" ; shift || true
  local rpath="${1:-}" ; shift || true
  [[ -z "$host" || -z "$rpath" ]] && die "usage: op-ssh write <host> <remote_path> (--file <path> | --stdin) [--apply --expected-hash <sha256>] [--json]"
  local local_file="" use_stdin=0 apply=0 expected_hash="" want_json=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --file) local_file="${2:-}" ; shift 2 ;;
      --stdin) use_stdin=1 ; shift ;;
      --apply) apply=1 ; shift ;;
      --expected-hash) expected_hash="${2:-}" ; shift 2 ;;
      --json) want_json=1 ; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  local content=""
  if [[ "$use_stdin" == "1" ]]; then
    content="$(cat)"
  elif [[ -n "$local_file" ]]; then
    [[ -f "$local_file" ]] || die "local file not found: $local_file"
    content="$(cat "$local_file")"
  else
    die "specify --file <path> or --stdin"
  fi
  local rt payload
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    payload="$(python3 - "$host" "$rpath" "$apply" "$expected_hash" "$content" <<'PY'
import json, sys
o = {"host": sys.argv[1], "path": sys.argv[2], "content": sys.argv[5], "preview": sys.argv[3] != "1"}
if sys.argv[4]: o["expectedHash"] = sys.argv[4]
print(json.dumps(o))
PY
)"
  else
    payload="$(node -e '
const o = { host: process.argv[1], path: process.argv[2], content: process.argv[5], preview: process.argv[3] !== "1" };
if (process.argv[4]) o.expectedHash = process.argv[4];
console.log(JSON.stringify(o));
' "$host" "$rpath" "$apply" "$expected_hash" "$content")"
  fi
  http_call POST "/write" "$payload"
  printf '%s\n' "$HTTP_BODY"
  [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
}

cmd_metrics() {
  require_config
  local host="" want_json=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json) want_json=1 ; shift ;;
      *) host="$1" ; shift ;;
    esac
  done
  local rt payload
  rt="$(detect_json_runtime)"
  if [[ -n "$host" ]]; then
    if [[ "$rt" == "python3" ]]; then
      payload="$(python3 -c 'import json,sys; print(json.dumps({"host":sys.argv[1]}))' "$host")"
    else
      payload="$(node -e 'console.log(JSON.stringify({host:process.argv[1]}))' "$host")"
    fi
  else
    payload='{}'
  fi
  http_call POST "/metrics" "$payload"
  printf '%s\n' "$HTTP_BODY"
  [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
}

cmd_diagnose() {
  require_config
  local host="${1:-}" ; shift || true
  [[ -z "$host" ]] && die "usage: op-ssh diagnose <host> [overview|cpu|memory|disk|network|service] [--unit <name>] [--json]"
  local area="overview" unit="" want_json=0
  if [[ $# -gt 0 && "$1" != --* ]]; then
    area="$1" ; shift
  fi
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --unit) unit="${2:-}" ; shift 2 ;;
      --json) want_json=1 ; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  local rt payload
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    payload="$(python3 - "$host" "$area" "$unit" <<'PY'
import json, sys
o = {"host": sys.argv[1], "area": sys.argv[2]}
if sys.argv[3]: o["unit"] = sys.argv[3]
print(json.dumps(o))
PY
)"
  else
    payload="$(node -e '
const o = { host: process.argv[1], area: process.argv[2] };
if (process.argv[3]) o.unit = process.argv[3];
console.log(JSON.stringify(o));
' "$host" "$area" "$unit")"
  fi
  http_call POST "/diagnose" "$payload"
  if [[ "$want_json" == "1" ]]; then
    printf '%s\n' "$HTTP_BODY"
    [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
  fi
  if [[ "$rt" == "python3" ]]; then
    python3 - "$HTTP_STATUS" "$HTTP_BODY" <<'PY'
import json, sys
code = int(sys.argv[1])
d = json.loads(sys.argv[2] or "{}")
if code < 200 or code >= 300 or not d.get("ok"):
    print(d.get("error", f"HTTP {code}"), file=sys.stderr)
    sys.exit(1)
r = d.get("result") or {}
if r.get("stdout"): sys.stdout.write(r["stdout"])
if r.get("stderr"): sys.stderr.write(r["stderr"])
PY
  else
    node -e '
const code = Number(process.argv[1]);
const d = JSON.parse(process.argv[2] || "{}");
if (code < 200 || code >= 300 || !d.ok) { console.error(d.error || `HTTP ${code}`); process.exit(1); }
const r = d.result || {};
if (r.stdout) process.stdout.write(r.stdout);
if (r.stderr) process.stderr.write(r.stderr);
' "$HTTP_STATUS" "$HTTP_BODY"
  fi
}

cmd_logs() {
  require_config
  local host="${1:-}" ; shift || true
  local unit="${1:-}" ; shift || true
  [[ -z "$host" || -z "$unit" ]] && die "usage: op-ssh logs <host> <unit> [--lines N] [--since \"1 hour ago\"] [--json]"
  local lines="" since="" want_json=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --lines) lines="${2:-}" ; shift 2 ;;
      --since) since="${2:-}" ; shift 2 ;;
      --json) want_json=1 ; shift ;;
      *) die "unknown option: $1" ;;
    esac
  done
  local rt payload
  rt="$(detect_json_runtime)"
  if [[ "$rt" == "python3" ]]; then
    payload="$(python3 - "$host" "$unit" "$lines" "$since" <<'PY'
import json, sys
o = {"host": sys.argv[1], "unit": sys.argv[2]}
if sys.argv[3]: o["lines"] = int(sys.argv[3])
if sys.argv[4]: o["since"] = sys.argv[4]
print(json.dumps(o))
PY
)"
  else
    payload="$(node -e '
const o = { host: process.argv[1], unit: process.argv[2] };
if (process.argv[3]) o.lines = Number(process.argv[3]);
if (process.argv[4]) o.since = process.argv[4];
console.log(JSON.stringify(o));
' "$host" "$unit" "$lines" "$since")"
  fi
  http_call POST "/logs" "$payload"
  if [[ "$want_json" == "1" ]]; then
    printf '%s\n' "$HTTP_BODY"
    [[ "$HTTP_STATUS" -ge 200 && "$HTTP_STATUS" -lt 300 ]] && return 0 || return 1
  fi
  if [[ "$rt" == "python3" ]]; then
    python3 - "$HTTP_STATUS" "$HTTP_BODY" <<'PY'
import json, sys
code = int(sys.argv[1])
d = json.loads(sys.argv[2] or "{}")
if code < 200 or code >= 300 or not d.get("ok"):
    print(d.get("error", f"HTTP {code}"), file=sys.stderr)
    sys.exit(1)
r = d.get("result") or {}
if r.get("stdout"): sys.stdout.write(r["stdout"])
if r.get("stderr"): sys.stderr.write(r["stderr"])
PY
  else
    node -e '
const code = Number(process.argv[1]);
const d = JSON.parse(process.argv[2] || "{}");
if (code < 200 || code >= 300 || !d.ok) { console.error(d.error || `HTTP ${code}`); process.exit(1); }
const r = d.result || {};
if (r.stdout) process.stdout.write(r.stdout);
if (r.stderr) process.stderr.write(r.stderr);
' "$HTTP_STATUS" "$HTTP_BODY"
  fi
}

print_help() {
  cat <<EOF
OmniPulse SSH CLI (op-ssh) — Stateless SSH automation wrapper
Config file: $OP_SSH_CONFIG_PATH (override with OP_SSH_CONFIG, or env OP_SSH_URL / OP_SSH_TOKEN)

Commands:
  op-ssh init                                                   Interactive local setup (chmod 600)
  op-ssh check [--json]                                         Verify connection and active permissions
  op-ssh hosts [--json]                                         List authorized hosts
  op-ssh exec <host> "<cmd>" [--timeout N] [--json]             Execute command (preserves remote exit code)
  op-ssh batch (--json-input '<json>' | --stdin) [--json]       Run up to 16 commands in parallel
  op-ssh read <host> <path> [--offset N] [--limit N] [--json]   Read remote text file
  op-ssh write <host> <path> (--file F | --stdin) [--apply --expected-hash H] [--json]
  op-ssh metrics [host] [--json]                                Fetch real-time metrics
  op-ssh diagnose <host> [area] [--unit U] [--json]             One-shot diagnostics
  op-ssh logs <host> <unit> [--lines N] [--since S] [--json]    Query systemd service logs
EOF
}

sub="${1:-help}"
shift || true
case "$sub" in
  init) cmd_init "$@" ;;
  check)
    j=0 ; [[ "${1:-}" == "--json" ]] && j=1
    cmd_check "$j" ;;
  hosts)
    j=0 ; [[ "${1:-}" == "--json" ]] && j=1
    cmd_hosts "$j" ;;
  exec) cmd_exec "$@" ;;
  batch) cmd_batch "$@" ;;
  read) cmd_read "$@" ;;
  write) cmd_write "$@" ;;
  metrics) cmd_metrics "$@" ;;
  diagnose) cmd_diagnose "$@" ;;
  logs) cmd_logs "$@" ;;
  -h|--help|help) print_help ;;
  *) die "unknown subcommand: $sub (run 'op-ssh help')" ;;
esac
