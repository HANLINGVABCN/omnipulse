#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  exec python3 "${SCRIPT_DIR}/knock_helper.py" "$@"
elif command -v python >/dev/null 2>&1; then
  exec python "${SCRIPT_DIR}/knock_helper.py" "$@"
else
  echo "[错误] 未检测到 Python 3："
  echo "  - Linux (Debian/Ubuntu): sudo apt install -y python3"
  echo "  - Android Termux:        pkg install -y python"
  exit 1
fi
