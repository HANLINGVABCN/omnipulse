package master

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

func hashInstallToken(rawToken string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	return hex.EncodeToString(sum[:])
}

// renderInstallScript generates a SHA256-verified one-click installer script.
// privilegeTier == "nonroot" installs under locked unprivileged user `omnipulse` (for probe / ip_care only).
// privilegeTier == "managed" installs with host/service permissions (for mesh / firewall / drive / proxy_deploy / ssh).
func renderInstallScript(publicBaseURL, wsURL, nodeID, nodeSecret, certSHA256, privilegeTier, pinnedAMD64SHA, pinnedARM64SHA, installToken string) string {
	base := strings.TrimRight(publicBaseURL, "/")
	certLine := ""
	curlTLSFlag := ""
	if strings.TrimSpace(certSHA256) != "" {
		certLine = fmt.Sprintf("  cert_sha256: %q\n", strings.TrimSpace(certSHA256))
		curlTLSFlag = "-k "
	}
	if privilegeTier != "managed" {
		privilegeTier = "nonroot"
	}

	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

# ==========================================================
# OmniPulse Edge Agent — Privilege-Tiered One-Click Installer
# Node ID: %s | Tier: %s
# ==========================================================

BASE_URL=%q
WS_URL=%q
NODE_ID=%q
NODE_SECRET=%q
CURL_TLS=%q
PRIV_TIER=%q
PINNED_SHA_AMD64=%q
PINNED_SHA_ARM64=%q
INSTALL_TOKEN=%q
DL_QS=""
[ -n "$INSTALL_TOKEN" ] && DL_QS="?t=${INSTALL_TOKEN}"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "❌ 不支持的 CPU 架构: $ARCH_RAW (仅支持 amd64/arm64)" >&2
    exit 1
    ;;
esac

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ] || [[ "${PREFIX:-}" == *"com.termux"* ]]; then
  IS_TERMUX=1
fi
IS_WSL=0
if [ -n "${WSL_DISTRO_NAME:-}" ] || [ -f /proc/sys/fs/binfmt_misc/WSLInterop ] || grep -qi microsoft /proc/version 2>/dev/null; then
  IS_WSL=1
fi

if [ "$IS_TERMUX" -eq 1 ]; then
  BIN_NAME="omnipulse-android-${ARCH}"
elif [ "$OS_RAW" = "darwin" ]; then
  BIN_NAME="omnipulse-darwin-${ARCH}"
else
  BIN_NAME="omnipulse-linux-${ARCH}"
fi

calc_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo ""
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "⬇️  [1/3] 正在从控制中枢拉取 ${BIN_NAME} 并校验 SHA256..."
EXPECTED_SHA=""
if [ "$BIN_NAME" = "omnipulse-linux-amd64" ] && [ -n "$PINNED_SHA_AMD64" ]; then
  EXPECTED_SHA="$PINNED_SHA_AMD64"
elif [ "$BIN_NAME" = "omnipulse-linux-arm64" ] && [ -n "$PINNED_SHA_ARM64" ]; then
  EXPECTED_SHA="$PINNED_SHA_ARM64"
else
  curl ${CURL_TLS}--http1.1 -fsSL --connect-timeout 15 --retry 4 --retry-delay 2 "${BASE_URL}/dl/checksums.sha256${DL_QS}" -o "${TMP_DIR}/checksums.sha256" || true
  if [ -s "${TMP_DIR}/checksums.sha256" ]; then
    EXPECTED_SHA="$(grep " ${BIN_NAME}$" "${TMP_DIR}/checksums.sha256" | awk '{print $1}' | head -n 1)"
  fi
fi

NEED_DL=1
if [ -n "$EXPECTED_SHA" ]; then
  for CAND in /var/lib/omnipulse/omnipulse /usr/local/bin/omnipulse "${HOME}/.local/bin/omnipulse" "${HOME}/.omnipulse/omnipulse"; do
    if [ -x "$CAND" ] && [ "$(calc_sha256 "$CAND")" = "$EXPECTED_SHA" ]; then
      cp -f "$CAND" "${TMP_DIR}/omnipulse"
      NEED_DL=0
      echo "✅ 本地已是最新二进制 (SHA256 一致)，跳过重复下载"
      break
    fi
  done
fi

if [ "$NEED_DL" -eq 1 ]; then
  DL_OK=0
  for ATTEMPT in 1 2 3 4 5 6; do
    if curl ${CURL_TLS}--http1.1 -fSL --connect-timeout 15 --max-time 180 -C - "${BASE_URL}/dl/${BIN_NAME}${DL_QS}" -o "${TMP_DIR}/omnipulse"; then
      DL_OK=1
      break
    fi
    echo "⚠️  下载中断，正在断点续传重试 (${ATTEMPT}/6)..." >&2
    sleep 2
  done
  if [ "$DL_OK" -ne 1 ]; then
    echo "❌ 下载 ${BIN_NAME} 失败（请确认中枢 dist/ 已包含该平台二进制后重试）" >&2
    exit 1
  fi
fi

if [ -n "$EXPECTED_SHA" ]; then
  ACTUAL_SHA="$(calc_sha256 "${TMP_DIR}/omnipulse")"
  if [ -n "$ACTUAL_SHA" ] && [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
    echo "❌ SHA256 校验失败，终止安装！(期望: $EXPECTED_SHA 实际: $ACTUAL_SHA)" >&2
    exit 1
  fi
  echo "✅ 二进制 SHA256 校验通过"
fi
chmod 0755 "${TMP_DIR}/omnipulse"

if [ "$IS_TERMUX" -eq 1 ]; then
  echo "📱 [2/3] 检测到 Android Termux 环境，正在以个人终端模式部署到 ~/.omnipulse ..."
  BASE_DIR="${HOME}/.omnipulse"
  mkdir -p "$BASE_DIR" "${BASE_DIR}/data"
  INSTALL_BIN="${BASE_DIR}/omnipulse"
  mv -f "${TMP_DIR}/omnipulse" "$INSTALL_BIN"
  chmod 0755 "$INSTALL_BIN"

  cat > "${BASE_DIR}/agent.yaml" <<YAML
# OmniPulse Edge Agent (Android Termux Device Mode)
node_id: "${NODE_ID}"
master:
  url: "${WS_URL}"
  secret: "${NODE_SECRET}"
%sstorage:
  data_dir: "${BASE_DIR}/data"
YAML
  chmod 0600 "${BASE_DIR}/agent.yaml"

  if ! command -v sshd >/dev/null 2>&1 && command -v pkg >/dev/null 2>&1; then
    echo "🔧 未检测到 openssh，正在自动安装以支持 WSS 反向 SSH 终端..."
    pkg install -y openssh >/dev/null 2>&1 || true
  fi
  if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -A >/dev/null 2>&1 || true
  fi
  if command -v sshd >/dev/null 2>&1 && ! pgrep -x sshd >/dev/null 2>&1; then
    sshd >/dev/null 2>&1 || true
    echo "✅ Termux sshd 已启动（默认端口 8022，已自动接入中枢免密隧道）"
  fi

  cat > "${BASE_DIR}/ensure-running.sh" <<'ENSURE_TMX'
#!/usr/bin/env bash
BASE_DIR="${HOME}/.omnipulse"
BIN="${BASE_DIR}/omnipulse"
CFG="${BASE_DIR}/agent.yaml"
PID_FILE="${BASE_DIR}/agent.pid"
LOG_FILE="${BASE_DIR}/agent.log"

[ -x "$BIN" ] && [ -f "$CFG" ] || exit 0
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock >/dev/null 2>&1 || true
if command -v sshd >/dev/null 2>&1 && ! pgrep -x sshd >/dev/null 2>&1; then
  sshd >/dev/null 2>&1 || true
fi
if [ -f "$PID_FILE" ]; then
  CUR_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "$CUR_PID" ] && kill -0 "$CUR_PID" 2>/dev/null; then
    exit 0
  fi
fi
if pgrep -f "${BIN} agent" >/dev/null 2>&1; then
  exit 0
fi
nohup "$BIN" agent --config "$CFG" >> "$LOG_FILE" 2>&1 < /dev/null &
echo $! > "$PID_FILE"
ENSURE_TMX
  chmod 0755 "${BASE_DIR}/ensure-running.sh"

  install_shell_autostart() {
    local rc="$1"
    touch "$rc" 2>/dev/null || return 0
    if grep -q "# >>> omnipulse-termux-autostart >>>" "$rc" 2>/dev/null; then
      return 0
    fi
    cat >> "$rc" <<'RC_HOOK'

# >>> omnipulse-termux-autostart >>>
[ -x "$HOME/.omnipulse/ensure-running.sh" ] && "$HOME/.omnipulse/ensure-running.sh" >/dev/null 2>&1
# <<< omnipulse-termux-autostart <<<
RC_HOOK
  }
  install_shell_autostart "${HOME}/.bashrc"
  [ -f "${HOME}/.profile" ] && install_shell_autostart "${HOME}/.profile"
  [ -f "${HOME}/.zshrc" ] && install_shell_autostart "${HOME}/.zshrc"

  mkdir -p "${HOME}/.termux/boot" 2>/dev/null || true
  if [ -d "${HOME}/.termux/boot" ]; then
    cat > "${HOME}/.termux/boot/omnipulse-agent.sh" <<'BOOT_TMX'
#!/data/data/com.termux/files/usr/bin/sh
[ -x "$HOME/.omnipulse/ensure-running.sh" ] && "$HOME/.omnipulse/ensure-running.sh" >/dev/null 2>&1
BOOT_TMX
    chmod 0755 "${HOME}/.termux/boot/omnipulse-agent.sh"
  fi

  cat > "${BASE_DIR}/uninstall.sh" <<'UNINST_TMX'
#!/usr/bin/env bash
set -euo pipefail
BASE_DIR="${HOME}/.omnipulse"
if [ -f "${BASE_DIR}/agent.pid" ]; then
  kill "$(cat "${BASE_DIR}/agent.pid" 2>/dev/null || true)" 2>/dev/null || true
fi
pkill -f "${BASE_DIR}/omnipulse agent" 2>/dev/null || true
for rc in "${HOME}/.bashrc" "${HOME}/.profile" "${HOME}/.zshrc"; do
  if [ -f "$rc" ] && grep -q "# >>> omnipulse-termux-autostart >>>" "$rc" 2>/dev/null; then
    sed -i '/# >>> omnipulse-termux-autostart >>>/,/# <<< omnipulse-termux-autostart <<</d' "$rc" 2>/dev/null || true
  fi
done
rm -f "${HOME}/.termux/boot/omnipulse-agent.sh"
rm -rf "$BASE_DIR"
echo "✅ OmniPulse Termux Agent 及自启配置已卸载"
UNINST_TMX
  chmod 0755 "${BASE_DIR}/uninstall.sh"

  echo "🚀 [3/3] 正在后台启动 OmniPulse Termux Agent 并写入自启钩子..."
  if [ -f "${BASE_DIR}/agent.pid" ]; then
    OLD_PID="$(cat "${BASE_DIR}/agent.pid" 2>/dev/null || true)"
    [ -n "$OLD_PID" ] && kill "$OLD_PID" 2>/dev/null || true
    sleep 1
  fi
  rm -f "${BASE_DIR}/agent.pid"
  "${BASE_DIR}/ensure-running.sh"
  echo "✅ OmniPulse Agent 已在 Termux 后台启动 (PID: $(cat "${BASE_DIR}/agent.pid" 2>/dev/null || echo '-'))！"
  echo "✅ 已配置打开 Termux 自动拉起 (~/.bashrc) 与开机自启 (~/.termux/boot/omnipulse-agent.sh)"
  echo "💡 提示: 如需锁屏保活请在系统设置中关闭 Termux 电池优化；卸载命令: ~/.omnipulse/uninstall.sh"
elif [ "$OS_RAW" = "darwin" ]; then
  echo "🍎 [2/3] 检测到 macOS 环境，正在配置 launchd 后台服务..."
  if [ "$(id -u)" -eq 0 ]; then
    CONF_DIR="/etc/omnipulse"
    DATA_DIR="/var/lib/omnipulse"
    INSTALL_BIN="/usr/local/bin/omnipulse"
    mkdir -p "$CONF_DIR" "$DATA_DIR" /usr/local/bin
    install -m 0755 "${TMP_DIR}/omnipulse" "$INSTALL_BIN"
    cat > "${CONF_DIR}/agent.yaml" <<YAML
node_id: "${NODE_ID}"
master:
  url: "${WS_URL}"
  secret: "${NODE_SECRET}"
%sstorage:
  data_dir: "${DATA_DIR}"
YAML
    chmod 0600 "${CONF_DIR}/agent.yaml"
    PLIST="/Library/LaunchDaemons/com.omnipulse.agent.plist"
    cat > "$PLIST" <<PLISTXML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.omnipulse.agent</string>
  <key>ProgramArguments</key><array>
    <string>${INSTALL_BIN}</string><string>agent</string><string>--config</string><string>${CONF_DIR}/agent.yaml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${DATA_DIR}/agent.log</string>
  <key>StandardErrorPath</key><string>${DATA_DIR}/agent.log</string>
</dict></plist>
PLISTXML
    launchctl bootout system "$PLIST" 2>/dev/null || launchctl unload "$PLIST" 2>/dev/null || true
    launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl load -w "$PLIST" 2>/dev/null || true
    echo "✅ [3/3] OmniPulse macOS LaunchDaemon 已启动！"
  else
    BASE_DIR="${HOME}/.local/share/omnipulse"
    BIN_DIR="${HOME}/.local/bin"
    mkdir -p "$BASE_DIR" "${BASE_DIR}/data" "$BIN_DIR" "${HOME}/Library/LaunchAgents"
    INSTALL_BIN="${BIN_DIR}/omnipulse"
    mv -f "${TMP_DIR}/omnipulse" "$INSTALL_BIN"
    chmod 0755 "$INSTALL_BIN"
    cat > "${BASE_DIR}/agent.yaml" <<YAML
node_id: "${NODE_ID}"
master:
  url: "${WS_URL}"
  secret: "${NODE_SECRET}"
%sstorage:
  data_dir: "${BASE_DIR}/data"
YAML
    chmod 0600 "${BASE_DIR}/agent.yaml"
    PLIST="${HOME}/Library/LaunchAgents/com.omnipulse.agent.plist"
    cat > "$PLIST" <<PLISTXML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.omnipulse.agent</string>
  <key>ProgramArguments</key><array>
    <string>${INSTALL_BIN}</string><string>agent</string><string>--config</string><string>${BASE_DIR}/agent.yaml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${BASE_DIR}/agent.log</string>
  <key>StandardErrorPath</key><string>${BASE_DIR}/agent.log</string>
</dict></plist>
PLISTXML
    launchctl unload "$PLIST" 2>/dev/null || true
    launchctl load -w "$PLIST" 2>/dev/null || (nohup "${INSTALL_BIN}" agent --config "${BASE_DIR}/agent.yaml" > "${BASE_DIR}/agent.log" 2>&1 &)
    echo "✅ [3/3] OmniPulse macOS LaunchAgent 已启动！"
  fi
elif [ "$(id -u)" -eq 0 ]; then
  CONF_DIR="/etc/omnipulse"
  DATA_DIR="/var/lib/omnipulse"
  INSTALL_BIN="${DATA_DIR}/omnipulse"
  mkdir -p "$CONF_DIR" "$DATA_DIR" /usr/local/lib
  rm -f "${DATA_DIR}/.uninstall_requested"
  install -m 0755 "${TMP_DIR}/omnipulse" "$INSTALL_BIN"
  ln -sfn "$INSTALL_BIN" /usr/local/bin/omnipulse

  cat > "${CONF_DIR}/agent.yaml" <<YAML
# OmniPulse Bootstrap Config (Tier: ${PRIV_TIER})
node_id: "${NODE_ID}"
master:
  url: "${WS_URL}"
  secret: "${NODE_SECRET}"
%sstorage:
  data_dir: "${DATA_DIR}"
YAML
  chmod 0700 "$CONF_DIR" "$DATA_DIR"
  chmod 0600 "${CONF_DIR}/agent.yaml"

  if [ "$PRIV_TIER" = "nonroot" ]; then
    echo "🔒 [2/3] 仅启用监控/IP养护，正在降权创建无特权系统用户 omnipulse..."
    if ! id -u omnipulse >/dev/null 2>&1; then
      if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin omnipulse 2>/dev/null || \
        useradd -r -s /sbin/nologin omnipulse 2>/dev/null || true
      elif command -v adduser >/dev/null 2>&1; then
        adduser -S -D -H -s /sbin/nologin omnipulse 2>/dev/null || true
      fi
    fi
    chown -R omnipulse:omnipulse "$CONF_DIR" "$DATA_DIR" 2>/dev/null || chown -R omnipulse "$CONF_DIR" "$DATA_DIR"
  else
    echo "🛡️ [2/3] 已勾选 SSH 免密/网络/防火墙/网盘/代理托管能力，正在配置受控系统服务..."
    chown -R root:root "$CONF_DIR" "$DATA_DIR"
    if [ "$IS_WSL" -eq 0 ] && ! command -v nft >/dev/null 2>&1 && [ ! -x /usr/sbin/nft ] && [ ! -x /sbin/nft ] && [ ! -x /usr/bin/nft ]; then
      echo "🔧 检测到系统缺少 nftables（防火墙联防依赖），正在自动静默安装..."
      if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none apt-get update -qq >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none apt-get -o DPkg::Lock::Timeout=30 install -y -qq --no-install-recommends nftables >/dev/null 2>&1 || true
      elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q nftables >/dev/null 2>&1 || true
      elif command -v yum >/dev/null 2>&1; then
        yum install -y -q nftables >/dev/null 2>&1 || true
      elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache nftables >/dev/null 2>&1 || true
      elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --noconfirm --needed nftables >/dev/null 2>&1 || true
      elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install nftables >/dev/null 2>&1 || true
      fi
      if command -v nft >/dev/null 2>&1 || [ -x /usr/sbin/nft ] || [ -x /sbin/nft ] || [ -x /usr/bin/nft ]; then
        echo "✅ nftables 自动安装完成"
      else
        echo "⚠️  nftables 自动安装未完成（不影响 Agent 启动；防火墙接管时将再次尝试自动安装）" >&2
      fi
    fi
  fi

  cat > /usr/local/lib/omnipulse-uninstall.sh <<'UNINST'
#!/usr/bin/env bash
set -euo pipefail
systemctl disable --now omnipulse-agent.service 2>/dev/null || true
systemctl disable --now omnipulse-uninstall.path 2>/dev/null || true
nft delete table inet meshguard 2>/dev/null || true
rm -f /etc/systemd/system/omnipulse-agent.service \
      /etc/systemd/system/omnipulse-uninstall.path \
      /etc/systemd/system/omnipulse-uninstall.service \
      /etc/profile.d/omnipulse-autostart.sh \
      /usr/local/bin/omnipulse \
      /usr/local/lib/omnipulse-uninstall.sh
if [ -f /root/.bashrc ] && grep -q "# >>> omnipulse-wsl-autostart >>>" /root/.bashrc 2>/dev/null; then
  sed -i '/# >>> omnipulse-wsl-autostart >>>/,/# <<< omnipulse-wsl-autostart <<</d' /root/.bashrc 2>/dev/null || true
fi
rm -rf /etc/omnipulse /var/lib/omnipulse
systemctl daemon-reload 2>/dev/null || true
UNINST
  chown root:root /usr/local/lib/omnipulse-uninstall.sh
  chmod 0755 /usr/local/lib/omnipulse-uninstall.sh

  echo "🚀 [3/3] 正在注册并启动 OmniPulse Agent 守护进程..."
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    if [ "$PRIV_TIER" = "nonroot" ]; then
      cat > /etc/systemd/system/omnipulse-agent.service <<UNIT
[Unit]
Description=OmniPulse Edge Agent (Non-Root Probe & IP Care)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=omnipulse
ExecStart=${INSTALL_BIN} agent --config ${CONF_DIR}/agent.yaml
Restart=on-failure
RestartSec=5s
KillSignal=SIGTERM
TimeoutStopSec=15s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=${DATA_DIR}
CapabilityBoundingSet=
AmbientCapabilities=
MemoryMax=192M

[Install]
WantedBy=multi-user.target
UNIT
    else
      cat > /etc/systemd/system/omnipulse-agent.service <<UNIT
[Unit]
Description=OmniPulse Edge Agent (Managed Network, Firewall, Drive & Proxy)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${INSTALL_BIN} agent --config ${CONF_DIR}/agent.yaml
Restart=on-failure
RestartSec=5s
KillSignal=SIGTERM
TimeoutStopSec=15s
MemoryMax=512M

[Install]
WantedBy=multi-user.target
UNIT
    fi

    cat > /etc/systemd/system/omnipulse-uninstall.service <<UNIT
[Unit]
Description=OmniPulse Clean Uninstaller (Root One-Shot Trigger)

[Service]
Type=oneshot
ExecStart=/usr/local/lib/omnipulse-uninstall.sh
UNIT

    cat > /etc/systemd/system/omnipulse-uninstall.path <<UNIT
[Unit]
Description=Watch OmniPulse Remote Uninstall Trigger

[Path]
PathExists=${DATA_DIR}/.uninstall_requested
Unit=omnipulse-uninstall.service

[Install]
WantedBy=multi-user.target
UNIT

    systemctl daemon-reload
    systemctl enable --now omnipulse-uninstall.path
    systemctl enable --now omnipulse-agent.service
    systemctl restart omnipulse-agent.service
    echo "✅ OmniPulse Agent 已以 [${PRIV_TIER}] 模式启动并接入中枢！"
  else
    cat > "${DATA_DIR}/ensure-running.sh" <<ENSURE_LINUX
#!/usr/bin/env bash
if pgrep -f "${INSTALL_BIN} agent" >/dev/null 2>&1; then
  exit 0
fi
if [ "${PRIV_TIER}" = "nonroot" ]; then
  su -s /bin/sh omnipulse -c "nohup ${INSTALL_BIN} agent --config ${CONF_DIR}/agent.yaml >> ${DATA_DIR}/agent.log 2>&1 < /dev/null &"
else
  nohup "${INSTALL_BIN}" agent --config "${CONF_DIR}/agent.yaml" >> "${DATA_DIR}/agent.log" 2>&1 < /dev/null &
fi
ENSURE_LINUX
    chmod 0755 "${DATA_DIR}/ensure-running.sh"
    "${DATA_DIR}/ensure-running.sh"
    if [ "$IS_WSL" -eq 1 ]; then
      if [ -d /etc/profile.d ]; then
        cat > /etc/profile.d/omnipulse-autostart.sh <<PROF_WSL
#!/bin/sh
[ -x "${DATA_DIR}/ensure-running.sh" ] && "${DATA_DIR}/ensure-running.sh" >/dev/null 2>&1
PROF_WSL
        chmod 0755 /etc/profile.d/omnipulse-autostart.sh
      fi
      touch /root/.bashrc 2>/dev/null || true
      if ! grep -q "# >>> omnipulse-wsl-autostart >>>" /root/.bashrc 2>/dev/null; then
        cat >> /root/.bashrc <<RC_WSL

# >>> omnipulse-wsl-autostart >>>
[ -x "${DATA_DIR}/ensure-running.sh" ] && "${DATA_DIR}/ensure-running.sh" >/dev/null 2>&1
# <<< omnipulse-wsl-autostart <<<
RC_WSL
      fi
      echo "✅ OmniPulse Agent 已在 WSL 后台启动，并写入无 systemd 自启钩子！"
    else
      echo "✅ OmniPulse Agent 已在后台启动！"
    fi
  fi
  echo "🗑️  手动卸载命令: /usr/local/lib/omnipulse-uninstall.sh"
else
  if [ "$PRIV_TIER" = "managed" ]; then
    echo "ℹ️  当前以普通用户态启动（本用户 SSH 免密注入与探针可用；若需组网/防火墙或为其他用户注入公钥，建议使用 sudo / root 运行）..." >&2
  fi
  BASE_DIR="${HOME}/.local/share/omnipulse"
  BIN_DIR="${HOME}/.local/bin"
  mkdir -p "$BASE_DIR" "$BIN_DIR"
  INSTALL_BIN="${BIN_DIR}/omnipulse"
  mv "${TMP_DIR}/omnipulse" "$INSTALL_BIN"
  chmod 0755 "$INSTALL_BIN"

  cat > "${BASE_DIR}/agent.yaml" <<YAML
node_id: "${NODE_ID}"
master:
  url: "${WS_URL}"
  secret: "${NODE_SECRET}"
%sstorage:
  data_dir: "${BASE_DIR}/data"
YAML
  chmod 0600 "${BASE_DIR}/agent.yaml"

  if command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
    mkdir -p "${HOME}/.config/systemd/user"
    cat > "${HOME}/.config/systemd/user/omnipulse-agent.service" <<UNIT
[Unit]
Description=OmniPulse Edge Agent (User Mode)
After=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} agent --config ${BASE_DIR}/agent.yaml
Restart=on-failure
RestartSec=5s
KillSignal=SIGTERM

[Install]
WantedBy=default.target
UNIT
    systemctl --user daemon-reload
    systemctl --user enable --now omnipulse-agent.service
    systemctl --user restart omnipulse-agent.service
    echo "✅ 已通过 systemd --user 启动！"
  else
    if [ -f "${BASE_DIR}/agent.pid" ]; then
      OLD_PID="$(cat "${BASE_DIR}/agent.pid" 2>/dev/null || true)"
      [ -n "$OLD_PID" ] && kill "$OLD_PID" 2>/dev/null || true
    fi
    nohup "${INSTALL_BIN}" agent --config "${BASE_DIR}/agent.yaml" > "${BASE_DIR}/agent.log" 2>&1 &
    echo $! > "${BASE_DIR}/agent.pid"
    echo "✅ OmniPulse Agent 已在当前用户态后台启动 (PID: $(cat "${BASE_DIR}/agent.pid"))！"
  fi
fi

echo "🎉 部署完成！请回到 OmniPulse 中枢面板查看节点 [${NODE_ID}] 状态。"
`, nodeID, privilegeTier, base, wsURL, nodeID, nodeSecret, curlTLSFlag, privilegeTier, strings.TrimSpace(pinnedAMD64SHA), strings.TrimSpace(pinnedARM64SHA), strings.TrimSpace(installToken), certLine, certLine, certLine, certLine, certLine)
}
