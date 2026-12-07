#!/usr/bin/env bash
set -euo pipefail

REPO="${OMNIPULSE_REPO:-HANLINGVABCN/omnipulse}"
BASE_DIR="${OMNIPULSE_DIR:-/opt/omnipulse}"
BIN_PATH="/usr/local/bin/omnipulse"
SERVICE_FILE="/etc/systemd/system/omnipulse-master.service"
VERSION="latest"
ACTION="install"

usage() {
  cat << 'USAGE'
OmniPulse Master 一键安装 / 升级 / 卸载脚本

用法:
  sudo bash install-master.sh                    # 全新安装（含交互式设置账号密码与开机自启）
  sudo bash install-master.sh --upgrade          # 升级中枢及子机分发包（保留全部数据与配置）
  sudo bash install-master.sh --version v1.0.0   # 安装或升级到指定 Release 版本
  sudo bash install-master.sh --uninstall        # 卸载服务与二进制（默认保留 /opt/omnipulse/data 数据）
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --upgrade|-u)
      ACTION="upgrade"
      shift
      ;;
    --uninstall)
      ACTION="uninstall"
      shift
      ;;
    --version|-v)
      VERSION="${2:-}"
      [ -n "$VERSION" ] || { echo "❌ --version 需要指定版本号，例如 v1.0.0" >&2; exit 1; }
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "❌ 未知参数: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "❌ 请使用 root 或 sudo 运行此脚本，例如: curl -fsSL ... | sudo bash" >&2
  exit 1
fi

if [ "$ACTION" = "uninstall" ]; then
  echo "🧹 正在卸载 OmniPulse Master..."
  systemctl stop omnipulse-master 2>/dev/null || true
  systemctl disable omnipulse-master 2>/dev/null || true
  rm -f "$SERVICE_FILE" "$BIN_PATH"
  systemctl daemon-reload 2>/dev/null || true
  echo "✅ 已停止并卸载 omnipulse-master 服务与程序。"
  echo "ℹ️  数据与配置目录 ${BASE_DIR} 已保留；如需彻底清空，请手动执行: rm -rf ${BASE_DIR}"
  exit 0
fi

command -v curl >/dev/null 2>&1 || { echo "❌ 缺少 curl，请先安装 curl" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "❌ 缺少 sha256sum" >&2; exit 1; }

UNAME_ARCH="$(uname -m)"
case "$UNAME_ARCH" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "❌ 暂不支持的 CPU 架构: ${UNAME_ARCH}（支持 amd64 / arm64）" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  DL_BASE="https://github.com/${REPO}/releases/latest/download"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v${VERSION}" ;;
  esac
  DL_BASE="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "📦 正在从 GitHub Releases 下载 OmniPulse（版本: ${VERSION}，本机架构: linux/${ARCH}）..."
for f in checksums.sha256 omnipulse-linux-amd64 omnipulse-linux-arm64; do
  echo "   ↓ ${f}"
  if ! curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "${TMP_DIR}/${f}" "${DL_BASE}/${f}"; then
    echo "❌ 下载 ${f} 失败：${DL_BASE}/${f}" >&2
    echo "   请确认网络连接 GitHub 正常，且对应 Release 资产已发布。" >&2
    exit 1
  fi
done

echo "🔐 正在校验 SHA256..."
(
  cd "$TMP_DIR"
  sha256sum -c checksums.sha256
)

mkdir -p "${BASE_DIR}/configs" "${BASE_DIR}/data" "${BASE_DIR}/dist"
install -m 0755 "${TMP_DIR}/omnipulse-linux-amd64" "${BASE_DIR}/dist/omnipulse-linux-amd64.new"
mv -f "${BASE_DIR}/dist/omnipulse-linux-amd64.new" "${BASE_DIR}/dist/omnipulse-linux-amd64"
install -m 0755 "${TMP_DIR}/omnipulse-linux-arm64" "${BASE_DIR}/dist/omnipulse-linux-arm64.new"
mv -f "${BASE_DIR}/dist/omnipulse-linux-arm64.new" "${BASE_DIR}/dist/omnipulse-linux-arm64"
cp -f "${TMP_DIR}/checksums.sha256" "${BASE_DIR}/dist/checksums.sha256.new"
mv -f "${BASE_DIR}/dist/checksums.sha256.new" "${BASE_DIR}/dist/checksums.sha256"

# Optional bundled terminal-engine binary (if published in the same Release)
if grep -q "shellpilot-linux-${ARCH}" "${TMP_DIR}/checksums.sha256" 2>/dev/null; then
  echo "   ↓ shellpilot-linux-${ARCH}"
  if curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "${TMP_DIR}/shellpilot-linux-${ARCH}" "${DL_BASE}/shellpilot-linux-${ARCH}"; then
    (cd "$TMP_DIR" && grep "shellpilot-linux-${ARCH}" checksums.sha256 | sha256sum -c -)
    install -m 0755 "${TMP_DIR}/shellpilot-linux-${ARCH}" "${BASE_DIR}/dist/shellpilot-linux-${ARCH}.new"
    mv -f "${BASE_DIR}/dist/shellpilot-linux-${ARCH}.new" "${BASE_DIR}/dist/shellpilot-linux-${ARCH}"
  fi
fi

install -m 0755 "${BASE_DIR}/dist/omnipulse-linux-${ARCH}" "${BIN_PATH}.new"
mv -f "${BIN_PATH}.new" "$BIN_PATH"

CFG_PATH="${BASE_DIR}/configs/master.yaml"

if [ ! -f "$CFG_PATH" ]; then
  echo ""
  echo "⚙️  首次安装：进入交互式初始化向导（设置登录账号、密码和端口）..."
  if [ -r /dev/tty ]; then
    (cd "$BASE_DIR" && "$BIN_PATH" setup --config "$CFG_PATH" </dev/tty)
  else
    echo "⚠️  未检测到交互终端，自动生成默认配置 ${CFG_PATH}（随后可运行 omnipulse setup 修改账密）..."
    (cd "$BASE_DIR" && "$BIN_PATH" init --dir "${BASE_DIR}/configs")
  fi
elif [ "$ACTION" = "install" ]; then
  echo "ℹ️  检测到已有配置 ${CFG_PATH}，保留现有配置与数据（如需修改账号密码，请运行: cd ${BASE_DIR} && omnipulse setup --config ${CFG_PATH}）。"
fi

cat << UNIT > "$SERVICE_FILE"
[Unit]
Description=OmniPulse Master Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${BASE_DIR}
ExecStart=${BIN_PATH} master --config ${CFG_PATH}
Restart=on-failure
RestartSec=5s
KillSignal=SIGTERM
TimeoutStopSec=15s
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable omnipulse-master >/dev/null 2>&1 || true
systemctl restart omnipulse-master
sleep 2

LISTEN_ADDR="$(awk -F': ' '/^listen:/{gsub(/"/,"",$2); print $2; exit}' "$CFG_PATH" 2>/dev/null || echo '127.0.0.1:8443')"

echo ""
echo "============================================================"
if systemctl is-active --quiet omnipulse-master; then
  echo "✅ OmniPulse Master 已成功启动并设为开机自启！"
else
  echo "⚠️  服务未能正常启动，请运行 journalctl -u omnipulse-master -n 50 查看原因"
  exit 1
fi
echo "   版本信息: $("$BIN_PATH" version)"
echo "   监听地址: ${LISTEN_ADDR}"
echo "   配置文件: ${CFG_PATH}"
echo "   分发目录: ${BASE_DIR}/dist （已内置 amd64 + arm64，支持子机一键安装与 OTA 更新）"
echo ""
echo "📌 常用命令:"
echo "   查看日志: journalctl -u omnipulse-master -f"
echo "   修改账密: cd ${BASE_DIR} && omnipulse setup --config ${CFG_PATH} && systemctl restart omnipulse-master"
echo "   一键升级: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install-master.sh | sudo bash -s -- --upgrade"
echo "   一键卸载: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install-master.sh | sudo bash -s -- --uninstall"
echo "============================================================"
