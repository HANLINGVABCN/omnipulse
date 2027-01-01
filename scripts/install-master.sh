#!/usr/bin/env bash
set -euo pipefail

REPO="${OMNIPULSE_REPO:-HANLINGVABCN/omnipulse}"
BASE_DIR="${OMNIPULSE_DIR:-/opt/omnipulse}"
BIN_PATH="/usr/local/bin/omnipulse"
SERVICE_FILE="/etc/systemd/system/omnipulse-master.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || echo "${SCRIPT_DIR}")"
VERSION="latest"
SINGBOX_VERSION="${SINGBOX_VERSION:-1.14.13}"
EASYTIER_VERSION="${EASYTIER_VERSION:-2.7.2}"
CADDY_VERSION="${CADDY_VERSION:-2.11.9}"
TSUBASA_VERSION="${TSUBASA_VERSION:-314.67}"
ACTION="install"
FORCE_REMOTE=0
SYNC_DEPS=0

usage() {
  cat << 'USAGE'
OmniPulse Master 本地安装 / 升级 / 卸载脚本

用法:
  sudo bash scripts/install-master.sh                    # 安装（优先使用本地 dist/ 文件；无本地文件时自动拉取 Release）
  sudo bash scripts/install-master.sh --upgrade          # 从 GitHub Releases 拉取最新版升级（保留全部数据与配置）
  sudo bash scripts/install-master.sh --sync-deps        # 同步/更新 dist/ 中第三方运行组件（sing-box / EasyTier / Caddy / Tsubasa 双架构）
  sudo bash scripts/install-master.sh --version v1.0.1   # 安装或升级到指定 Release 版本
  sudo bash scripts/install-master.sh --uninstall        # 卸载服务与二进制（默认保留 /opt/omnipulse/data 数据）
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --upgrade|-u)
      ACTION="upgrade"
      FORCE_REMOTE=1
      shift
      ;;
    --sync-deps)
      SYNC_DEPS=1
      shift
      ;;
    --uninstall)
      ACTION="uninstall"
      shift
      ;;
    --version|-v)
      VERSION="${2:-}"
      FORCE_REMOTE=1
      [ -n "$VERSION" ] || { echo "❌ --version 需要指定版本号，例如 v1.0.1" >&2; exit 1; }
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
  echo "❌ 请使用 root 或 sudo 运行此脚本，例如: sudo bash scripts/install-master.sh" >&2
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

mkdir -p "${BASE_DIR}/configs" "${BASE_DIR}/data" "${BASE_DIR}/dist"

merge_checksums() {
  local src="$1"
  local dst="$2"
  local tmp="${dst}.new"
  if [ -f "$dst" ]; then
    awk '
      FNR == NR {
        if (NF >= 2) {
          f = $2; sub(/^\*/, "", f)
          seen[f] = 1
          print
        }
        next
      }
      NF >= 2 {
        f = $2; sub(/^\*/, "", f)
        if (!(f in seen)) {
          print
        }
      }
    ' "$src" "$dst" > "$tmp"
  else
    cp -f "$src" "$tmp"
  fi
  mv -f "$tmp" "$dst"
}

# 1. 优先检测本地已有二进制文件（当前目录 dist/、脚本同级 dist/ 或 /opt/omnipulse/dist/）
LOCAL_DIST=""
if [ "$FORCE_REMOTE" -eq 0 ]; then
  for cand in "./dist" "${PROJECT_DIR}/dist" "${SCRIPT_DIR}/dist" "${BASE_DIR}/dist"; do
    if [ -f "${cand}/omnipulse-linux-${ARCH}" ]; then
      LOCAL_DIST="$(cd "$cand" && pwd)"
      break
    fi
  done
fi

if [ -n "$LOCAL_DIST" ]; then
  echo "📂 检测到本地文件目录: ${LOCAL_DIST}（跳过联网下载，直接使用本地文件）"
  if [ -f "${LOCAL_DIST}/checksums.sha256" ]; then
    echo "🔐 正在校验本地文件 SHA256..."
    (cd "$LOCAL_DIST" && grep "omnipulse-linux-${ARCH}" checksums.sha256 | sha256sum -c -)
  fi
  if [ "$LOCAL_DIST" != "${BASE_DIR}/dist" ]; then
    for f in omnipulse-linux-amd64 omnipulse-linux-arm64; do
      if [ -f "${LOCAL_DIST}/${f}" ]; then
        install -m 0755 "${LOCAL_DIST}/${f}" "${BASE_DIR}/dist/${f}.new"
        mv -f "${BASE_DIR}/dist/${f}.new" "${BASE_DIR}/dist/${f}"
      fi
    done
    if [ -f "${LOCAL_DIST}/checksums.sha256" ]; then
      merge_checksums "${LOCAL_DIST}/checksums.sha256" "${BASE_DIR}/dist/checksums.sha256"
    fi
  fi
else
  command -v curl >/dev/null 2>&1 || { echo "❌ 缺少 curl，请先安装 curl 或将编译好的文件放到 ${BASE_DIR}/dist/" >&2; exit 1; }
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

  echo "📦 本地未找到预编译文件，正在从 GitHub Releases 下载 OmniPulse（版本: ${VERSION}，本机架构: linux/${ARCH}）..."
  for f in checksums.sha256 omnipulse-linux-amd64 omnipulse-linux-arm64; do
    echo "   ↓ ${f}"
    if ! curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "${TMP_DIR}/${f}" "${DL_BASE}/${f}"; then
      echo "❌ 下载 ${f} 失败：${DL_BASE}/${f}" >&2
      echo "   若为私有仓库或无外网环境，请先将二进制文件放到 ${BASE_DIR}/dist/ 后重新运行本脚本。" >&2
      exit 1
    fi
  done

  echo "🔐 正在校验 SHA256..."
  (cd "$TMP_DIR" && grep -E "omnipulse-linux-(amd64|arm64)" checksums.sha256 | sha256sum -c -)

  install -m 0755 "${TMP_DIR}/omnipulse-linux-amd64" "${BASE_DIR}/dist/omnipulse-linux-amd64.new"
  mv -f "${BASE_DIR}/dist/omnipulse-linux-amd64.new" "${BASE_DIR}/dist/omnipulse-linux-amd64"
  install -m 0755 "${TMP_DIR}/omnipulse-linux-arm64" "${BASE_DIR}/dist/omnipulse-linux-arm64.new"
  mv -f "${BASE_DIR}/dist/omnipulse-linux-arm64.new" "${BASE_DIR}/dist/omnipulse-linux-arm64"
  merge_checksums "${TMP_DIR}/checksums.sha256" "${BASE_DIR}/dist/checksums.sha256"
fi

# 2. 按需补齐中枢分发目录的 sing-box 双架构（首次缺失或显式传 --sync-deps 时自动从官方 Releases 拉取）
if command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
  NEED_SB_SYNC=0
  if [ "$SYNC_DEPS" -eq 1 ]; then
    NEED_SB_SYNC=1
  elif [ -z "$LOCAL_DIST" ] && { [ ! -x "${BASE_DIR}/dist/sing-box-linux-amd64" ] || [ ! -x "${BASE_DIR}/dist/sing-box-linux-arm64" ]; }; then
    NEED_SB_SYNC=1
  fi
  if [ "$NEED_SB_SYNC" -eq 1 ]; then
    SB_TMP="$(mktemp -d)"
    SB_SUMS="${SB_TMP}/sb.sha256"
    : > "$SB_SUMS"
    echo "📦 正在同步中枢分发组件 sing-box v${SINGBOX_VERSION} (amd64 / arm64)..."
    for SB_ARCH in amd64 arm64; do
      if [ "$SYNC_DEPS" -eq 0 ] && [ -x "${BASE_DIR}/dist/sing-box-linux-${SB_ARCH}" ]; then
        continue
      fi
      SB_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${SB_ARCH}.tar.gz"
      echo "   ↓ sing-box-linux-${SB_ARCH}"
      if curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "${SB_TMP}/sb-${SB_ARCH}.tar.gz" "$SB_URL" \
        && tar -xzf "${SB_TMP}/sb-${SB_ARCH}.tar.gz" -C "$SB_TMP" \
        && [ -f "${SB_TMP}/sing-box-${SINGBOX_VERSION}-linux-${SB_ARCH}/sing-box" ]; then
        install -m 0755 "${SB_TMP}/sing-box-${SINGBOX_VERSION}-linux-${SB_ARCH}/sing-box" "${BASE_DIR}/dist/sing-box-linux-${SB_ARCH}.new"
        mv -f "${BASE_DIR}/dist/sing-box-linux-${SB_ARCH}.new" "${BASE_DIR}/dist/sing-box-linux-${SB_ARCH}"
        (cd "${BASE_DIR}/dist" && sha256sum "sing-box-linux-${SB_ARCH}") >> "$SB_SUMS"
      else
        echo "   ⚠️  sing-box-linux-${SB_ARCH} 拉取跳过（子机在需要时仍会自动从 GitHub 官方兜底下载）" >&2
      fi
    done
    if [ -s "$SB_SUMS" ]; then
      merge_checksums "$SB_SUMS" "${BASE_DIR}/dist/checksums.sha256"
    fi
    rm -rf "$SB_TMP"
  fi

  # 显式 --sync-deps 时，同步补齐 EasyTier / Caddy / Tsubasa 双架构（带 SHA256 校验）
  if [ "$SYNC_DEPS" -eq 1 ]; then
    DEP_TMP="$(mktemp -d)"
    DEP_SUMS="${DEP_TMP}/deps.sha256"
    : > "$DEP_SUMS"

    if command -v unzip >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1; then
      echo "📦 正在同步 EasyTier v${EASYTIER_VERSION} (amd64 / arm64)..."
      if curl -fL --retry 3 --connect-timeout 15 --max-time 60 -o "${DEP_TMP}/et.sums" "https://github.com/EasyTier/EasyTier/releases/download/v${EASYTIER_VERSION}/SHA256SUMS"; then
        for ET_PAIR in "amd64:x86_64" "arm64:aarch64"; do
          ET_GO="${ET_PAIR%%:*}"
          ET_UP="${ET_PAIR##*:}"
          ET_ZIP="easytier-linux-${ET_UP}-v${EASYTIER_VERSION}.zip"
          ET_URL="https://github.com/EasyTier/EasyTier/releases/download/v${EASYTIER_VERSION}/${ET_ZIP}"
          echo "   ↓ easytier-linux-${ET_GO}"
          if curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "${DEP_TMP}/${ET_ZIP}" "$ET_URL" \
            && (cd "$DEP_TMP" && grep -E "[ *]${ET_ZIP}$" et.sums | sha256sum -c - >/dev/null); then
            mkdir -p "${DEP_TMP}/et-${ET_GO}"
            if command -v unzip >/dev/null 2>&1; then
              unzip -qo "${DEP_TMP}/${ET_ZIP}" -d "${DEP_TMP}/et-${ET_GO}"
            else
              python3 -m zipfile -e "${DEP_TMP}/${ET_ZIP}" "${DEP_TMP}/et-${ET_GO}"
            fi
            ET_CORE="$(find "${DEP_TMP}/et-${ET_GO}" -type f -name easytier-core | head -n 1)"
            ET_CLI="$(find "${DEP_TMP}/et-${ET_GO}" -type f -name easytier-cli | head -n 1)"
            if [ -n "$ET_CORE" ]; then
              install -m 0755 "$ET_CORE" "${BASE_DIR}/dist/easytier-linux-${ET_GO}.new"
              mv -f "${BASE_DIR}/dist/easytier-linux-${ET_GO}.new" "${BASE_DIR}/dist/easytier-linux-${ET_GO}"
              (cd "${BASE_DIR}/dist" && sha256sum "easytier-linux-${ET_GO}") >> "$DEP_SUMS"
            fi
            if [ -n "$ET_CLI" ]; then
              install -m 0755 "$ET_CLI" "${BASE_DIR}/dist/easytier-cli-linux-${ET_GO}.new"
              mv -f "${BASE_DIR}/dist/easytier-cli-linux-${ET_GO}.new" "${BASE_DIR}/dist/easytier-cli-linux-${ET_GO}"
              (cd "${BASE_DIR}/dist" && sha256sum "easytier-cli-linux-${ET_GO}") >> "$DEP_SUMS"
            fi
          else
            echo "   ⚠️  EasyTier (${ET_GO}) 拉取或校验失败，跳过" >&2
          fi
        done
      fi
    fi

    echo "📦 正在同步 Caddy v${CADDY_VERSION} (amd64 / arm64)..."
    if curl -fL --retry 3 --connect-timeout 15 --max-time 60 -o "${DEP_TMP}/caddy.sums" "https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_checksums.txt"; then
      for C_ARCH in amd64 arm64; do
        C_TGZ="caddy_${CADDY_VERSION}_linux_${C_ARCH}.tar.gz"
        C_URL="https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/${C_TGZ}"
        echo "   ↓ caddy-linux-${C_ARCH}"
        if curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "${DEP_TMP}/${C_TGZ}" "$C_URL" \
          && (cd "$DEP_TMP" && C_LINE="$(grep -E "[ *]${C_TGZ}$" caddy.sums | head -n 1)" && [ -n "$C_LINE" ] && {
            C_HASH="$(printf '%s' "$C_LINE" | awk '{print $1}')"
            if [ "${#C_HASH}" -eq 128 ]; then
              printf '%s\n' "$C_LINE" | sha512sum -c - >/dev/null
            else
              printf '%s\n' "$C_LINE" | sha256sum -c - >/dev/null
            fi
          }); then
          mkdir -p "${DEP_TMP}/caddy-${C_ARCH}"
          tar -xzf "${DEP_TMP}/${C_TGZ}" -C "${DEP_TMP}/caddy-${C_ARCH}"
          if [ -f "${DEP_TMP}/caddy-${C_ARCH}/caddy" ]; then
            install -m 0755 "${DEP_TMP}/caddy-${C_ARCH}/caddy" "${BASE_DIR}/dist/caddy-linux-${C_ARCH}.new"
            mv -f "${BASE_DIR}/dist/caddy-linux-${C_ARCH}.new" "${BASE_DIR}/dist/caddy-linux-${C_ARCH}"
            (cd "${BASE_DIR}/dist" && sha256sum "caddy-linux-${C_ARCH}") >> "$DEP_SUMS"
          fi
        else
          echo "   ⚠️  Caddy (${C_ARCH}) 拉取或校验失败，跳过" >&2
        fi
      done
    fi

    echo "📦 正在同步 Tsubasa v${TSUBASA_VERSION} (amd64 / arm64)..."
    if curl -fL --retry 3 --connect-timeout 15 --max-time 60 -o "${DEP_TMP}/tsubasa.sums" "https://github.com/AFK-in-RL/tsubasa/releases/download/v${TSUBASA_VERSION}/SHA256SUMS-${TSUBASA_VERSION}"; then
      for T_ARCH in amd64 arm64; do
        T_TGZ="tsubasa-${TSUBASA_VERSION}-linux-${T_ARCH}.tar.gz"
        T_URL="https://github.com/AFK-in-RL/tsubasa/releases/download/v${TSUBASA_VERSION}/${T_TGZ}"
        echo "   ↓ tsubasa-tun-linux-${T_ARCH}"
        if curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "${DEP_TMP}/${T_TGZ}" "$T_URL" \
          && (cd "$DEP_TMP" && grep -E "[ *]${T_TGZ}$" tsubasa.sums | sha256sum -c - >/dev/null); then
          mkdir -p "${DEP_TMP}/tsubasa-${T_ARCH}"
          tar -xzf "${DEP_TMP}/${T_TGZ}" -C "${DEP_TMP}/tsubasa-${T_ARCH}"
          T_BIN="$(find "${DEP_TMP}/tsubasa-${T_ARCH}" -type f -name tsubasa-tun | head -n 1)"
          if [ -n "$T_BIN" ]; then
            install -m 0755 "$T_BIN" "${BASE_DIR}/dist/tsubasa-tun-linux-${T_ARCH}.new"
            mv -f "${BASE_DIR}/dist/tsubasa-tun-linux-${T_ARCH}.new" "${BASE_DIR}/dist/tsubasa-tun-linux-${T_ARCH}"
            (cd "${BASE_DIR}/dist" && sha256sum "tsubasa-tun-linux-${T_ARCH}") >> "$DEP_SUMS"
          fi
        else
          echo "   ⚠️  Tsubasa (${T_ARCH}) 拉取或校验失败，跳过" >&2
        fi
      done
    fi

    if [ -s "$DEP_SUMS" ]; then
      merge_checksums "$DEP_SUMS" "${BASE_DIR}/dist/checksums.sha256"
    fi
    rm -rf "$DEP_TMP"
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
  echo "ℹ️  检测到已有配置 ${CFG_PATH}，保留现有配置与数据（如需修改账密，请运行: cd ${BASE_DIR} && omnipulse setup --config ${CFG_PATH}）。"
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
echo "   分发目录: ${BASE_DIR}/dist"
echo ""
echo "📌 常用命令:"
echo "   查看日志: journalctl -u omnipulse-master -f"
echo "   修改账密: cd ${BASE_DIR} && omnipulse setup --config ${CFG_PATH} && systemctl restart omnipulse-master"
echo "   升级版本: sudo bash scripts/install-master.sh --upgrade"
echo "   卸载服务: sudo bash scripts/install-master.sh --uninstall"
echo "============================================================"
