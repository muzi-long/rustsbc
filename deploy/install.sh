#!/usr/bin/env bash
set -euo pipefail

# RustSBC ECS 单机一键部署脚本
# 支持: Linux x86_64 / aarch64，自动优先 CNB 源（国内加速），失败回落 GitHub

VERSION="${RUSTSBC_VERSION:-latest}"
SOURCE="${RUSTSBC_SOURCE:-auto}"
ADMIN_PORT="${RUSTSBC_ADMIN_PORT:-8080}"
BIN_PATH="/usr/local/bin/rustsbc"
CONF_DIR="/etc/rustsbc"
DATA_DIR="/var/lib/rustsbc"
SERVICE_FILE="/etc/systemd/system/rustsbc.service"

for arg in "$@"; do
  case "$arg" in
    --source=*) SOURCE="${arg#*=}" ;;
    --version=*) VERSION="${arg#*=}" ;;
    --admin-port=*) ADMIN_PORT="${arg#*=}" ;;
    *) echo "未知参数: $arg" >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行本脚本。" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  *) echo "暂不支持的架构: $ARCH" >&2; exit 1 ;;
esac

detect_private_ip() {
  ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || hostname -I | awk '{print $1}'
}

detect_public_ip() {
  curl -fsS --max-time 3 https://ifconfig.me 2>/dev/null || curl -fsS --max-time 3 https://ipinfo.io/ip 2>/dev/null || true
}

resolve_github_tag() {
  if [[ "$VERSION" != "latest" ]]; then
    echo "$VERSION"
    return
  fi
  curl -fsSL https://api.github.com/repos/muzi-long/rustsbc/releases/latest \
    | grep -oE '"tag_name":\s*"[^"]+"' | head -n1 | cut -d'"' -f4
}

download_binary() {
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN

  local tag
  tag="$(resolve_github_tag || true)"
  if [[ -z "$tag" ]]; then
    echo "未找到已发布的 Release 版本。请先打 tag 发布（如 v0.1.0）或使用源码构建。" >&2
    exit 1
  fi

  local pkg="rustsbc-${tag}-${TARGET}.tar.gz"
  local cnb_url="https://cnb.cool/voicelen/rustsbc/-/releases/download/${tag}/${pkg}"
  local gh_url="https://github.com/muzi-long/rustsbc/releases/download/${tag}/${pkg}"

  local downloaded=0
  if [[ "$SOURCE" == "cnb" || "$SOURCE" == "auto" ]]; then
    echo "尝试从 CNB 下载 ${pkg} ..."
    if curl -fsSL --connect-timeout 8 -o "${tmpdir}/${pkg}" "${cnb_url}"; then
      downloaded=1
    elif [[ "$SOURCE" == "cnb" ]]; then
      echo "CNB 下载失败: ${cnb_url}" >&2
      exit 1
    fi
  fi

  if [[ "$downloaded" -eq 0 ]]; then
    echo "尝试从 GitHub 下载 ${pkg} ..."
    curl -fsSL --connect-timeout 15 -o "${tmpdir}/${pkg}" "${gh_url}"
  fi

  tar -xzf "${tmpdir}/${pkg}" -C "${tmpdir}"
  install -m 0755 "${tmpdir}/rustsbc-${tag}-${TARGET}/rustsbc" "${BIN_PATH}"
  echo "已安装二进制至 ${BIN_PATH}"
}

download_binary

mkdir -p "${CONF_DIR}" "${DATA_DIR}"

if [[ ! -f "${CONF_DIR}/rustsbc.toml" ]]; then
  INIT_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16 || echo 'ChangeMeNow12345')"
  cat > "${CONF_DIR}/rustsbc.toml" <<EOF
[server]
admin_listen = "0.0.0.0:${ADMIN_PORT}"

[storage]
db_path = "${DATA_DIR}/rustsbc.db"

[auth]
initial_username = "admin"
initial_password = "${INIT_PASS}"
jwt_secret = ""

[log]
level = "info"
format = "pretty"
EOF
  chmod 600 "${CONF_DIR}/rustsbc.toml"
else
  INIT_PASS="(已保留现有配置，密码不变)"
fi

cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=RustSBC Session Border Controller
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} serve -c ${CONF_DIR}/rustsbc.toml
Restart=always
RestartSec=3
LimitNOFILE=65536
WorkingDirectory=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now rustsbc

PRIV_IP="$(detect_private_ip)"
PUB_IP="$(detect_public_ip)"

echo ""
echo "============================================================"
echo "  RustSBC 安装并启动完成"
echo "============================================================"
echo "  本机私网 IP : ${PRIV_IP:-未知}"
echo "  探测公网 IP : ${PUB_IP:-未探测到（纯内网可忽略）}"
echo "  Web 管理台  : http://${PUB_IP:-${PRIV_IP:-127.0.0.1}}:${ADMIN_PORT}"
echo "  初始管理员  : admin"
echo "  初始密码    : ${INIT_PASS}"
echo ""
echo "  ECS 安全组放行建议："
echo "    - 管理台 : TCP ${ADMIN_PORT}（强烈建议仅对运维 IP 放行）"
echo "    - SIP    : UDP/TCP 5060, TLS 5061, WSS 8443"
echo "    - RTP    : UDP 20000-40000"
echo "============================================================"
