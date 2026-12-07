#!/usr/bin/env bash
# ==============================================================================
# Option B Hardened India VPS Bootstrap Script (Ubuntu 24.04 LTS)
# ==============================================================================
# Idempotently provisions a single 2 GB NVMe VPS (Vultr Mumbai/Bengaluru or
# DigitalOcean Bangalore blr1) for AI Watchdogs India:
#   1. Installs Docker Engine + Compose v2 plugin + sqlite3 + fail2ban + unattended-upgrades
#   2. Configures 2 GB swapfile (vm.swappiness=10) as an OOM safety cushion
#   3. Locks UFW firewall: SSH + TCP/UDP 443 STRICTLY from official Cloudflare IPv4/IPv6 CIDRs
#   4. Installs monthly cron job to refresh Cloudflare CIDRs automatically
#   5. Prepares /opt/aiwatchdogs and /opt/aiwatchdogs/ops/certs (mode 0700)
#
# Usage:
#   sudo bash ops/bootstrap-vps.sh
#   SSH_PORT=22 ALLOW_MODE=tunnel sudo bash ops/bootstrap-vps.sh   # Mode B2 (zero open HTTP/HTTPS ports)
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root (sudo bash ops/bootstrap-vps.sh)" >&2
  exit 1
fi

SSH_PORT="${SSH_PORT:-22}"
ALLOW_MODE="${ALLOW_MODE:-cloudflare}" # "cloudflare" (Mode B1) | "tunnel" (Mode B2)
APP_DIR="${APP_DIR:-/opt/aiwatchdogs}"
DEPLOY_USER="${DEPLOY_USER:-${SUDO_USER:-aiwatchdogs}}"

echo "==> [1/6] Updating apt packages & installing security baseline"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  gnupg \
  jq \
  ufw \
  fail2ban \
  unattended-upgrades \
  sqlite3

echo "==> [2/6] Enabling automatic security updates & fail2ban"
dpkg-reconfigure -f noninteractive unattended-upgrades || true
systemctl enable --now fail2ban

echo "==> [3/6] Installing Docker Engine & Compose v2 (if missing)"
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y --no-install-recommends \
    docker-ce \
    docker-ce-cli \
    containerd.io \
    docker-buildx-plugin \
    docker-compose-plugin
fi
systemctl enable --now docker

if ! id -u "${DEPLOY_USER}" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash --uid 1000 "${DEPLOY_USER}" || useradd --create-home --shell /bin/bash "${DEPLOY_USER}"
fi
usermod -aG docker "${DEPLOY_USER}"

echo "==> [4/6] Configuring 2 GB swapfile (OOM cushion)"
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile
  chmod 0600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  if ! grep -q '^/swapfile ' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
fi
cat >/etc/sysctl.d/99-aiwatchdogs.conf <<'SYSCTL'
vm.swappiness=10
net.ipv4.ip_forward=1
net.core.rmem_max=2500000
net.core.wmem_max=2500000
SYSCTL
if [ -f /etc/ufw/sysctl.conf ]; then
  sed -i 's|^#\?net/ipv4/ip_forward=.*|net/ipv4/ip_forward=1|' /etc/ufw/sysctl.conf
  grep -q '^net/ipv4/ip_forward=1' /etc/ufw/sysctl.conf || echo 'net/ipv4/ip_forward=1' >> /etc/ufw/sysctl.conf
fi
if [ ! -f /etc/docker/daemon.json ]; then
  mkdir -p /etc/docker
  printf '{\n  "dns": ["1.1.1.1", "8.8.8.8"]\n}\n' > /etc/docker/daemon.json
fi
sysctl --system >/dev/null

echo "==> [5/6] Configuring UFW firewall (mode=${ALLOW_MODE})"
cat >/usr/local/sbin/update-cloudflare-ufw.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SSH_PORT="${SSH_PORT:-22}"
ALLOW_MODE="${ALLOW_MODE:-cloudflare}"

ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw limit "${SSH_PORT}/tcp" comment 'SSH rate-limited' >/dev/null

if [ "${ALLOW_MODE}" = "cloudflare" ]; then
  CF_V4="$(curl -fsSL --max-time 15 https://www.cloudflare.com/ips-v4)"
  CF_V6="$(curl -fsSL --max-time 15 https://www.cloudflare.com/ips-v6)"
  while IFS= read -r cidr; do
    [ -n "${cidr}" ] || continue
    ufw allow proto tcp from "${cidr}" to any port 443 comment 'Cloudflare IPv4 HTTPS' >/dev/null
    ufw allow proto udp from "${cidr}" to any port 443 comment 'Cloudflare IPv4 HTTP3' >/dev/null
    ufw allow proto tcp from "${cidr}" to any port 80 comment 'Cloudflare IPv4 HTTP redirect' >/dev/null
  done <<< "${CF_V4}"
  while IFS= read -r cidr; do
    [ -n "${cidr}" ] || continue
    ufw allow proto tcp from "${cidr}" to any port 443 comment 'Cloudflare IPv6 HTTPS' >/dev/null
    ufw allow proto udp from "${cidr}" to any port 443 comment 'Cloudflare IPv6 HTTP3' >/dev/null
    ufw allow proto tcp from "${cidr}" to any port 80 comment 'Cloudflare IPv6 HTTP redirect' >/dev/null
  done <<< "${CF_V6}"
fi

ufw --force enable >/dev/null
sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo "UFW updated (mode=${ALLOW_MODE}, ssh=${SSH_PORT})"
EOF
chmod 0750 /usr/local/sbin/update-cloudflare-ufw.sh
SSH_PORT="${SSH_PORT}" ALLOW_MODE="${ALLOW_MODE}" /usr/local/sbin/update-cloudflare-ufw.sh
systemctl restart docker

if [ "${ALLOW_MODE}" = "cloudflare" ]; then
  cat >/etc/cron.d/aiwatchdogs-cloudflare-ufw <<CRON
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
15 3 1 * * root SSH_PORT=${SSH_PORT} ALLOW_MODE=cloudflare /usr/local/sbin/update-cloudflare-ufw.sh >/var/log/cloudflare-ufw.log 2>&1
CRON
  chmod 0644 /etc/cron.d/aiwatchdogs-cloudflare-ufw
fi

echo "==> [6/6] Preparing ${APP_DIR} directories"
mkdir -p "${APP_DIR}/ops/certs"
chown -R "${DEPLOY_USER}:${DEPLOY_USER}" "${APP_DIR}"
chmod 0700 "${APP_DIR}/ops/certs"

echo ""
echo "VPS bootstrap complete."
echo "Next steps (see ops/OPTION_B_RUNBOOK.md):"
echo "  1. Clone repo into ${APP_DIR} and create ${APP_DIR}/.env (chmod 0600)"
echo "  2. Mode B1: place Cloudflare 15-yr Origin CA cert/key in ${APP_DIR}/ops/certs/{origin.pem,origin.key} (chmod 0644 origin.pem, 0600 origin.key, owned by UID 1000)"
echo "  3. Restore or migrate SQLite DB into the Docker volume aiwatchdogs_data"
echo "  4. Start stack: docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tls up -d"
