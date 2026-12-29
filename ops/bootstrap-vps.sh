#!/usr/bin/env bash
# ==============================================================================
# Option B Hardened India VPS Bootstrap Script (Ubuntu 24.04 LTS)
# ==============================================================================
# Idempotently provisions a single 2 GB NVMe VPS (Vultr Mumbai/Bengaluru or
# DigitalOcean Bangalore blr1) for AI Watchdogs India:
#   1. Installs Docker Engine (GPG fingerprint verified) + Compose v2 + sqlite3 + fail2ban + unattended-upgrades
#   2. Hardens sshd (/etc/ssh/sshd_config.d/00-aiwatchdogs.conf: key-only, no root login)
#   3. Configures 2 GB swapfile (vm.swappiness=10) & merges /etc/docker/daemon.json (`userland-proxy: false`)
#   4. Locks UFW + atomic DOCKER-USER iptables/ip6tables chains:
#        - Mode B2 (`ALLOW_MODE=tunnel`, RECOMMENDED DEFAULT): zero open HTTP/HTTPS host ports
#        - Mode B1 (`ALLOW_MODE=cloudflare`, secondary): TCP/UDP 443 STRICTLY from validated Cloudflare CIDRs
#          (port 80 stays closed under Cloudflare Full (Strict); CIDRs fetched & validated BEFORE touching firewall)
#   5. Installs systemd firewall persistence unit + (in Mode B1) monthly CIDR refresh cron
#   6. Prepares /opt/aiwatchdogs and /etc/aiwatchdogs/certs (outside git checkout, owned explicitly by 1000:1000)
#
# Usage:
#   sudo bash ops/bootstrap-vps.sh                                    # Mode B2 tunnel (recommended default)
#   SSH_PORT=22 ALLOW_MODE=cloudflare sudo bash ops/bootstrap-vps.sh  # Mode B1 Origin CA (hardened)
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root (sudo bash ops/bootstrap-vps.sh)" >&2
  exit 1
fi

SSH_PORT="${SSH_PORT:-22}"
ALLOW_MODE="${ALLOW_MODE:-tunnel}" # "tunnel" (Mode B2, recommended) | "cloudflare" (Mode B1)
APP_DIR="${APP_DIR:-/opt/aiwatchdogs}"
CERT_DIR="${CERT_DIR:-/etc/aiwatchdogs/certs}"
DEPLOY_USER="${DEPLOY_USER:-${SUDO_USER:-aiwatchdogs}}"
DOCKER_GPG_FINGERPRINT="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"

if ! [[ "${SSH_PORT}" =~ ^[0-9]+$ ]] || [ "${SSH_PORT}" -lt 1 ] || [ "${SSH_PORT}" -gt 65535 ]; then
  echo "ERROR: invalid SSH_PORT '${SSH_PORT}' (must be integer 1..65535)" >&2
  exit 1
fi
if ! [[ "${ALLOW_MODE}" =~ ^(tunnel|cloudflare)$ ]]; then
  echo "ERROR: invalid ALLOW_MODE '${ALLOW_MODE}' (must be 'tunnel' or 'cloudflare')" >&2
  exit 1
fi
if ! [[ "${APP_DIR}" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
  echo "ERROR: invalid APP_DIR '${APP_DIR}'" >&2
  exit 1
fi
if ! [[ "${CERT_DIR}" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
  echo "ERROR: invalid CERT_DIR '${CERT_DIR}'" >&2
  exit 1
fi
case "${CERT_DIR}" in
  "${APP_DIR}"|"${APP_DIR}"/*)
    echo "ERROR: CERT_DIR ('${CERT_DIR}') must live outside git checkout APP_DIR ('${APP_DIR}')" >&2
    exit 1
    ;;
esac
if ! [[ "${DEPLOY_USER}" =~ ^[a-z_][a-z0-9_-]*$ ]] || [ "${DEPLOY_USER}" = "root" ]; then
  echo "ERROR: invalid DEPLOY_USER '${DEPLOY_USER}' (must be a non-root POSIX username)" >&2
  exit 1
fi

echo "==> [1/7] Updating apt packages & installing security baseline"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  gnupg \
  iptables \
  jq \
  ufw \
  fail2ban \
  unattended-upgrades \
  sqlite3

echo "==> [2/7] Enabling automatic security updates & fail2ban"
dpkg-reconfigure -f noninteractive unattended-upgrades || true
systemctl enable --now fail2ban

echo "==> [3/7] Installing Docker Engine & Compose v2 (verified GPG fingerprint)"
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  TMP_GPG="$(mktemp)"
  curl -fsSL --max-time 30 https://download.docker.com/linux/ubuntu/gpg -o "${TMP_GPG}"
  ACTUAL_FPR="$(gpg --show-keys --with-colons "${TMP_GPG}" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
  if [ "${ACTUAL_FPR}" != "${DOCKER_GPG_FINGERPRINT}" ]; then
    rm -f "${TMP_GPG}"
    echo "ERROR: Docker apt GPG fingerprint mismatch! expected=${DOCKER_GPG_FINGERPRINT} got=${ACTUAL_FPR:-<empty>}" >&2
    exit 1
  fi
  install -m 0644 "${TMP_GPG}" /etc/apt/keyrings/docker.asc
  rm -f "${TMP_GPG}"
  VERSION_CODENAME=""
  # shellcheck disable=SC1091
  . /etc/os-release
  if [ -z "${VERSION_CODENAME}" ]; then
    echo "ERROR: could not determine Ubuntu VERSION_CODENAME from /etc/os-release" >&2
    exit 1
  fi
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
if getent group sudo >/dev/null 2>&1; then
  usermod -aG sudo "${DEPLOY_USER}"
fi
# Newly created or passwordless deploy users have a locked/empty password (`L`/`LK`/`NP`),
# so password-prompting `%sudo` fails after `PermitRootLogin no`. Mirror Ubuntu cloud-init's
# `90-cloud-init-users` convention with a `visudo -cf`-validated `0440` drop-in.
SUDOERS_DIR="${SUDOERS_DIR:-/etc/sudoers.d}"
PASSWD_STATE="$(passwd -S "${DEPLOY_USER}" 2>/dev/null | awk '{print $2}' || true)"
if [ "${PASSWD_STATE}" = "L" ] || [ "${PASSWD_STATE}" = "LK" ] || [ "${PASSWD_STATE}" = "NP" ]; then
  if [ -d "${SUDOERS_DIR}" ]; then
    TMP_SUDOERS="$(mktemp)"
    cat >"${TMP_SUDOERS}" <<SUDOERS
# Managed by aiwatchdogs.in ops/bootstrap-vps.sh
${DEPLOY_USER} ALL=(ALL) NOPASSWD:ALL
SUDOERS
    if command -v visudo >/dev/null 2>&1; then
      if ! visudo -cf "${TMP_SUDOERS}" >/dev/null; then
        rm -f "${TMP_SUDOERS}"
        echo "ERROR: visudo validation failed for ${SUDOERS_DIR}/90-aiwatchdogs-deploy" >&2
        exit 1
      fi
    fi
    install -m 0440 -o root -g root "${TMP_SUDOERS}" "${SUDOERS_DIR}/90-aiwatchdogs-deploy"
    rm -f "${TMP_SUDOERS}"
  fi
fi
DEPLOY_UID="$(id -u "${DEPLOY_USER}")"
if [ "${DEPLOY_UID}" != "1000" ]; then
  echo "WARNING: ${DEPLOY_USER} has UID ${DEPLOY_UID} (UID 1000 is already in use, e.g. Ubuntu default user); container volumes and ${CERT_DIR} use UID/GID 1000:1000." >&2
fi

echo "==> [4/7] Hardening SSH daemon (/etc/ssh/sshd_config.d/00-aiwatchdogs.conf)"
has_unrestricted_ssh_key() {
  local key_file="$1"
  [ -s "${key_file}" ] && grep -Eq '^[[:space:]]*(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+' "${key_file}"
}
DEPLOY_HOME="$(getent passwd "${DEPLOY_USER}" | cut -d: -f6)"
DEPLOY_AUTH_KEYS="${DEPLOY_HOME:+${DEPLOY_HOME}/.ssh/authorized_keys}"
ROOT_AUTH_KEYS="${ROOT_AUTH_KEYS:-/root/.ssh/authorized_keys}"
if [ -n "${DEPLOY_HOME}" ] && ! has_unrestricted_ssh_key "${DEPLOY_AUTH_KEYS}"; then
  if [ -n "${SSH_AUTHORIZED_KEY:-}" ]; then
    # Explicit SSH_AUTHORIZED_KEY overwrites a missing or invalid/cloud-init-stub authorized_keys.
    install -d -m 0700 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${DEPLOY_HOME}/.ssh"
    printf '%s\n' "${SSH_AUTHORIZED_KEY}" > "${DEPLOY_AUTH_KEYS}"
    chown "${DEPLOY_USER}:${DEPLOY_USER}" "${DEPLOY_AUTH_KEYS}"
    chmod 0600 "${DEPLOY_AUTH_KEYS}"
  else
    # Check SUDO_USER's authorized_keys BEFORE /root/.ssh/authorized_keys (Ubuntu cloud-init
    # populates /root/.ssh/authorized_keys with a `command="...exit 142"` stub), and only copy
    # candidate files that contain an unrestricted public key.
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
      SUDO_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
      if [ -n "${SUDO_HOME}" ] && has_unrestricted_ssh_key "${SUDO_HOME}/.ssh/authorized_keys"; then
        install -d -m 0700 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${DEPLOY_HOME}/.ssh"
        install -m 0600 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${SUDO_HOME}/.ssh/authorized_keys" "${DEPLOY_AUTH_KEYS}"
      fi
    fi
    if ! has_unrestricted_ssh_key "${DEPLOY_AUTH_KEYS}" && has_unrestricted_ssh_key "${ROOT_AUTH_KEYS}"; then
      install -d -m 0700 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${DEPLOY_HOME}/.ssh"
      install -m 0600 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${ROOT_AUTH_KEYS}" "${DEPLOY_AUTH_KEYS}"
    fi
  fi
fi
if [ "${ALLOW_EMPTY_SSH_KEYS:-0}" != "1" ]; then
  if [ -z "${DEPLOY_HOME}" ] || ! has_unrestricted_ssh_key "${DEPLOY_AUTH_KEYS}"; then
    echo "ERROR: refusing to disable root/password SSH login because ${DEPLOY_AUTH_KEYS:-<unknown>} has no valid unrestricted SSH public key." >&2
    echo "Install your public key for '${DEPLOY_USER}' (or pass SSH_AUTHORIZED_KEY='ssh-ed25519 ...') and re-run." >&2
    exit 1
  fi
fi
mkdir -p /etc/ssh/sshd_config.d
# OpenSSH sshd_config(5) uses first-match-wins across lexical Include /etc/ssh/sshd_config.d/*.conf,
# so 00-aiwatchdogs.conf must sort before cloud-init drop-ins (e.g. 50-cloud-init.conf).
cat >/etc/ssh/sshd_config.d/00-aiwatchdogs.conf <<'SSHD'
# Managed by aiwatchdogs.in ops/bootstrap-vps.sh
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
X11Forwarding no
AllowAgentForwarding no
MaxAuthTries 4
SSHD
chmod 0644 /etc/ssh/sshd_config.d/00-aiwatchdogs.conf
rm -f /etc/ssh/sshd_config.d/99-aiwatchdogs.conf
if command -v sshd >/dev/null 2>&1; then
  sshd -t
  EFFECTIVE_SSHD_CFG="$(sshd -T 2>/dev/null || sshd -T -C "user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=${SSH_PORT}")"
  if ! grep -Eiq '^passwordauthentication[[:space:]]+no$' <<< "${EFFECTIVE_SSHD_CFG}"; then
    echo "ERROR: effective sshd config did not enforce 'passwordauthentication no' (check earlier directives in /etc/ssh/sshd_config or /etc/ssh/sshd_config.d/)" >&2
    exit 1
  fi
  if ! grep -Eiq '^permitrootlogin[[:space:]]+no$' <<< "${EFFECTIVE_SSHD_CFG}"; then
    echo "ERROR: effective sshd config did not enforce 'permitrootlogin no' (check earlier directives in /etc/ssh/sshd_config or /etc/ssh/sshd_config.d/)" >&2
    exit 1
  fi
  if ! grep -Eiq '^kbdinteractiveauthentication[[:space:]]+no$' <<< "${EFFECTIVE_SSHD_CFG}"; then
    echo "ERROR: effective sshd config did not enforce 'kbdinteractiveauthentication no' (check earlier directives in /etc/ssh/sshd_config or /etc/ssh/sshd_config.d/)" >&2
    exit 1
  fi
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi

echo "==> [5/7] Configuring 2 GB swapfile, sysctl & Docker daemon.json (userland-proxy: false)"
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
mkdir -p /etc/docker
DAEMON_JSON="/etc/docker/daemon.json"
TMP_DAEMON="$(mktemp)"
if [ -s "${DAEMON_JSON}" ]; then
  jq '. + {"userland-proxy": false} | if has("dns") then . else . + {"dns": ["1.1.1.1", "8.8.8.8"]} end' "${DAEMON_JSON}" > "${TMP_DAEMON}"
else
  jq -n '{"dns": ["1.1.1.1", "8.8.8.8"], "userland-proxy": false}' > "${TMP_DAEMON}"
fi
install -m 0644 "${TMP_DAEMON}" "${DAEMON_JSON}"
rm -f "${TMP_DAEMON}"
sysctl --system >/dev/null

echo "==> [6/7] Configuring UFW + atomic DOCKER-USER iptables/ip6tables (mode=${ALLOW_MODE})"
install -d -m 0750 /etc/aiwatchdogs
cat >/usr/local/sbin/update-cloudflare-ufw.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

SSH_PORT="${SSH_PORT:-22}"
ALLOW_MODE="${ALLOW_MODE:-tunnel}"
RULES_DIR="/etc/aiwatchdogs"
V4_RULES="${RULES_DIR}/docker-user.v4.rules"
V6_RULES="${RULES_DIR}/docker-user.v6.rules"

if ! [[ "${SSH_PORT}" =~ ^[0-9]+$ ]] || [ "${SSH_PORT}" -lt 1 ] || [ "${SSH_PORT}" -gt 65535 ]; then
  echo "ERROR: invalid SSH_PORT '${SSH_PORT}' (expected 1..65535)" >&2
  exit 1
fi
if ! [[ "${ALLOW_MODE}" =~ ^(tunnel|cloudflare)$ ]]; then
  echo "ERROR: invalid ALLOW_MODE '${ALLOW_MODE}' (expected tunnel|cloudflare)" >&2
  exit 1
fi

validate_ipv4_cidr() {
  local cidr="$1"
  if ! [[ "${cidr}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
    return 1
  fi
  local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}" pfx="${BASH_REMATCH[5]}"
  [ "${o1}" -le 255 ] && [ "${o2}" -le 255 ] && [ "${o3}" -le 255 ] && [ "${o4}" -le 255 ] && [ "${pfx}" -le 32 ]
}

validate_ipv6_cidr() {
  local cidr="$1"
  if ! [[ "${cidr}" =~ ^([0-9a-fA-F:]+)/([0-9]{1,3})$ ]]; then
    return 1
  fi
  local addr="${BASH_REMATCH[1]}" pfx="${BASH_REMATCH[2]}"
  [[ "${addr}" == *:* ]] && [ "${pfx}" -le 128 ]
}

TMP_DIR="$(mktemp -d -t awd-fw-XXXXXX)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

CF_V4_LIST=()
CF_V6_LIST=()

# 1. Fetch & strictly validate Cloudflare CIDRs BEFORE modifying ANY firewall state!
if [ "${ALLOW_MODE}" = "cloudflare" ]; then
  curl -fsSL --max-time 15 https://www.cloudflare.com/ips-v4 -o "${TMP_DIR}/ips-v4"
  curl -fsSL --max-time 15 https://www.cloudflare.com/ips-v6 -o "${TMP_DIR}/ips-v6"

  while IFS= read -r raw_line; do
    cidr="${raw_line%$'\r'}"
    [ -n "${cidr}" ] || continue
    if ! validate_ipv4_cidr "${cidr}"; then
      echo "ERROR: invalid Cloudflare IPv4 CIDR '${cidr}'; aborting without changing firewall." >&2
      exit 1
    fi
    CF_V4_LIST+=("${cidr}")
  done < "${TMP_DIR}/ips-v4"

  while IFS= read -r raw_line; do
    cidr="${raw_line%$'\r'}"
    [ -n "${cidr}" ] || continue
    if ! validate_ipv6_cidr "${cidr}"; then
      echo "ERROR: invalid Cloudflare IPv6 CIDR '${cidr}'; aborting without changing firewall." >&2
      exit 1
    fi
    CF_V6_LIST+=("${cidr}")
  done < "${TMP_DIR}/ips-v6"

  if [ "${#CF_V4_LIST[@]}" -lt 10 ] || [ "${#CF_V6_LIST[@]}" -lt 5 ]; then
    echo "ERROR: unexpected Cloudflare CIDR counts (v4=${#CF_V4_LIST[@]}, v6=${#CF_V6_LIST[@]}); aborting without changing firewall." >&2
    exit 1
  fi
fi

# 2. Build atomic DOCKER-USER subchain rulesets (blocks Docker DNAT bypass of UFW INPUT).
build_docker_user_rules() {
  local out_file="$1"
  local family="$2"
  {
    echo "*filter"
    echo ":AIWATCHDOGS-DOCKER-USER - [0:0]"
    echo "-F AIWATCHDOGS-DOCKER-USER"
    echo "-A AIWATCHDOGS-DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
    echo "-A AIWATCHDOGS-DOCKER-USER -i lo -j RETURN"
    echo "-A AIWATCHDOGS-DOCKER-USER -i docker0 -j RETURN"
    echo "-A AIWATCHDOGS-DOCKER-USER -i br-+ -j RETURN"
    if [ "${ALLOW_MODE}" = "cloudflare" ]; then
      if [ "${family}" = "v4" ]; then
        for cidr in "${CF_V4_LIST[@]}"; do
          echo "-A AIWATCHDOGS-DOCKER-USER -s ${cidr} -p tcp --dport 443 -j RETURN"
          echo "-A AIWATCHDOGS-DOCKER-USER -s ${cidr} -p udp --dport 443 -j RETURN"
        done
      else
        for cidr in "${CF_V6_LIST[@]}"; do
          echo "-A AIWATCHDOGS-DOCKER-USER -s ${cidr} -p tcp --dport 443 -j RETURN"
          echo "-A AIWATCHDOGS-DOCKER-USER -s ${cidr} -p udp --dport 443 -j RETURN"
        done
      fi
    fi
    echo "-A AIWATCHDOGS-DOCKER-USER -j DROP"
    echo "COMMIT"
  } > "${out_file}"
}

build_docker_user_rules "${TMP_DIR}/docker-user.v4.rules" "v4"
build_docker_user_rules "${TMP_DIR}/docker-user.v6.rules" "v6"

install -d -m 0750 "${RULES_DIR}"
install -m 0600 "${TMP_DIR}/docker-user.v4.rules" "${V4_RULES}"
install -m 0600 "${TMP_DIR}/docker-user.v6.rules" "${V6_RULES}"

apply_docker_user_chain() {
  local ipt_cmd="$1"
  local restore_cmd="$2"
  local rules_file="$3"
  "${ipt_cmd}" -N DOCKER-USER 2>/dev/null || true
  "${restore_cmd}" --noflush < "${rules_file}"
  if ! "${ipt_cmd}" -C DOCKER-USER -j AIWATCHDOGS-DOCKER-USER 2>/dev/null; then
    "${ipt_cmd}" -I DOCKER-USER 1 -j AIWATCHDOGS-DOCKER-USER
  fi
}

apply_docker_user_chain iptables iptables-restore "${V4_RULES}"
if command -v ip6tables >/dev/null 2>&1 && command -v ip6tables-restore >/dev/null 2>&1; then
  apply_docker_user_chain ip6tables ip6tables-restore "${V6_RULES}"
fi

# 3. Reconcile UFW INPUT rules in place only AFTER validation + DOCKER-USER atomic apply succeeded.
# Never run `ufw --force reset`: resetting disables host INPUT filtering for ~15-30s during CIDR
# loops and leaves unrotated /etc/ufw/*.rules.* backups on every monthly cron run.
# Port 80 stays closed under Cloudflare Full (Strict); Mode B2 tunnel opens SSH only.
ensure_ufw_enabled() {
  ufw --force enable >/dev/null 2>&1 || true
}
trap 'ensure_ufw_enabled; cleanup' EXIT

ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw limit "${SSH_PORT}/tcp" comment 'SSH rate-limited' >/dev/null
ufw --force enable >/dev/null

declare -A DESIRED_CF_RULES=()
if [ "${ALLOW_MODE}" = "cloudflare" ]; then
  # Add-before-remove keeps all active Cloudflare CIDRs allowed with zero disruption.
  for cidr in "${CF_V4_LIST[@]}"; do
    DESIRED_CF_RULES["${cidr,,}|tcp"]=1
    DESIRED_CF_RULES["${cidr,,}|udp"]=1
    ufw allow proto tcp from "${cidr}" to any port 443 comment 'Cloudflare IPv4 HTTPS' >/dev/null
    ufw allow proto udp from "${cidr}" to any port 443 comment 'Cloudflare IPv4 HTTP3' >/dev/null
  done
  for cidr in "${CF_V6_LIST[@]}"; do
    DESIRED_CF_RULES["${cidr,,}|tcp"]=1
    DESIRED_CF_RULES["${cidr,,}|udp"]=1
    ufw allow proto tcp from "${cidr}" to any port 443 comment 'Cloudflare IPv6 HTTPS' >/dev/null
    ufw allow proto udp from "${cidr}" to any port 443 comment 'Cloudflare IPv6 HTTP3' >/dev/null
  done
fi

# Delete only obsolete Cloudflare-tagged port 443 rules in reverse numeric order so rule indices stay stable.
STALE_RULE_NUMS=()
while IFS= read -r status_line; do
  if [[ "${status_line}" =~ ^\[[[:space:]]*([0-9]+)\][[:space:]]+443/(tcp|udp)([[:space:]]+\(v6\))?[[:space:]]+ALLOW[[:space:]]+IN[[:space:]]+([0-9a-fA-F:.]+/[0-9]+)[[:space:]]+#[[:space:]]+Cloudflare[[:space:]]+IPv[46][[:space:]]+HTTP(S|3) ]]; then
    rule_num="${BASH_REMATCH[1]}"
    rule_proto="${BASH_REMATCH[2]}"
    rule_cidr="${BASH_REMATCH[4],,}"
    if [ "${ALLOW_MODE}" != "cloudflare" ] || [ -z "${DESIRED_CF_RULES["${rule_cidr}|${rule_proto}"]:-}" ]; then
      STALE_RULE_NUMS+=("${rule_num}")
    fi
  fi
done < <(ufw status numbered)

if [ "${#STALE_RULE_NUMS[@]}" -gt 0 ]; then
  while IFS= read -r stale_num; do
    [ -n "${stale_num}" ] && ufw --force delete "${stale_num}" >/dev/null
  done < <(printf '%s\n' "${STALE_RULE_NUMS[@]}" | sort -rn)
fi

sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo "Firewall updated (mode=${ALLOW_MODE}, ssh=${SSH_PORT}, v4_cidrs=${#CF_V4_LIST[@]}, v6_cidrs=${#CF_V6_LIST[@]})"
EOF
chmod 0750 /usr/local/sbin/update-cloudflare-ufw.sh

# Helper script + systemd unit so saved DOCKER-USER rules re-apply automatically after reboot/Docker restart.
cat >/usr/local/sbin/restore-aiwatchdogs-docker-firewall.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for spec in "iptables:iptables-restore:/etc/aiwatchdogs/docker-user.v4.rules" \
            "ip6tables:ip6tables-restore:/etc/aiwatchdogs/docker-user.v6.rules"; do
  IFS=: read -r ipt_cmd restore_cmd rules_file <<< "${spec}"
  if [ -s "${rules_file}" ] && command -v "${ipt_cmd}" >/dev/null 2>&1 && command -v "${restore_cmd}" >/dev/null 2>&1; then
    "${ipt_cmd}" -N DOCKER-USER 2>/dev/null || true
    "${restore_cmd}" --noflush < "${rules_file}"
    if ! "${ipt_cmd}" -C DOCKER-USER -j AIWATCHDOGS-DOCKER-USER 2>/dev/null; then
      "${ipt_cmd}" -I DOCKER-USER 1 -j AIWATCHDOGS-DOCKER-USER
    fi
  fi
done
EOF
chmod 0750 /usr/local/sbin/restore-aiwatchdogs-docker-firewall.sh

cat >/etc/systemd/system/aiwatchdogs-firewall.service <<'UNIT'
[Unit]
Description=Restore AI Watchdogs DOCKER-USER firewall rules
After=docker.service ufw.service
Wants=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/restore-aiwatchdogs-docker-firewall.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/aiwatchdogs-firewall.service
systemctl daemon-reload
systemctl enable aiwatchdogs-firewall.service

systemctl restart docker
SSH_PORT="${SSH_PORT}" ALLOW_MODE="${ALLOW_MODE}" /usr/local/sbin/update-cloudflare-ufw.sh

if [ "${ALLOW_MODE}" = "cloudflare" ]; then
  cat >/etc/cron.d/aiwatchdogs-cloudflare-ufw <<CRON
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
15 3 1 * * root SSH_PORT='${SSH_PORT}' ALLOW_MODE=cloudflare /usr/local/sbin/update-cloudflare-ufw.sh >/var/log/cloudflare-ufw.log 2>&1
CRON
  chmod 0644 /etc/cron.d/aiwatchdogs-cloudflare-ufw
else
  rm -f /etc/cron.d/aiwatchdogs-cloudflare-ufw
fi

echo "==> [7/7] Preparing ${APP_DIR} and external cert directory ${CERT_DIR} (UID/GID 1000:1000)"
mkdir -p "${APP_DIR}"
chown -R "${DEPLOY_USER}:${DEPLOY_USER}" "${APP_DIR}"
install -d -m 0700 -o 1000 -g 1000 "${CERT_DIR}"

echo ""
echo "VPS bootstrap complete (mode=${ALLOW_MODE})."
echo "Next steps (see ops/OPTION_B_RUNBOOK.md):"
echo "  1. Clone repo into ${APP_DIR} and create ${APP_DIR}/.env (chmod 0600)"
if [ "${ALLOW_MODE}" = "tunnel" ]; then
  echo "  2. Mode B2 (recommended): set CLOUDFLARE_TUNNEL_TOKEN and AIWATCHDOGS_TRUST_CLOUDFLARE=0 in ${APP_DIR}/.env"
  echo "  3. Restore or migrate SQLite DB into the Docker volume aiwatchdogs_data"
  echo "  4. Start stack: docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tunnel up -d"
else
  echo "  2. Mode B1: place Cloudflare 15-yr Origin CA cert/key in ${CERT_DIR}/{origin.pem,origin.key}"
  echo "     (chown 1000:1000, chmod 0644 origin.pem, chmod 0600 origin.key) — NEVER store keys inside ${APP_DIR}!"
  echo "  3. Add proxied DNS 'A' record ONLY (NO 'AAAA' record) pointing to this VPS IPv4"
  echo "  4. Restore or migrate SQLite DB into the Docker volume aiwatchdogs_data"
  echo "  5. Start stack: docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tls up -d"
fi
