#!/usr/bin/env bash
# Fort-Knox Debian 13 Hardening (AIO)
# Safe, idempotent, with backups. Run as root.

set -euo pipefail

# =======================
# Config (env overridable)
# =======================
ADMIN_USER="${ADMIN_USER:-admin}"
SSH_PORT="${SSH_PORT:-2222}"
ALLOW_HTTP="${ALLOW_HTTP:-0}"            # 1 to allow TCP/80
ALLOW_HTTPS="${ALLOW_HTTPS:-0}"          # 1 to allow TCP/443
ALLOW_SSH_CIDRS="${ALLOW_SSH_CIDRS:-}"   # e.g. "1.2.3.4/32,5.6.7.0/24" ; empty = any
ALLOW_SSH_PORT_22="${ALLOW_SSH_PORT_22:-0}" # keep TCP/22 allowed too (safety)
PUBKEY="${PUBKEY:-}"                     # paste your pubkey string
ENABLE_SSH_2FA="${ENABLE_SSH_2FA:-0}"    # 1 to enable TOTP for SSH

BACKUP_DIR="/root/fortknox-backups/$(date +%F-%H%M%S)"
mkdir -p "$BACKUP_DIR"

log() { printf "\n\033[1;32m[+] %s\033[0m\n" "$*"; }
warn(){ printf "\n\033[1;33m[!] %s\033[0m\n" "$*"; }
err() { printf "\n\033[1;31m[✗] %s\033[0m\n" "$*"; }

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    err "Run as root."
    exit 1
  fi
}
require_root

# Basic sanity
if ! command -v apt >/dev/null 2>&1; then
  err "This script targets Debian-like systems with apt."
  exit 1
fi

log "Updating packages"
export DEBIAN_FRONTEND=noninteractive
apt update
apt -y full-upgrade

log "Installing core tools"
apt -y install \
  openssh-server sudo vim curl gnupg lsb-release ca-certificates \
  nftables fail2ban aide apparmor apparmor-utils \
  unattended-upgrades apt-listchanges \
  rsyslog rsyslog-gnutls logwatch \
  lynis

# =======================
# Create admin user + sudo
# =======================
if ! id "$ADMIN_USER" >/dev/null 2>&1; then
  log "Creating admin user: $ADMIN_USER"
  adduser --disabled-password --gecos "" "$ADMIN_USER"
  usermod -aG sudo "$ADMIN_USER"
else
  log "Admin user already exists: $ADMIN_USER"
fi

# Add SSH key if provided
if [[ -n "$PUBKEY" ]]; then
  log "Installing SSH public key for $ADMIN_USER"
  USER_HOME="$(getent passwd "$ADMIN_USER" | cut -d: -f6)"
  install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$USER_HOME/.ssh"
  AUTH="$USER_HOME/.ssh/authorized_keys"
  touch "$AUTH"
  chown "$ADMIN_USER:$ADMIN_USER" "$AUTH"
  chmod 600 "$AUTH"
  if ! grep -qF "$PUBKEY" "$AUTH"; then
    echo "$PUBKEY" >> "$AUTH"
  fi
fi

# =======================
# Unattended upgrades
# =======================
log "Configuring unattended-upgrades"
# Enable unattended-upgrades noninteractively
dpkg-reconfigure -f noninteractive unattended-upgrades
# Ensure periodic
cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF

# =======================
# journald persistent logs
# =======================
log "Enabling persistent journald"
mkdir -p /var/log/journal
if [[ -f /etc/systemd/journald.conf ]]; then
  cp -a /etc/systemd/journald.conf "$BACKUP_DIR"/journald.conf.bak
  sed -i 's/^#\?Storage=.*/Storage=persistent/g' /etc/systemd/journald.conf
fi
systemctl restart systemd-journald

# =======================
# SSH hardening
# =======================
log "Hardening SSH"
SSHD_CFG="/etc/ssh/sshd_config"
cp -a "$SSHD_CFG" "$BACKUP_DIR/sshd_config.bak"

# ensure config lines (append or replace)
ensure_sshd_opt () {
  local key="$1" val="$2"
  if grep -qiE "^\s*#?\s*${key}\b" "$SSHD_CFG"; then
    sed -i -E "s@^\s*#?\s*(${key})\b.*@\1 ${val}@i" "$SSHD_CFG"
  else
    echo "${key} ${val}" >> "$SSHD_CFG"
  fi
}

ensure_sshd_opt Port "$SSH_PORT"
ensure_sshd_opt PermitRootLogin "no"
ensure_sshd_opt PasswordAuthentication "no"
ensure_sshd_opt ChallengeResponseAuthentication "no"
ensure_sshd_opt PubkeyAuthentication "yes"
ensure_sshd_opt AuthorizedKeysFile ".ssh/authorized_keys"
ensure_sshd_opt X11Forwarding "no"
ensure_sshd_opt AllowTcpForwarding "no"
ensure_sshd_opt LoginGraceTime "30"
ensure_sshd_opt ClientAliveInterval "300"
ensure_sshd_opt ClientAliveCountMax "2"
ensure_sshd_opt MaxAuthTries "3"
# If enabling 2FA, we'll adjust below

if [[ "$ENABLE_SSH_2FA" == "1" ]]; then
  log "Enabling SSH TOTP (Google Authenticator)"
  apt -y install libpam-google-authenticator
  PAM_SSHD="/etc/pam.d/sshd"
  cp -a "$PAM_SSHD" "$BACKUP_DIR/sshd.pam.bak"
  if ! grep -q 'pam_google_authenticator.so' "$PAM_SSHD"; then
    echo "auth required pam_google_authenticator.so nullok" >> "$PAM_SSHD"
  fi
  ensure_sshd_opt AuthenticationMethods "publickey,keyboard-interactive"
  warn "Run 'google-authenticator' as user '$ADMIN_USER' to enroll a TOTP secret and scan the QR."
fi

# Validate sshd config before reload
if ! sshd -t; then
  err "sshd config test failed; restoring backup"
  cp -a "$BACKUP_DIR/sshd_config.bak" "$SSHD_CFG"
  exit 1
fi
systemctl reload ssh || systemctl restart ssh

# =======================
# nftables (deny-by-default)
# =======================
log "Configuring nftables firewall (deny-by-default)"
NFT_CONF="/etc/nftables.conf"
[[ -f "$NFT_CONF" ]] && cp -a "$NFT_CONF" "$BACKUP_DIR/nftables.conf.bak"

# Build SSH allow rules
SSH_ALLOW_RULES=""
if [[ -n "$ALLOW_SSH_CIDRS" ]]; then
  # Convert commas to spaces
  IFS=',' read -ra CIDRS <<< "$ALLOW_SSH_CIDRS"
  for c in "${CIDRS[@]}"; do
    SSH_ALLOW_RULES+="  ip saddr ${c} tcp dport ${SSH_PORT} ct state new accept\n"
    SSH_ALLOW_RULES+="  ip6 saddr ${c} tcp dport ${SSH_PORT} ct state new accept\n"
  done
else
  SSH_ALLOW_RULES+="  tcp dport ${SSH_PORT} ct state new accept\n"
fi
if [[ "$ALLOW_SSH_PORT_22" == "1" ]]; then
  if [[ -n "$ALLOW_SSH_CIDRS" ]]; then
    IFS=',' read -ra CIDRS <<< "$ALLOW_SSH_CIDRS"
    for c in "${CIDRS[@]}"; do
      SSH_ALLOW_RULES+="  ip saddr ${c} tcp dport 22 ct state new accept\n"
      SSH_ALLOW_RULES+="  ip6 saddr ${c} tcp dport 22 ct state new accept\n"
    done
  else
    SSH_ALLOW_RULES+="  tcp dport 22 ct state new accept\n"
  fi
fi

HTTP_RULE=""
HTTPS_RULE=""
[[ "$ALLOW_HTTP"  == "1" ]] && HTTP_RULE="  tcp dport 80  ct state new accept"
[[ "$ALLOW_HTTPS" == "1" ]] && HTTPS_RULE="  tcp dport 443 ct state new accept"

cat > "$NFT_CONF" <<EOF
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
  set allowed_icmp_v4_types {
    type icmp_type; elements = { echo-request, time-exceeded, destination-unreachable }
  }

  chain input {
    type filter hook input priority 0;
    policy drop;

    iif lo accept
    ct state established,related accept

    # ICMP with simple rate limit
    ip protocol icmp icmp type @allowed_icmp_v4_types limit rate 10/second accept
    ip6 nexthdr icmpv6 limit rate 10/second accept

${SSH_ALLOW_RULES%\\n}
${HTTP_RULE}
${HTTPS_RULE}

    # Optional log (comment out if too noisy)
    # counter log prefix "nftables-drop: " flags all drop
    drop
  }

  chain forward {
    type filter hook forward priority 0;
    policy drop;
  }

  chain output {
    type filter hook output priority 0;
    policy accept;
  }
}
EOF

# Load & enable firewall
nft -f "$NFT_CONF"
systemctl enable --now nftables

# =======================
# fail2ban
# =======================
log "Configuring fail2ban"
mkdir -p /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/ssh.local <<EOF
[sshd]
enabled = true
port = ${SSH_PORT}
filter = sshd
logpath = /var/log/auth.log
backend = systemd
maxretry = 5
bantime = 3600
findtime = 600
EOF
systemctl enable --now fail2ban

# =======================
# AppArmor
# =======================
log "Ensuring AppArmor is enabled"
systemctl enable --now apparmor || true
aa-status || true

# =======================
# AIDE baseline
# =======================
log "Initializing AIDE baseline (can take a minute)"
aideinit || true
if [[ -f /var/lib/aide/aide.db.new ]]; then
  cp -a /var/lib/aide/aide.db.new /var/lib/aide/aide.db
fi
# Daily cron (Debian usually installs one; ensure timer)
if [[ -x /usr/sbin/anacron ]]; then
  : # leave default cron/anacron
fi

# =======================
# sysctl hardening
# =======================
log "Applying kernel/network sysctl hardening"
SYSCTL_H="/etc/sysctl.d/99-fortknox.conf"
cp -a /etc/sysctl.conf "$BACKUP_DIR/sysctl.conf.bak" || true
cat > "$SYSCTL_H" <<'EOF'
# Fort-Knox minimal hardening
net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_timestamps = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.log_martians = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
sysctl --system

# =======================
# Basic audit tools
# =======================
log "Running Lynis quick audit (non-blocking)"
lynis audit system --quick || true

# =======================
# Recap & status
# =======================
log "Status summary"
echo "Admin user: $ADMIN_USER"
echo "SSH port:   $SSH_PORT  (port 22 also allowed: $ALLOW_SSH_PORT_22)"
echo "SSH CIDRs:  ${ALLOW_SSH_CIDRS:-<any>}"
echo "HTTP/HTTPS: 80=${ALLOW_HTTP}  443=${ALLOW_HTTPS}"
echo
echo "Open/listening services:"
ss -tulpen || true
echo
echo "fail2ban status:"
systemctl --no-pager status fail2ban | sed -n '1,20p' || true
echo
echo "nftables ruleset:"
nft list ruleset || true
echo
warn "If you changed SSH settings, keep this session open and test a NEW connection before logging out."
warn "For SSH TOTP, run 'sudo -u $ADMIN_USER -H google-authenticator' to enroll."
log "Done."
