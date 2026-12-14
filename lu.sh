#!/usr/bin/env bash
# =====================================================================
#  lu.sh —— 个人节点一键菜单脚本（Debian 12 / root 运行）
#
#  功能：swap、系统更新、新用户与 SSH 加固、防火墙、fail2ban、BBR、
#        VLESS Reality、Hysteria2、套 Cloudflare 的 VLESS XHTTP、
#        CF WARP 出站切换、节点链接（含 IPv6）、改端口、状态检查、
#        收紧 SSH、卸载。
#
#  运行方式（先 sudo -i 切到 root）：
#    bash <(curl -fsSL 你的脚本地址)
#  装过一次后，直接输入 lu 打开菜单；lu links 看链接；lu status 看状态。
#
#  设计原则：出错立即停止该项操作；不上报任何数据；
#            快捷命令 lu 只运行本机保存的副本，不会自动联网更新。
# =====================================================================

# 改成你自己 GitHub 仓库里这个文件的 Raw 地址（用于“更新本脚本”）
SCRIPT_URL="https://raw.githubusercontent.com/LLQ148/vps/main/lu.sh"
VERSION="1.0.5"

LU_DIR=/etc/lu
STATE=$LU_DIR/state
LINKS_FILE=/root/lu-links.txt
XRAY_BIN=/usr/local/bin/xray
SSHD_CONF=/etc/ssh/sshd_config
HY2_DIR=/etc/hysteria
CF_PORTS="2053 2083 2087 2096 8443"

# ---------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------
c_red=$'\033[1;31m'; c_grn=$'\033[1;32m'; c_yel=$'\033[1;33m'
c_cyn=$'\033[1;36m'; c_off=$'\033[0m'
say()  { printf '\n%s== %s%s\n' "$c_grn" "$*" "$c_off"; }
info() { printf '%s\n' "$*"; }
warn() { printf '%s!! %s%s\n' "$c_yel" "$*" "$c_off"; }
err()  { printf '%sXX %s%s\n' "$c_red" "$*" "$c_off" >&2; }
die()  { err "$*"; exit 1; }
ok()   { printf '  %s[正常]%s %s\n' "$c_grn" "$c_off" "$*"; }
bad()  { printf '  %s[问题]%s %s\n' "$c_red" "$c_off" "$*"; }

pause() { echo; read -r -p "按回车返回菜单……" _ || true; }

# ask "提示" "默认值" → 输出用户输入（空则默认值）
ask() {
  local prompt="$1" def="${2:-}" ans
  if [ -n "$def" ]; then
    read -r -p "$prompt [默认 $def]: " ans
  else
    read -r -p "$prompt: " ans
  fi
  printf '%s' "${ans:-$def}"
}

# confirm "提示" → 只有输入 yes 才返回成功
confirm_yes() {
  local ans
  read -r -p "$1 输入 yes 继续，其他任意键取消：" ans
  [ "$ans" = "yes" ]
}

# ---------------------------------------------------------------------
# 状态文件（key=value，权限 600）
# ---------------------------------------------------------------------
state_get() {
  [ -f "$STATE" ] || return 0
  grep -m1 "^$1=" "$STATE" 2>/dev/null | cut -d= -f2- || true
}

state_set() {
  mkdir -p "$LU_DIR"
  touch "$STATE"
  chmod 600 "$STATE"
  local tmp
  tmp=$(mktemp)
  grep -v "^$1=" "$STATE" > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  cat "$tmp" > "$STATE"
  rm -f "$tmp"
}

state_del() {
  [ -f "$STATE" ] || return 0
  local tmp
  tmp=$(mktemp)
  grep -v "^$1=" "$STATE" > "$tmp" || true
  cat "$tmp" > "$STATE"
  rm -f "$tmp"
}

# ---------------------------------------------------------------------
# 基础检查与工具
# ---------------------------------------------------------------------
need_root() {
  [ "$(id -u)" -eq 0 ] || die "请先切换到 root（sudo -i）再运行。"
}

check_os() {
  [ -f /etc/debian_version ] || die "只支持 Debian / Ubuntu 系统。"
  if ! grep -q 'VERSION_ID="12"' /etc/os-release 2>/dev/null; then
    warn "本脚本按 Debian 12 编写和测试，其他版本可能有差异。"
  fi
}

nogroup() { id -gn nobody 2>/dev/null || echo nogroup; }

valid_port() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# port_in_use tcp|udp 端口
port_in_use() {
  local flag=-ltn
  [ "$1" = "udp" ] && flag=-lun
  ss "$flag" 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$2\$"
}

rand_hex() { openssl rand -hex "$1"; }

ufw_on() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; }
fw_allow()  { if ufw_on; then ufw allow "$1" >/dev/null; info "防火墙已放行 $1"; fi; }
fw_delete() { if ufw_on; then ufw delete allow "$1" >/dev/null 2>&1 || true; fi; }

ipv4_addr() {
  local ip
  ip=$(curl -4 -s --max-time 6 https://api.ipify.org 2>/dev/null || true)
  [ -n "$ip" ] \vert{}\vert{} ip=$(curl -4 -s --max-time 6 https://ip.sb 2>/dev/null || true)
  [ -n "$ip" ] \vert{}\vert{} ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  printf '%s' "$ip"
}

ipv6_addr() {
  # 只取公网 IPv6（2 或 3 开头，scope global，非临时地址）；没有就输出空，不算出错
  { ip -6 addr show scope global 2>/dev/null || true; } \
    | awk '/inet6/ && !/temporary/ && !/deprecated/ { split($2, a, "/"); if (!found && a[1] ~ /^[23]/) { print a[1]; found = 1 } }'
}

# 把 IPv6 地址加上方括号，IPv4 和域名原样返回
host_fmt() {
  case "$1" in *:*) printf '[%s]' "$1" ;; *) printf '%s' "$1" ;; esac
}

reboot_hint() {
  if [ -f /var/run/reboot-required ]; then
    warn "系统更新了内核，等全部装完后建议执行 reboot 重启一次。"
  fi
}

# ---------------------------------------------------------------------
# swap / 系统更新 / BBR
# ---------------------------------------------------------------------
setup_swap() {
  say "检查 swap"
  if swapon --show --noheadings 2>/dev/null | grep -q .; then
    info "已有 swap，跳过：$(swapon --show --noheadings | awk '{print $1, $3}' | tr '\n' ' ')"
    return 0
  fi
  local size_mb=1024
  info "创建 ${size_mb}MB 的 /swapfile（防止小内存机器装软件时被撑爆）"
  if ! fallocate -l "${size_mb}M" /swapfile 2>/dev/null; then
    dd if=/dev/zero of=/swapfile bs=1M count="$size_mb" status=none
  fi
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  info "swap 已启用。"
}

sys_update() {
  say "更新系统并安装依赖（单核机器可能要几分钟，CPU 跑满属正常，请耐心等）"
  export DEBIAN_FRONTEND=noninteractive
  dpkg --configure -a
  apt-get update
  apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade
  apt-get -y install curl openssl ca-certificates ufw fail2ban python3-systemd nano unzip
  reboot_hint
}

enable_bbr() {
  say "开启 BBR"
  modprobe tcp_bbr 2>/dev/null || true
  cat > /etc/sysctl.d/99-lu-bbr.conf <<EOF
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
  sysctl --system >/dev/null 2>&1 || true
  local cc
  cc=$(cat /proc/sys/net/ipv4/tcp_congestion_control)
  if [ "$cc" = "bbr" ]; then info "BBR 已生效。"; else warn "当前仍是 $cc，内核可能不支持 BBR。"; fi
}

# ---------------------------------------------------------------------
# SSH 加固
# ---------------------------------------------------------------------
sshd_del_key() {
  local tmp
  tmp=$(mktemp)
  awk -v k="$1" '
    { line = tolower($0) }
    line ~ /^[ \t]*match[ \t]/ { m = 1 }
    !m && line ~ ("^[ \t]*#?[ \t]*" tolower(k) "[ \t]") { next }
    { print }
  ' "$SSHD_CONF" > "$tmp"
  cat "$tmp" > "$SSHD_CONF"
  rm -f "$tmp"
}

sshd_set() {
  sshd_del_key "$1"
  sed -i "1i $1 $2" "$SSHD_CONF"
}

sshd_ports() {
  sshd_del_key Port
  local p
  for p in "$@"; do sed -i "1i Port ${p}" "$SSHD_CONF"; done
}

sshd_apply() {
  if ! sshd -t; then
    cp -f "${SSHD_CONF}.lu.bak" "$SSHD_CONF"
    die "SSH 配置检查失败，已恢复原配置，没有做任何改动。"
  fi
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket
  fi
  systemctl restart ssh 2>/dev/null || systemctl restart sshd
}

write_fail2ban() {
  local ports="$1"
  mkdir -p /etc/fail2ban/jail.d
  cat > /etc/fail2ban/jail.d/lu-sshd.local <<EOF
[sshd]
enabled  = true
backend  = systemd
port     = $ports
maxretry = 5
findtime = 10m
bantime  = 1h
EOF
  systemctl enable fail2ban >/dev/null 2>&1 || true
  systemctl restart fail2ban || warn "fail2ban 没起来，不影响使用，稍后可用 systemctl status fail2ban 查看。"
}

valid_pubkey() {
  printf '%s' "$1" \vert{} grep -Eq '^(ssh-ed25519\vert{}ssh-rsa\vert{}ecdsa-sha2-nistp(256\vert{}384\vert{}521)\vert{}sk-ssh-ed25519@openssh\.com\vert{}sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]+( .*)?$'
}

ssh_base() {
  say "创建普通用户 + SSH 加固 + 防火墙"
  command -v ufw >/dev/null 2>&1 || apt-get -y install ufw
  command -v fail2ban-client >/dev/null 2>&1 || apt-get -y install fail2ban python3-systemd

  local user port home key
  local def
  def=$(state_get SSH_USER); [ -n "$def" ] || def="lulongqiang"
  user=$(ask "新用户名" "$def")
  printf '%s' "$user" \vert{} grep -Eq '^[a-z_][a-z0-9_-]{0,31}$' || die "用户名只能用小写字母、数字、下划线和连字符。"

  if id "$user" >/dev/null 2>&1; then
    info "用户 $user 已存在，继续使用。"
  else
    adduser --disabled-password --gecos "" "$user" >/dev/null
    info "已创建用户 $user"
  fi
  usermod -aG sudo "$user"

  if passwd -S "$user" 2>/dev/null | awk '{print $2}' \vert{} grep -q '^P$'; then
    info "$user 已设置过密码（sudo 时要用）。"
  else
    info "给 $user 设置一个复杂密码（sudo 时要用，至少 10 位，输入时屏幕不显示）："
    until passwd "$user"; do warn "没设置成功，再来一次。"; done
  fi

  home=$(getent passwd "$user" | cut -d: -f6)
  mkdir -p "$home/.ssh"
  touch "$home/.ssh/authorized_keys"
  if [ -s "$home/.ssh/authorized_keys" ]; then
    info "$user 已有 $(grep -c . "$home/.ssh/authorized_keys") 把公钥。"
    key=$(ask "再添加一把公钥就粘贴进来，不添加直接回车" "")
  else
    info "在你电脑的 PowerShell 运行：type \$env:USERPROFILE\\.ssh\\id_ed25519.pub"
    info "把整行（以 ssh-ed25519 开头）粘贴到这里："
    key=$(ask "公钥" "")
    [ -n "$key" ] || die "没有公钥就无法安全登录，已停止。"
  fi
  if [ -n "$key" ]; then
