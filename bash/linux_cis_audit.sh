#!/usr/bin/env bash
# =============================================================================
# linux_cis_audit.sh — Read-only CIS-aligned Linux Security Posture Audit
# Scores key hardening controls (0-100%) without modifying the system.
# =============================================================================
set -Euo pipefail

PASS=0
TOTAL=0

check() {
  local name="$1" cond="$2"
  TOTAL=$((TOTAL + 1))
  if eval "$cond"; then
    printf '  [PASS] %s\n' "$name"
    PASS=$((PASS + 1))
  else
    printf '  [FAIL] %s\n' "$name"
  fi
}

echo "=== Linux CIS Security Baseline Audit ($(hostname) - $(date '+%F %T')) ==="

check "ASLR enabled (kernel.randomize_va_space=2)" '[[ "$(sysctl -n kernel.randomize_va_space 2>/dev/null || echo 0)" == "2" ]]'
check "TCP SYN cookies enabled" '[[ "$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo 0)" == "1" ]]'
check "ICMP redirects disabled" '[[ "$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null || echo 1)" == "0" ]]'
check "SSH PermitRootLogin disabled" 'grep -RiqE "^[[:space:]]*PermitRootLogin[[:space:]]+no" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null'
check "SSH PasswordAuthentication disabled" 'grep -RiqE "^[[:space:]]*PasswordAuthentication[[:space:]]+no" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null'
check "/etc/shadow permissions <= 640" '[[ "$(stat -c %a /etc/shadow 2>/dev/null || echo 777)" =~ ^(0|400|600|640)$ ]]'
check "Host firewall active (UFW or firewalld)" '(command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active") || (command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1)'
check "auditd service active" 'systemctl is-active --quiet auditd 2>/dev/null'

SCORE=$(( PASS * 100 / TOTAL ))
echo "=== Compliance Score: ${SCORE}% (${PASS}/${TOTAL} controls passed) ==="
(( SCORE >= 80 )) && exit 0 || exit 1
