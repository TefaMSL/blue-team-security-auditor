#!/usr/bin/env bash
# =============================================================================
# linux_cis_audit.sh — Read-only CIS-aligned Linux Security Posture Audit
# Scores key hardening controls (0-100%) without modifying the system.
# =============================================================================
set -Euo pipefail

PASS=0
TOTAL=0

report() {
  local name="$1" ok="$2"
  TOTAL=$((TOTAL + 1))
  if [[ "$ok" == "1" ]]; then
    printf '  [PASS] %s\n' "$name"
    PASS=$((PASS + 1))
  else
    printf '  [FAIL] %s\n' "$name"
  fi
}

echo "=== Linux CIS Security Baseline Audit ($(hostname) - $(date '+%F %T')) ==="

if [[ "$(sysctl -n kernel.randomize_va_space 2>/dev/null || echo 0)" == "2" ]]; then
  report "ASLR enabled (kernel.randomize_va_space=2)" 1
else
  report "ASLR enabled (kernel.randomize_va_space=2)" 0
fi

if [[ "$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo 0)" == "1" ]]; then
  report "TCP SYN cookies enabled" 1
else
  report "TCP SYN cookies enabled" 0
fi

if [[ "$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null || echo 1)" == "0" ]]; then
  report "ICMP redirects disabled" 1
else
  report "ICMP redirects disabled" 0
fi

if grep -RiqE "^[[:space:]]*PermitRootLogin[[:space:]]+no" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
  report "SSH PermitRootLogin disabled" 1
else
  report "SSH PermitRootLogin disabled" 0
fi

if grep -RiqE "^[[:space:]]*PasswordAuthentication[[:space:]]+no" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
  report "SSH PasswordAuthentication disabled" 1
else
  report "SSH PasswordAuthentication disabled" 0
fi

if [[ "$(stat -c %a /etc/shadow 2>/dev/null || echo 777)" =~ ^(0|400|600|640)$ ]]; then
  report "/etc/shadow permissions <= 640" 1
else
  report "/etc/shadow permissions <= 640" 0
fi

if (command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active") || \
   (command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1); then
  report "Host firewall active (UFW or firewalld)" 1
else
  report "Host firewall active (UFW or firewalld)" 0
fi

if systemctl is-active --quiet auditd 2>/dev/null; then
  report "auditd service active" 1
else
  report "auditd service active" 0
fi

SCORE=$(( PASS * 100 / TOTAL ))
echo "=== Compliance Score: ${SCORE}% (${PASS}/${TOTAL} controls passed) ==="
if (( SCORE >= 80 )); then
  exit 0
else
  exit 1
fi
