#!/usr/bin/env bash
# linux_audit.sh — Linux host audit: world-writable files, SUID binaries,
# listening ports, user/permission audit, sysctl hardening checks.
#
# Usage:
#   ./linux_audit.sh [--scan-dirs "DIR1 DIR2"] [--output FILE] [--max-results N]
#
# Output is plain text in sections ("## SECTION: <name>") so the Python
# parser in src/toolkit_report.py can turn it into a summary report.
# Exit 0 always (findings are data, not errors); use the report for verdicts.
#
# Defaults scan /etc /usr/bin /home /tmp — a full-filesystem scan is
# available with: ./linux_audit.sh --scan-dirs "/"
set -u

SCAN_DIRS="/etc /usr/bin /home /tmp"
OUTPUT=""
MAX_RESULTS=200

while [ $# -gt 0 ]; do
  case "$1" in
    --scan-dirs)   SCAN_DIRS="$2"; shift 2 ;;
    --output)      OUTPUT="$2"; shift 2 ;;
    --max-results) MAX_RESULTS="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

out() { printf '%s\n' "$*"; }
section() { out "## SECTION: $1"; }

{
section "meta"
out "host=$(hostname)"
out "generated=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
out "scan_dirs=$SCAN_DIRS"

section "world_writable_files"
# Files any local user can modify: a classic privilege-escalation foothold.
# -xdev keeps the scan on one filesystem; errors (permission denied) are dropped.
count=0
for d in $SCAN_DIRS; do
  [ -d "$d" ] || continue
  while IFS= read -r f; do
    count=$((count + 1))
    out "$f"
    [ "$count" -ge "$MAX_RESULTS" ] && break 2
  done < <(find "$d" -xdev -type f -perm -0002 2>/dev/null)
done
out "count=$count"

section "suid_binaries"
count=0
for d in $SCAN_DIRS; do
  [ -d "$d" ] || continue
  while IFS= read -r f; do
    count=$((count + 1))
    out "$f"
    [ "$count" -ge "$MAX_RESULTS" ] && break 2
  done < <(find "$d" -xdev -type f -perm -4000 2>/dev/null)
done
out "count=$count"

section "listening_ports"
if command -v ss >/dev/null 2>&1; then
  ss -tlnp 2>/dev/null | tail -n +2 | sed 's/^ *//'
elif command -v netstat >/dev/null 2>&1; then
  netstat -tlnp 2>/dev/null | tail -n +3
else
  out "ERROR: neither ss nor netstat available"
fi

section "user_audit"
# UID 0 accounts other than root, accounts that can log in, sudo members.
out "uid0_accounts:"
while IFS=: read -r user _ uid _; do
  [ "$uid" = "0" ] && out "  $user"
done < /etc/passwd
out "login_shell_accounts:"
while IFS=: read -r user _ _ _ _ _ shell; do
  case "$shell" in */nologin|*/false) ;; *) out "  $user $shell" ;; esac
done < /etc/passwd
out "sudo_group_members:"
if getent group sudo >/dev/null 2>&1; then
  getent group sudo | cut -d: -f4 | tr ',' '\n' | grep -v '^$' | sed 's/^/  /' || true
else
  out "  (no sudo group)"
fi
out "total_accounts=$(wc -l < /etc/passwd)"

section "sysctl_checks"
# key=value with expected value; PASS/FAIL decided by the parser.
check_sysctl() {
  local key="$1" expected="$2"
  local actual
  actual=$(sysctl -n "$key" 2>/dev/null || echo "unavailable")
  if [ "$actual" = "$expected" ]; then
    out "$key=$actual expected=$expected PASS"
  else
    out "$key=$actual expected=$expected FAIL"
  fi
}
check_sysctl net.ipv4.ip_forward 0
check_sysctl net.ipv4.conf.all.accept_redirects 0
check_sysctl net.ipv4.conf.all.send_redirects 0
check_sysctl net.ipv4.conf.default.accept_redirects 0
check_sysctl net.ipv4.tcp_syncookies 1
check_sysctl kernel.randomize_va_space 2
check_sysctl fs.suid_dumpable 0
check_sysctl net.ipv4.conf.all.log_martians 1

section "summary"
out "audit_complete=true"
} | if [ -n "$OUTPUT" ]; then tee "$OUTPUT"; else cat; fi
