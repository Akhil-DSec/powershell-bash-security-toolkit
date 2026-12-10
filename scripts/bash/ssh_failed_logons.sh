#!/usr/bin/env bash
# ssh_failed_logons.sh — summarise failed SSH logons from an auth.log-style file.
#
# Usage:
#   ./ssh_failed_logons.sh [--log FILE] [--top N] [--output FILE]
#
# Default log is /var/log/auth.log; if it is missing or unreadable the
# caller can point at data/sample_auth.log (synthetic lab data).
# Output is plain text in sections, parseable by src/toolkit_report.py.
set -u

LOG="/var/log/auth.log"
TOP=10
OUTPUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --log)    LOG="$2"; shift 2 ;;
    --top)    TOP="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ ! -r "$LOG" ]; then
  echo "ERROR: log file not readable: $LOG" >&2
  exit 2
fi

{
echo "## SECTION: meta"
echo "host=$(hostname)"
echo "generated=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "log=$LOG"

echo "## SECTION: failed_ssh_by_ip"
# "Failed password for <user> from <ip> port ..." — count per source IP.
grep -E 'Failed (password|publickey) for ' "$LOG" 2>/dev/null \
  | grep -oE 'from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
  | awk '{print $2}' | sort | uniq -c | sort -rn | head -n "$TOP" \
  | awk '{print $2" "$1}'

echo "## SECTION: failed_ssh_by_user"
grep -E 'Failed (password|publickey) for ' "$LOG" 2>/dev/null \
  | sed -E 's/.*Failed (password|publickey) for (invalid user )?([^ ]+) from.*/\3/' \
  | sort | uniq -c | sort -rn | head -n "$TOP" \
  | awk '{print $2" "$1}'

echo "## SECTION: summary"
total=$(grep -cE 'Failed (password|publickey) for ' "$LOG" 2>/dev/null || echo 0)
unique_ips=$(grep -E 'Failed (password|publickey) for ' "$LOG" 2>/dev/null \
  | grep -oE 'from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | awk '{print $2}' | sort -u | wc -l)
echo "total_failed=$total"
echo "unique_source_ips=$unique_ips"
} | if [ -n "$OUTPUT" ]; then tee "$OUTPUT"; else cat; fi
