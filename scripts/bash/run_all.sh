#!/usr/bin/env bash
# run_all.sh — run every Linux audit script and build the summary report.
#
# Usage:
#   ./run_all.sh [--out-dir DIR] [--auth-log FILE]
#
# Writes raw outputs to <out-dir>/ and, when Python is available, a
# parsed JSON summary via src/toolkit_report.py. Uses the real
# /var/log/auth.log when readable, otherwise the synthetic sample log
# in data/sample_auth.log (and says so in the report).
set -u
cd "$(dirname "$0")/../.."

OUT_DIR="reports"
AUTH_LOG=""

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir)  OUT_DIR="$2"; shift 2 ;;
    --auth-log) AUTH_LOG="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$OUT_DIR"

if [ -z "$AUTH_LOG" ]; then
  if [ -r /var/log/auth.log ]; then
    AUTH_LOG="/var/log/auth.log"
  else
    AUTH_LOG="data/sample_auth.log"
    echo "NOTE: /var/log/auth.log not readable; using synthetic sample data/sample_auth.log"
  fi
fi

echo "== linux_audit =="
bash ./scripts/bash/linux_audit.sh --output "$OUT_DIR/linux_audit.txt"

echo "== ssh_failed_logons ($AUTH_LOG) =="
bash ./scripts/bash/ssh_failed_logons.sh --log "$AUTH_LOG" --output "$OUT_DIR/ssh_failed_logons.txt"

if [ -x .venv/bin/python ] || command -v python3 >/dev/null 2>&1; then
  PY="${PY:-$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)}"
  echo "== summary report =="
  "$PY" -m src.toolkit_report \
    --audit "$OUT_DIR/linux_audit.txt" \
    --ssh "$OUT_DIR/ssh_failed_logons.txt" \
    --out "$OUT_DIR/summary.json"
  echo "Report: $OUT_DIR/summary.json"
else
  echo "Python not available; skipping summary report."
fi

echo "Done. Raw outputs in $OUT_DIR/"
