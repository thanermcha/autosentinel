#!/usr/bin/env bash
set -u

REMOTE_DIR="${1:?remote dir required}"
REMOTE_LOG="${2:?remote log required}"
SSH_CONTROL_DIR="${3:?ssh control dir required}"
INTERVAL_SECONDS="${4:?interval required}"
shift 4

TARGETS=("$@")
mkdir -p "$REMOTE_DIR"

safe_name() {
  printf "%s" "$1" | tr "@:./" "____"
}

control_path_for() {
  printf "%s/%s.sock" "$SSH_CONTROL_DIR" "$(safe_name "$1")"
}

probe_target() {
  local target="$1"
  local cycle_ts="$2"
  local control_path
  local out_file

  control_path="$(control_path_for "$target")"
  out_file="$REMOTE_DIR/${cycle_ts}_$(safe_name "$target").log"

  {
    echo "### $target"
    echo "time=$(date -Is)"
    ssh \
      -o ControlPath="$control_path" \
      -o ControlMaster=no \
      -o BatchMode=yes \
      -o PasswordAuthentication=no \
      -o ConnectTimeout=10 \
      "$target" '
        echo "[remote_time] $(date -Is 2>/dev/null || date)"
        echo "[hostname] $(hostname 2>/dev/null || uname -n)"
        uname -a 2>/dev/null || true
        uptime 2>/dev/null || true
        if command -v systemctl >/dev/null 2>&1; then
          echo "[services]"
          systemctl is-active ssh docker fail2ban 2>/dev/null || true
        fi
        echo "[listening_ports]"
        ss -tlnp 2>/dev/null | head -30 || netstat -tlnp 2>/dev/null | head -30 || true
        echo "[top_processes]"
        ps -eo pid,ppid,comm,%cpu,%mem,args --sort=-%cpu 2>/dev/null | head -20 || true
      '
  } > "$out_file" 2>&1

  {
    cat "$out_file"
    echo
  } >> "$REMOTE_LOG"
}

while true; do
  cycle_ts="$(date +%F_%H%M%S)"
  {
    echo "### remote probe cycle $cycle_ts"
    echo "time=$(date -Is)"
  } >> "$REMOTE_LOG"

  for target in "${TARGETS[@]}"; do
    probe_target "$target" "$cycle_ts" || {
      echo "[$(date -Is)] probe failed for $target" >> "$REMOTE_LOG"
    }
  done

  sleep "$INTERVAL_SECONDS"
done
