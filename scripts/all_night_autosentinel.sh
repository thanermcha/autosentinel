#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="$ROOT_DIR/logs"
TS="$(date +%F_%H%M%S)"
RUN_DIR="$LOG_DIR/all_night_${TS}"
REMOTE_DIR="$RUN_DIR/remote"
SSH_CONTROL_DIR="/tmp/autosentinel-ssh-${TS}"

SESSION_SECONDS="${SESSION_SECONDS:-1800}"
PAUSE_SECONDS="${PAUSE_SECONDS:-300}"
REMOTE_PROBE_SECONDS="${REMOTE_PROBE_SECONDS:-1800}"

MONITOR_LOG="$RUN_DIR/monitor.log"
REMOTE_LOG="$RUN_DIR/remote_probe.log"
STATUS_LOG="$RUN_DIR/status.log"
PID_FILE="$RUN_DIR/pids.env"
FEATURE_LOG="$RUN_DIR/features.todo"

REMOTE_HOSTS=(
  "moore@192.168.15.72"
  "maia@192.168.15.25"
)

ACTIVE_HOSTS=()

mkdir -p "$RUN_DIR" "$REMOTE_DIR" "$SSH_CONTROL_DIR"
chmod 700 "$SSH_CONTROL_DIR"

cat > "$FEATURE_LOG" <<'EOF'
Feature queue for next session:
1. Debian native package and service unit.
2. Ubuntu compatibility pass.
3. Windows remote inventory adapter.
4. macOS remote inventory adapter.
5. Unified reporting/dashboard.
EOF

safe_name() {
  printf "%s" "$1" | tr "@:./" "____"
}

control_path_for() {
  printf "%s/%s.sock" "$SSH_CONTROL_DIR" "$(safe_name "$1")"
}

log_status() {
  printf "[%s] %s\n" "$(date -Is)" "$*" | tee -a "$STATUS_LOG"
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[fatal] command not found: $1" >&2
    exit 1
  fi
}

open_ssh_master() {
  local target="$1"
  local control_path
  control_path="$(control_path_for "$target")"

  echo
  echo "[all-night] SSH password step for $target"
  echo "[all-night] Type the SSH password only if ssh asks for it. It should not be printed."

  ssh \
    -M \
    -S "$control_path" \
    -fN \
    -o ControlPersist=12h \
    -o ServerAliveInterval=60 \
    -o ServerAliveCountMax=3 \
    -o ConnectTimeout=15 \
    -o StrictHostKeyChecking=accept-new \
    "$target"

  ssh -S "$control_path" -O check "$target" >/dev/null
}

start_monitor() {
  nohup sudo -n python3 "$ROOT_DIR/scripts/monitoramento_continuo_autosentinel.py" \
    --session-seconds "$SESSION_SECONDS" \
    --pause-seconds "$PAUSE_SECONDS" \
    --extra-subnets 10.0.0.0/24 \
    > "$MONITOR_LOG" 2>&1 &
  echo "$!"
}

start_remote_loop() {
  nohup "$ROOT_DIR/scripts/remote_probe_loop.sh" \
    "$REMOTE_DIR" \
    "$REMOTE_LOG" \
    "$SSH_CONTROL_DIR" \
    "$REMOTE_PROBE_SECONDS" \
    "${ACTIVE_HOSTS[@]}" \
    >> "$STATUS_LOG" 2>&1 &
  echo "$!"
}

require_command sudo
require_command ssh
require_command python3

echo "[all-night] run_dir=$RUN_DIR"
echo "[all-night] sudo password step"
sudo -v

for target in "${REMOTE_HOSTS[@]}"; do
  log_status "Opening SSH master for $target."
  if open_ssh_master "$target"; then
    ACTIVE_HOSTS+=("$target")
    log_status "SSH master ready for $target."
  else
    log_status "SSH master failed for $target."
  fi
done

log_status "Starting continuous AutoSentinel monitor."
MONITOR_PID="$(start_monitor)"

REMOTE_PID=""
if [ "${#ACTIVE_HOSTS[@]}" -gt 0 ]; then
  log_status "Starting remote probe loop for: ${ACTIVE_HOSTS[*]}"
  REMOTE_PID="$(start_remote_loop)"
else
  log_status "No active SSH hosts; remote probe loop skipped."
fi

{
  echo "RUN_DIR=$RUN_DIR"
  echo "MONITOR_PID=$MONITOR_PID"
  echo "REMOTE_PID=$REMOTE_PID"
  echo "SSH_CONTROL_DIR=$SSH_CONTROL_DIR"
  echo "MONITOR_LOG=$MONITOR_LOG"
  echo "REMOTE_LOG=$REMOTE_LOG"
} > "$PID_FILE"

log_status "Launcher finished. Detached jobs are running."

sleep 2
if ! kill -0 "$MONITOR_PID" >/dev/null 2>&1; then
  log_status "WARNING: monitor process is not running after launch. Check $MONITOR_LOG"
fi
if [ -n "$REMOTE_PID" ] && ! kill -0 "$REMOTE_PID" >/dev/null 2>&1; then
  log_status "WARNING: remote probe process is not running after launch. Check $REMOTE_LOG"
fi

echo
echo "[all-night] monitor_pid=$MONITOR_PID"
echo "[all-night] remote_pid=${REMOTE_PID:-none}"
echo "[all-night] monitor_log=$MONITOR_LOG"
echo "[all-night] remote_log=$REMOTE_LOG"
echo "[all-night] status_log=$STATUS_LOG"
echo "[all-night] pids=$PID_FILE"
echo
echo "[all-night] You can close this terminal after checking the PIDs below:"
echo "ps -p $MONITOR_PID${REMOTE_PID:+,$REMOTE_PID} -o pid,etime,%cpu,%mem,cmd"
