#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="$ROOT_DIR/logs"
TS="$(date +%F_%H%M%S)"
RUN_DIR="$LOG_DIR/nightly_${TS}"
MONITOR_LOG="$RUN_DIR/monitor.log"
HERMES_LOG="$RUN_DIR/hermes.log"
FEATURE_LOG="$RUN_DIR/features.todo"
PID_FILE="$RUN_DIR/autosentinel.pid"

mkdir -p "$RUN_DIR"

cat > "$FEATURE_LOG" <<'EOF'
Feature loop for tomorrow:
1. Debian agent packaging and installer flow.
2. Ubuntu compatibility pass.
3. Windows 10/11 remote inventory adapter.
4. macOS 10.13+ adapter.
5. Unified reporting dashboard and export.
EOF

echo "[nightly] run_dir=$RUN_DIR"
echo "[nightly] feature backlog written to $FEATURE_LOG"

echo "[nightly] starting continuous AutoSentinel monitor..."
nohup sudo python3 "$ROOT_DIR/scripts/monitoramento_continuo_autosentinel.py" \
  --session-seconds 1800 \
  --pause-seconds 300 \
  > "$MONITOR_LOG" 2>&1 &

echo $! > "$PID_FILE"
echo "[nightly] monitor_pid=$(cat "$PID_FILE")"
echo "[nightly] monitor_log=$MONITOR_LOG"

echo
echo "[nightly] starting interactive Hermes remote probe..."
echo "[nightly] ssh may ask for passwords for each host."
echo

"$ROOT_DIR/scripts/hermes_remote_probe.sh" | tee "$HERMES_LOG"

echo
echo "[nightly] done."
echo "[nightly] monitor_log=$MONITOR_LOG"
echo "[nightly] hermes_log=$HERMES_LOG"
echo "[nightly] backlog=$FEATURE_LOG"
echo "[nightly] pid_file=$PID_FILE"
