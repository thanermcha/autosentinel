#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT_DIR"

echo "[standard] Starting AutoSentinel standard report session."
echo "[standard] Reports will be written to: $ROOT_DIR/logs"
echo "[standard] Press Ctrl+C in this terminal to finish and write the final report."

sudo python3 "$ROOT_DIR/AutoSentinel.py" \
  --hermes-agent moore@192.168.15.72 \
  --hermes-probe \
  --extra-subnets 10.0.0.0/24 \
  "$@"
