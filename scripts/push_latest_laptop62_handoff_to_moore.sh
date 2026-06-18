#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT="${SOURCE_ROOT:-$HOME/laptop-62}"
MOORE_HOST="${MOORE_HOST:-moore@192.168.15.72}"
MOORE_ROOT="${MOORE_ROOT:-~/laptop-62}"
SSH_CONTROL_DIR="${SSH_CONTROL_DIR:-$HOME/.ssh}"

mkdir -p "$SSH_CONTROL_DIR"

SSH_OPTS=(
  -o ControlMaster=auto
  -o ControlPersist=10m
  -o ControlPath="$SSH_CONTROL_DIR/moore-handoff-%r@%h:%p"
  -o ServerAliveInterval=30
  -o ServerAliveCountMax=3
  -o ConnectTimeout=20
)

RSYNC_SSH_CMD="ssh"
for opt in "${SSH_OPTS[@]}"; do
  RSYNC_SSH_CMD+=" $opt"
done

LATEST_HANDOFF="$(find "$SOURCE_ROOT" -maxdepth 1 -type d -name '_laptop62_handoff_*' | sort | tail -n 1)"

if [[ -z "${LATEST_HANDOFF:-}" ]]; then
  echo "[push] No handoff snapshot found under $SOURCE_ROOT" >&2
  exit 1
fi

echo "[push] Source snapshot: $LATEST_HANDOFF"
echo "[push] Moore destination: $MOORE_HOST:$MOORE_ROOT/"

ssh "${SSH_OPTS[@]}" "$MOORE_HOST" "mkdir -p '$MOORE_ROOT'"

rsync -a --delete -e "$RSYNC_SSH_CMD" \
  "$LATEST_HANDOFF" \
  "$MOORE_HOST:$MOORE_ROOT/"

echo "[push] Done."

