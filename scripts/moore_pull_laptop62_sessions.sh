#!/usr/bin/env bash
set -euo pipefail

SOURCE_HOST="${SOURCE_HOST:-thaner@192.168.15.6}"
REMOTE_HOME="${REMOTE_HOME:-/home/thaner}"
MOORE_DEST="${MOORE_DEST:-$HOME/laptop-62}"
TS="$(date +%F_%H%M%S)"
RUN_DIR="$MOORE_DEST/_laptop62_handoff_$TS"
LOG_FILE="$RUN_DIR/pull.log"
SSH_CONTROL_DIR="${SSH_CONTROL_DIR:-$HOME/.ssh}"

mkdir -p "$RUN_DIR" "$SSH_CONTROL_DIR"

SSH_OPTS=(
  -o ControlMaster=auto
  -o ControlPersist=10m
  -o ControlPath="$SSH_CONTROL_DIR/moore-pull-%r@%h:%p"
  -o ServerAliveInterval=30
  -o ServerAliveCountMax=3
  -o ConnectTimeout=20
)

RSYNC_SSH_CMD="ssh"
for opt in "${SSH_OPTS[@]}"; do
  RSYNC_SSH_CMD+=" $opt"
done

log() {
  printf '[handoff] %s\n' "$1" | tee -a "$LOG_FILE"
}

copy_path() {
  local remote_path="$1"
  local local_path="$2"

  if ! ssh "${SSH_OPTS[@]}" "$SOURCE_HOST" "test -e '$REMOTE_HOME/$remote_path'"; then
    log "Skipping missing $remote_path"
    return 0
  fi

  log "Pulling $remote_path -> $local_path"
  mkdir -p "$local_path"
  rsync -a --delete -e "$RSYNC_SSH_CMD" \
    --exclude '.cache/' \
    --exclude '__pycache__/' \
    --exclude '*.pyc' \
    --exclude '*.pyo' \
    --exclude '*.log' \
    --exclude '*/Cache/' \
    --exclude '*/Code Cache/' \
    --exclude '*/GPUCache/' \
    --exclude '*/DawnGraphiteCache/' \
    --exclude '*/DawnWebGPUCache/' \
    --exclude '*/Session Storage/' \
    --exclude '*/Shared Dictionary/' \
    --exclude '*/Service Worker/' \
    --exclude '*/Crashpad/' \
    --exclude '*/Storage/' \
    --exclude 'logs/' \
    --exclude 'node_modules/' \
    --exclude 'dist/' \
    --exclude 'build/' \
    "$SOURCE_HOST:$REMOTE_HOME/$remote_path" \
    "$local_path"
}

{
  log "Current host: $(hostname -s 2>/dev/null || hostname)"
  log "Source host: $SOURCE_HOST"
  log "Remote home: $REMOTE_HOME"
  log "Moore destination: $MOORE_DEST"
  log "Run this on Moore to keep the snapshot on Moore. If run elsewhere, the output is written locally."

  mkdir -p "$MOORE_DEST"

  copy_path ".codex" "$RUN_DIR/home/thaner/.codex"
  copy_path ".bashrc" "$RUN_DIR/home/thaner/.bashrc"
  copy_path ".bash_logout" "$RUN_DIR/home/thaner/.bash_logout"
  copy_path ".profile" "$RUN_DIR/home/thaner/.profile"
  copy_path ".gitconfig" "$RUN_DIR/home/thaner/.gitconfig"
  copy_path ".npmrc" "$RUN_DIR/home/thaner/.npmrc"
  copy_path ".ssh" "$RUN_DIR/home/thaner/.ssh"
  copy_path ".gnupg" "$RUN_DIR/home/thaner/.gnupg"
  copy_path ".pki" "$RUN_DIR/home/thaner/.pki"
  copy_path ".config/rclone" "$RUN_DIR/home/thaner/.config/rclone"
  copy_path ".mcp-auth" "$RUN_DIR/home/thaner/.mcp-auth"
  copy_path ".docker" "$RUN_DIR/home/thaner/.docker"
  copy_path ".anydesk" "$RUN_DIR/home/thaner/.anydesk"
  copy_path ".cursor" "$RUN_DIR/home/thaner/.cursor"
  copy_path ".cursor-server" "$RUN_DIR/home/thaner/.cursor-server"
  copy_path ".config/Cursor" "$RUN_DIR/home/thaner/.config/Cursor"
  copy_path ".config/Code" "$RUN_DIR/home/thaner/.config/Code"
  copy_path ".config/Antigravity" "$RUN_DIR/home/thaner/.config/Antigravity"
  copy_path ".config/warp-terminal" "$RUN_DIR/home/thaner/.config/warp-terminal"
  copy_path ".local/state/warp-terminal" "$RUN_DIR/home/thaner/.local/state/warp-terminal"
  copy_path ".config/apptv" "$RUN_DIR/home/thaner/.config/apptv"
  copy_path ".local/share/waydroid" "$RUN_DIR/home/thaner/.local/share/waydroid"
  copy_path ".config/google-chrome" "$RUN_DIR/home/thaner/.config/google-chrome"
  copy_path ".mozilla/firefox" "$RUN_DIR/home/thaner/.mozilla/firefox"
  copy_path ".antigravity" "$RUN_DIR/home/thaner/.antigravity"
  copy_path ".gemini" "$RUN_DIR/home/thaner/.gemini"
  copy_path ".ollama" "$RUN_DIR/home/thaner/.ollama"
  copy_path ".openclaw" "$RUN_DIR/home/thaner/.openclaw"
  copy_path ".local/share/cursor-agent" "$RUN_DIR/home/thaner/.local/share/cursor-agent"
  copy_path ".vscode-server" "$RUN_DIR/home/thaner/.vscode-server"
  copy_path ".vscode/extensions/github.copilot-chat-0.37.9" "$RUN_DIR/home/thaner/.vscode/extensions/github.copilot-chat-0.37.9"
  copy_path "cursor" "$RUN_DIR/home/thaner/cursor"
  copy_path "cursor-cli-config" "$RUN_DIR/home/thaner/cursor-cli-config"
  copy_path "cursor-clio" "$RUN_DIR/home/thaner/cursor-clio"
  copy_path "cursor-new.sh" "$RUN_DIR/home/thaner/cursor-new.sh"
  copy_path "update-cursor.sh" "$RUN_DIR/home/thaner/update-cursor.sh"
  copy_path "Projects/AutoSentinel" "$RUN_DIR/home/thaner/Projects/AutoSentinel"
  copy_path "Projects/MemorySentinel" "$RUN_DIR/home/thaner/Projects/MemorySentinel"
  copy_path "apptv" "$RUN_DIR/home/thaner/apptv"
  copy_path "apptv-artifacts" "$RUN_DIR/home/thaner/apptv-artifacts"
  copy_path "Waydroid" "$RUN_DIR/home/thaner/Waydroid"

  cat > "$RUN_DIR/README.md" <<EOF
# Laptop-62 handoff snapshot

Timestamp: $TS
Source host: $SOURCE_HOST
Destination root: $MOORE_DEST

Copied trees:
- .codex
- .cursor
- .cursor-server
- .config/Cursor
- .config/Code
- .config/Antigravity
- .antigravity
- .gemini
- .ollama
- .openclaw
- .local/share/cursor-agent
- cursor
- cursor-cli-config
- cursor-clio
- cursor-new.sh
- update-cursor.sh
- Projects/AutoSentinel
- Projects/MemorySentinel

Git guidance:
- create a local repo on Moore only after review
- use local user.name/user.email
- do not configure remote until the tree is stable
EOF

  log "Snapshot ready: $RUN_DIR"
  log "README: $RUN_DIR/README.md"
} | tee -a "$LOG_FILE"
