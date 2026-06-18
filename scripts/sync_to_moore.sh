#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MOORE_ROOT="${MOORE_ROOT:-/home/moore/laptop-63}"
TS="$(date +%F_%H%M%S)"
RUN_DIR="$MOORE_ROOT/_handoff_sync_$TS"
MEDIA_DIR="$RUN_DIR/media"
LOG_FILE="$RUN_DIR/sync.log"

AUTO_SRC="$SOURCE_ROOT"
MEM_SRC="${MEM_SRC:-/home/thaner/Projects/MemorySentinel}"
AUTO_DST="$MOORE_ROOT/AutoSentinel"
MEM_DST="$MOORE_ROOT/MemorySentinel"

GIT_NAME="${SYNC_GIT_NAME:-thaner}"
GIT_EMAIL="${SYNC_GIT_EMAIL:-thaner@localhost}"
COMMIT_CHANGES="${SYNC_GIT_COMMIT:-1}"

MEDIA_ROOTS=(
  "$HOME/Pictures"
  "$HOME/Videos"
  "$HOME/Music"
  "$HOME/Recordings"
  "$HOME/Screenshots"
  "$HOME/Desktop"
)

MEDIA_PATTERNS=(
  "*.png"
  "*.jpg"
  "*.jpeg"
  "*.webp"
  "*.gif"
  "*.bmp"
  "*.svg"
  "*.mp4"
  "*.mov"
  "*.mkv"
  "*.webm"
  "*.avi"
  "*.m4v"
  "*.mp3"
  "*.wav"
  "*.m4a"
  "*.aac"
  "*.flac"
  "*.ogg"
  "*.opus"
)

mkdir -p "$RUN_DIR" "$MEDIA_DIR" "$AUTO_DST" "$MEM_DST"

log() {
  printf '[sync] %s\n' "$1" | tee -a "$LOG_FILE"
}

sync_repo() {
  local src="$1"
  local dst="$2"
  shift 2

  mkdir -p "$dst"
  log "Syncing $(basename "$src") -> $dst"
  rsync -a --delete \
    --exclude '.git/' \
    --exclude '.venv/' \
    --exclude '__pycache__/' \
    --exclude '*.pyc' \
    --exclude '*.pyo' \
    --exclude '*.log' \
    --exclude '*.pcap' \
    --exclude '*.pcapng' \
    --exclude 'logs/' \
    --exclude 'history/' \
    --exclude '.memory-sentinel-state/' \
    "$src"/ "$dst"/

  if [ "$COMMIT_CHANGES" = "1" ] && git -C "$dst" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "$dst" config user.name "$GIT_NAME"
    git -C "$dst" config user.email "$GIT_EMAIL"
    if ! git -C "$dst" diff --quiet || ! git -C "$dst" diff --cached --quiet; then
      git -C "$dst" add -A
      git -C "$dst" commit -m "sync: handoff from Laptop-62 $TS" || true
    fi
  fi
}

sync_media_root() {
  local src="$1"
  local dst="$2"

  [ -d "$src" ] || return 0

  local name
  name="$(basename "$src")"
  mkdir -p "$dst/$name"
  log "Syncing media from $src -> $dst/$name"
  local rsync_filters=()
  local pattern
  for pattern in "${MEDIA_PATTERNS[@]}"; do
    rsync_filters+=(--include "$pattern")
  done
  rsync -a --prune-empty-dirs \
    --include '*/' \
    "${rsync_filters[@]}" \
    --exclude '*' \
    "$src"/ "$dst/$name"/
}

{
  log "Run dir: $RUN_DIR"
  log "Moore root: $MOORE_ROOT"
  log "AutoSentinel source: $AUTO_SRC"
  log "MemorySentinel source: $MEM_SRC"

  sync_repo "$AUTO_SRC" "$AUTO_DST"
  if [ -d "$MEM_SRC" ]; then
    sync_repo "$MEM_SRC" "$MEM_DST"
  else
    log "MemorySentinel source not found, skipping."
  fi

  log "Syncing media roots."
  for media_root in "${MEDIA_ROOTS[@]}"; do
    sync_media_root "$media_root" "$MEDIA_DIR"
  done

  cat > "$RUN_DIR/README.md" <<EOF
# Handoff Sync

Timestamp: $TS

Destination root: $MOORE_ROOT

Synced:
- AutoSentinel -> $AUTO_DST
- MemorySentinel -> $MEM_DST
- Media archive -> $MEDIA_DIR

Git trace:
- local only, no remote configured by this script
- commit subject pattern: sync: handoff from Laptop-62
EOF

  log "Done."
  log "Manifest: $RUN_DIR/README.md"
} | tee -a "$LOG_FILE"
