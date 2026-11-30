#!/bin/bash

export LC_ALL=C

# Resolve project root dynamically from this script's location
BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
LOG_DIR="$BASE_DIR/logs"
LOG_STREAM="$LOG_DIR/live_stream.log"
CONF_FILE="$BASE_DIR/sentinels.conf"

# Defaults (can be overridden in sentinels.conf or env vars)
SWEEP_INTERVAL="${SWEEP_INTERVAL:-5}"
MAX_LOG_BYTES="${MAX_LOG_BYTES:-5242880}" # 5 MB

[ -f "$CONF_FILE" ] && source "$CONF_FILE"
mkdir -p "$LOG_DIR"

trap 'echo "[SENTINELS] Daemon stopped at $(date "+%Y-%m-%d %H:%M:%S")" >> "$LOG_STREAM"; exit 0' SIGINT SIGTERM

get_file_size() {
    stat -c%s "$1" 2>/dev/null || wc -c < "$1" 2>/dev/null || echo 0
}

while true; do
    if [ -f "$LOG_STREAM" ] && [ "$(get_file_size "$LOG_STREAM")" -gt "$MAX_LOG_BYTES" ]; then
        tail -n 5000 "$LOG_STREAM" > "${LOG_STREAM}.tmp" && mv "${LOG_STREAM}.tmp" "$LOG_STREAM"
    fi

    bash "$BASE_DIR/proc_mon.sh" >> "$LOG_STREAM" 2>&1
    sleep "$SWEEP_INTERVAL"
done
