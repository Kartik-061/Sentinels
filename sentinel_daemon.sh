#!/bin/bash
BASE_DIR="$HOME/programming/projects/sentinels"
LOG_STREAM="$BASE_DIR/logs/live_stream.log"
mkdir -p "$BASE_DIR/logs"

while true; do
    [ -f "$LOG_STREAM" ] && [ "$(stat -c%s "$LOG_STREAM")" -gt 5242880 ] && \
        tail -n 5000 "$LOG_STREAM" > "${LOG_STREAM}.tmp" && mv "${LOG_STREAM}.tmp" "$LOG_STREAM"
    "$BASE_DIR/proc_mon.sh" >> "$LOG_STREAM" 2>&1
    sleep 5
done
