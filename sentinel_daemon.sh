#!/bin/bash

export LC_ALL=C

BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROC_MON="$BASE_DIR/proc_mon.sh"
LOG_DIR="$BASE_DIR/logs"
PID_FILE="$LOG_DIR/sentinel.pid"
DAEMON_LOG="$LOG_DIR/daemon.log"
CRON_TAG="# SENTINELS_EDR_JOB"
MAX_LOG_BYTES=5242880   # 5 MB

mkdir -p "$LOG_DIR"
[ -x "$PROC_MON" ] || chmod +x "$PROC_MON" 2>/dev/null

strip_ansi() {
    sed -r 's/\x1B\[[0-9;]*[mK]//g'
}

rotate_if_large() {
    local f="$1" sz
    [ -f "$f" ] || return 0
    sz=$(stat -c%s "$f" 2>/dev/null || wc -c < "$f" 2>/dev/null || echo 0)
    if [ "$sz" -gt "$MAX_LOG_BYTES" ]; then
        tail -n 2000 "$f" > "${f}.tmp" && mv "${f}.tmp" "$f"
    fi
}

run_loop() {
    local INTERVAL="${1:-5}"
    local ENFORCE_FLAG="$2"
    trap 'echo "[SENTINELS] Daemon stopped at $(date "+%Y-%m-%d %H:%M:%S")" >> "$DAEMON_LOG"; exit 0' SIGINT SIGTERM
    while true; do
        rotate_if_large "$DAEMON_LOG"
        "$PROC_MON" --quiet ${ENFORCE_FLAG:+"$ENFORCE_FLAG"} 2>&1 | strip_ansi >> "$DAEMON_LOG"
        sleep "$INTERVAL"
    done
}

start_daemon() {
    local INTERVAL="${1:-5}"
    local ENFORCE_FLAG=""
    [ "$2" = "--enforce" ] && ENFORCE_FLAG="--enforce"

    if ! [[ "$INTERVAL" =~ ^[0-9]+$ ]] || [ "$INTERVAL" -lt 2 ]; then
        echo "[ERROR] Interval must be an integer >= 2 seconds."
        exit 1
    fi

    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "[SENTINELS] Daemon is already running (PID: $(cat "$PID_FILE"))."
        exit 0
    fi

    nohup "$0" --run-loop "$INTERVAL" "$ENFORCE_FLAG" >/dev/null 2>&1 &
    echo $! > "$PID_FILE"
    echo "[SENTINELS] Daemon started (PID: $!, Interval: ${INTERVAL}s, Mode: ${ENFORCE_FLAG:-DRY-RUN})."
}

stop_daemon() {
    if [ ! -f "$PID_FILE" ]; then
        echo "[SENTINELS] Daemon is not running."
        exit 0
    fi
    local PID
    PID=$(cat "$PID_FILE")
    if kill -0 "$PID" 2>/dev/null; then
        kill -15 "$PID" 2>/dev/null
        rm -f "$PID_FILE"
        echo "[SENTINELS] Daemon stopped (PID: $PID)."
    else
        rm -f "$PID_FILE"
        echo "[SENTINELS] Cleaned up stale PID file."
    fi
}

status_daemon() {
    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "[SENTINELS] Background Daemon: RUNNING (PID: $(cat "$PID_FILE"))"
    else
        echo "[SENTINELS] Background Daemon: STOPPED"
    fi
    if command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -q "$CRON_TAG"; then
        echo "[SENTINELS] Cron Schedule    : INSTALLED"
    else
        echo "[SENTINELS] Cron Schedule    : NOT INSTALLED"
    fi
}

install_cron() {
    local ENFORCE_FLAG=""
    [ "$1" = "--enforce" ] && ENFORCE_FLAG="--enforce"
    command -v crontab >/dev/null 2>&1 || { echo "[ERROR] crontab not found."; exit 1; }
    local LINE="* * * * * $PROC_MON --quiet $ENFORCE_FLAG >> $DAEMON_LOG 2>&1 $CRON_TAG"
    (crontab -l 2>/dev/null | grep -v "$CRON_TAG"; echo "$LINE") | crontab -
    echo "[SENTINELS] Installed 60-second cron job (${ENFORCE_FLAG:-DRY-RUN})."
}

remove_cron() {
    command -v crontab >/dev/null 2>&1 || { echo "[ERROR] crontab not found."; exit 1; }
    (crontab -l 2>/dev/null | grep -v "$CRON_TAG") | crontab -
    echo "[SENTINELS] Removed SENTINELS cron job."
}

case "${1:-foreground}" in
    --run-loop)   run_loop "$2" "$3" ;;
    foreground)   run_loop "${SWEEP_INTERVAL:-5}" "$2" ;;
    start)        start_daemon "$2" "$3" ;;
    stop)         stop_daemon ;;
    status)       status_daemon ;;
    install-cron) install_cron "$2" ;;
    remove-cron)  remove_cron ;;
    *)
        echo "Usage: $0 {start [sec] [--enforce]|stop|status|install-cron [--enforce]|remove-cron}"
        exit 1
        ;;
esac