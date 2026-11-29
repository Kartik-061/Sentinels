#!/bin/bash

# --- SENTINELS DAEMON & CRON CONTROLLER ---
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROC_MON="$BASE_DIR/proc_mon.sh"
PID_FILE="$BASE_DIR/logs/sentinel.pid"
DAEMON_LOG="$BASE_DIR/logs/daemon.log"
CRON_TAG="# SENTINELS_EDR_JOB"

mkdir -p "$BASE_DIR/logs"

if [ ! -x "$PROC_MON" ]; then
    chmod +x "$PROC_MON" 2>/dev/null
fi

# Internal background loop (called by `start`)
if [ "$1" == "--run-loop" ]; then
    INTERVAL="${2:-60}"
    while true; do
        "$PROC_MON" >> "$DAEMON_LOG" 2>&1
        sleep "$INTERVAL"
    done
    exit 0
fi

start_daemon() {
    local INTERVAL="${1:-60}"
    if ! [[ "$INTERVAL" =~ ^[0-9]+$ ]] || [ "$INTERVAL" -lt 2 ]; then
        echo "[ERROR] Interval must be an integer >= 2 seconds."
        exit 1
    fi

    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "[SENTINELS] Daemon is already running (PID: $(cat "$PID_FILE"))."
        exit 0
    fi

    nohup "$0" --run-loop "$INTERVAL" >/dev/null 2>&1 &
    echo $! > "$PID_FILE"
    echo "[SENTINELS] Background daemon started (PID: $!, Interval: ${INTERVAL}s)."
    echo "[SENTINELS] Live output -> $DAEMON_LOG | Forensic alerts -> $BASE_DIR/logs/audit.log"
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
        echo "[SENTINELS] Background daemon stopped (PID: $PID)."
    else
        rm -f "$PID_FILE"
        echo "[SENTINELS] Cleaned up stale PID file (process $PID was already stopped)."
    fi
}

status_daemon() {
    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
        echo "[SENTINELS] Background Daemon: RUNNING (PID: $(cat "$PID_FILE"))"
    else
        echo "[SENTINELS] Background Daemon: STOPPED"
    fi

    if command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -q "$CRON_TAG"; then
        echo "[SENTINELS] Cron Schedule    : INSTALLED (60-second interval)"
    else
        echo "[SENTINELS] Cron Schedule    : NOT INSTALLED"
    fi
}

install_cron() {
    if ! command -v crontab >/dev/null 2>&1; then
        echo "[ERROR] 'crontab' is not installed in this environment. Use './sentinel_daemon.sh start' instead."
        exit 1
    fi

    local CRON_LINE="* * * * * $PROC_MON >> $DAEMON_LOG 2>&1 $CRON_TAG"
    (crontab -l 2>/dev/null | grep -v "$CRON_TAG"; echo "$CRON_LINE") | crontab -
    echo "[SENTINELS] Installed 60-second cron job:"
    echo "            $CRON_LINE"
}

remove_cron() {
    if ! command -v crontab >/dev/null 2>&1; then
        echo "[ERROR] 'crontab' is not installed in this environment."
        exit 1
    fi

    (crontab -l 2>/dev/null | grep -v "$CRON_TAG") | crontab -
    echo "[SENTINELS] Removed SENTINELS cron job."
}

case "$1" in
    start)        start_daemon "$2" ;;
    stop)         stop_daemon ;;
    status)       status_daemon ;;
    install-cron) install_cron ;;
    remove-cron)  remove_cron ;;
    *)
        echo "Usage: $0 {start [seconds]|stop|status|install-cron|remove-cron}"
        echo "  Example (default 60s): $0 start"
        echo "  Example (demo 5s)    : $0 start 5"
        exit 1
        ;;
esac
