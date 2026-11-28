#!/bin/bash

# --- CONFIGURATION ---
BASE_DIR="$HOME/programming/projects/sentinels"
LOG_FILE="$BASE_DIR/logs/audit.log"
TARGET_FILTER="${1:-ALL}"   # Pass process name as $1 (e.g., ./proc_mon.sh firefox) or default to ALL
SUS_THRESHOLD=60            # 60% - 89% triggers Yellow (Suspicious)
CRIT_THRESHOLD=90           # >= 90% triggers Red (Critical) + Blue (Intervention)
CORES=$(nproc)

# ANSI Color Codes for Terminal Output
WHITE="\e[1;37m"
YELLOW="\e[1;33m"
RED="\e[1;31m"
BLUE="\e[1;34m"
RESET="\e[0m"

# Protected OS & Gaming Whitelist (Never killed, always classified Normal)

WHITELIST="^(systemd|init|kthreadd|rcu_sched|migration|watchdog|sshd|cron|Xorg|wayland|gnome-shell|plasmashell|dbus-daemon|NetworkManager|pulseaudio|pipewire|proc_mon\.sh|sentinel_daemon\.sh|ps|awk|grep|sleep|steam|steamwebhelper|wine|wine64|wineserver|proton|lutris|heroic)$"
TRUSTED_PATHS="(/Steam/|/steamapps/|/Games/|/lutris/|/heroic/)"

# Optional: Critical services to auto-restart if killed (format: "process_name:restart_command")
CRITICAL_SERVICES=(
    # Example: "nginx:sudo systemctl restart nginx"
)

mkdir -p "$BASE_DIR/logs"

# Header for live console viewing
echo -e "${BLUE}[SENTINELS] Scan Started at $(date '+%Y-%m-%d %H:%M:%S') | Mode: $TARGET_FILTER${RESET}"

# Scan all processes (or filter by TARGET_FILTER if provided)
ps -eo pid,user,%cpu,%mem,comm,args --no-headers | while read -r PID USER CPU_RAW MEM_RAW COMM ARGS; do
    # 1. Skip self and kernel threads
    if [ "$PID" -eq "$$" ] || [[ "$COMM" == \[* ]]; then
        continue
    fi

    # 2. If user passed a specific target filter, skip non-matching processes
    if [ "$TARGET_FILTER" != "ALL" ] && [[ "$COMM" != *"$TARGET_FILTER"* ]] && [[ "$ARGS" != *"$TARGET_FILTER"* ]]; then
        continue
    fi

    # 3. Normalize CPU across total system cores
    CPU=$(awk "BEGIN {print int($CPU_RAW / $CORES)}")
    MEM=$(awk "BEGIN {print int($MEM_RAW)}")

    # 4. Check Whitelist & Trusted Game Directories -> WHITE (Normal)
    if [[ "$COMM" =~ $WHITELIST ]] || [[ "$ARGS" =~ $TRUSTED_PATHS ]]; then
        echo -e "${WHITE}[NORMAL]    PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% (Protected)${RESET}"
        continue
    fi

    # 5. TIER 3 & 4: >= 90% Threshold -> RED (Actual Threat) + BLUE (Intervention)
    if [ "$CPU" -ge "$CRIT_THRESHOLD" ] || [ "$MEM" -ge "$CRIT_THRESHOLD" ]; then
        TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
        echo -e "${RED}[CRITICAL]  PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% -> THRESHOLD BREACHED!${RESET}"
        echo -e "${BLUE}[INTERVENE] Terminating PID $PID ($COMM) and capturing forensic snapshot...${RESET}"

        # Write clean forensic snapshot to audit.log (without ANSI color codes)
        {
            echo "=================================================================="
            echo "[$TIMESTAMP] [CRITICAL] SYSTEM ANOMALY DETECTED!"
            echo "Offender: $COMM (PID: $PID | User: $USER) | Total CPU: ${CPU}% (Raw: ${CPU_RAW}%) | MEM: ${MEM_RAW}%"
            echo "Command:  $ARGS"
            echo "--- HARDWARE & MEMORY SNAPSHOT ---"
            free -h
            echo "--- TOP 5 RESOURCE CONSUMERS ---"
            ps -eo pid,user,comm,%mem,%cpu --sort=-%cpu | head -n 6
            echo "--- AUTOMATED INTERVENTION ---"
        } >> "$LOG_FILE"

        # Graceful kill, then force kill if hung
        kill -15 "$PID" 2>/dev/null
        sleep 2
        if kill -0 "$PID" 2>/dev/null; then
            kill -9 "$PID" 2>/dev/null
            echo "[$TIMESTAMP] [INTERVENE] Force-killed hung PID $PID ($COMM)." >> "$LOG_FILE"
        else
            echo "[$TIMESTAMP] [INTERVENE] Gracefully terminated PID $PID ($COMM)." >> "$LOG_FILE"
        fi

        # Auto-restart if it belongs to CRITICAL_SERVICES
        for ENTRY in "${CRITICAL_SERVICES[@]}"; do
            SVC_NAME="${ENTRY%%:*}"
            SVC_CMD="${ENTRY#*:}"
            if [[ "$ARGS" == *"$SVC_NAME"* ]]; then
                eval "$SVC_CMD"
                echo -e "${BLUE}[RECOVERY]  Restarted critical service: $SVC_NAME${RESET}"
                echo "[$TIMESTAMP] [RECOVERY] Restarted critical service: $SVC_NAME" >> "$LOG_FILE"
            fi
        done
        echo "==================================================================" >> "$LOG_FILE"

    # 6. TIER 2: 60%–89% OR running from /tmp or /dev/shm -> YELLOW (Suspicious)
    elif [ "$CPU" -ge "$SUS_THRESHOLD" ] || [ "$MEM" -ge "$SUS_THRESHOLD" ] || [[ "$ARGS" == *"/tmp/"* ]] || [[ "$ARGS" == *"/dev/shm/"* ]]; then
        TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
        echo -e "${YELLOW}[SUSPECT]   PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% -> Flagged for monitoring${RESET}"
        echo "[$TIMESTAMP] [SUSPECT] PID $PID ($COMM) flagged | CPU: ${CPU}% | MEM: ${MEM}% | Cmd: $ARGS" >> "$LOG_FILE"

    # 7. TIER 1: Normal Operation -> WHITE
    else
        echo -e "${WHITE}[NORMAL]    PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}%${RESET}"
    fi
done
