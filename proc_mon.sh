#!/bin/bash

# --- CONFIGURATION ---
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="$BASE_DIR/logs/audit.log"
TARGET_FILTER="${1:-ALL}"   # Pass process name as $1 (e.g., ./proc_mon.sh python3) or default to ALL
SUS_THRESHOLD=60            # 60% - 89% triggers Yellow (Suspicious)
CRIT_THRESHOLD=90           # >= 90% triggers Red (Critical) + Blue (Intervention)

# ANSI Color Codes for Terminal Output
WHITE="\e[1;37m"
YELLOW="\e[1;33m"
RED="\e[1;31m"
BLUE="\e[1;34m"
RESET="\e[0m"

# Protected OS & Gaming Whitelist (Never killed, always classified Normal)
WHITELIST="^(systemd|init|kthreadd|rcu_sched|migration|watchdog|sshd|cron|Xorg|wayland|gnome-shell|plasmashell|dbus-daemon|NetworkManager|pulseaudio|pipewire|top|ps|awk|grep|sleep|steam|steamwebhelper|wine|wine64|wineserver|proton|lutris|heroic)$"
TRUSTED_PATHS="(/Steam/|/steamapps/|/Games/|/lutris/|/heroic/)"

# Safe Auto-Restart Lists (No eval)
# 1. Systemd services (for full Linux hosts like Parrot/Ubuntu)
SYSTEMD_SERVICES=(
    # Example: "nginx"
)
# 2. Local Python services inside $BASE_DIR (works in Codespaces & full Linux for live demos)
LOCAL_SERVICES=(
    "critical_worker.py"
)

mkdir -p "$BASE_DIR/logs"

echo -e "${BLUE}[SENTINELS] Live Scan Started at $(date '+%Y-%m-%d %H:%M:%S') | Mode: $TARGET_FILTER${RESET}"

# Capture live interval telemetry using top (2nd iteration = real-time delta)
LC_ALL=C HOME=/tmp top -b -n 2 -d 0.5 -w 512 -c | awk '
    $1 == "PID" { block++; next }
    block == 2 && $1 ~ /^[0-9]+$/ {
        pid = $1; user = $2; cpu = $9; mem = $10;
        args = "";
        for (i = 12; i <= NF; i++) args = (i == 12 ? $i : args " " $i);
        print pid "\t" user "\t" cpu "\t" mem "\t" args
    }
' | while IFS=$'\t' read -r PID USER CPU_RAW MEM_RAW ARGS; do

    # 1. Skip self, parent shell, and kernel threads
    if [ "$PID" -eq "$$" ] || [ "$PID" -eq "$PPID" ] || [[ "$ARGS" == \[* ]]; then
        continue
    fi

    # 2. Read exact process name from /proc; skip if exited or if it's SENTINELS itself
    if [ -r "/proc/$PID/comm" ]; then
        read -r COMM < "/proc/$PID/comm"
    else
        continue
    fi

    if [[ "$COMM" == "proc_mon.sh" ]] || [[ "$COMM" == "sentinel_daemon.sh" ]]; then
        continue
    fi

    # 3. Apply optional target filter
    if [ "$TARGET_FILTER" != "ALL" ] && [[ "$COMM" != *"$TARGET_FILTER"* ]] && [[ "$ARGS" != *"$TARGET_FILTER"* ]]; then
        continue
    fi

    # 4. Pure Bash integer truncation (zero subshell overhead)
    CPU="${CPU_RAW%.*}"
    MEM="${MEM_RAW%.*}"
    [[ "$CPU" =~ ^[0-9]+$ ]] || CPU=0
    [[ "$MEM" =~ ^[0-9]+$ ]] || MEM=0

    # 5. Check Whitelist & Trusted Directories -> WHITE (Normal)
    if [[ "$COMM" =~ $WHITELIST ]] || [[ "$ARGS" =~ $TRUSTED_PATHS ]]; then
        echo -e "${WHITE}[NORMAL]    PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% (Protected)${RESET}"
        continue
    fi

    # 6. TIER 3 & 4: >= 90% Threshold -> RED (Critical) + BLUE (Intervention)
    if [ "$CPU" -ge "$CRIT_THRESHOLD" ] || [ "$MEM" -ge "$CRIT_THRESHOLD" ]; then
        TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
        echo -e "${RED}[CRITICAL]  PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% -> THRESHOLD BREACHED!${RESET}"
        echo -e "${BLUE}[INTERVENE] Terminating PID $PID ($COMM) and capturing forensic snapshot...${RESET}"

        {
            echo "=================================================================="
            echo "[$TIMESTAMP] [CRITICAL] SYSTEM ANOMALY DETECTED!"
            echo "Offender: $COMM (PID: $PID | User: $USER) | Live CPU: ${CPU_RAW}% | MEM: ${MEM_RAW}%"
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

        # Safe Auto-Restart 1: Systemd Services
        for SVC_NAME in "${SYSTEMD_SERVICES[@]}"; do
            if [[ "$COMM" == "$SVC_NAME" ]] || [[ "$ARGS" == *"$SVC_NAME"* ]]; then
                if sudo -n systemctl restart "$SVC_NAME" 2>/dev/null; then
                    echo -e "${BLUE}[RECOVERY]  Restarted systemd service: $SVC_NAME${RESET}"
                    echo "[$TIMESTAMP] [RECOVERY] Restarted systemd service: $SVC_NAME" >> "$LOG_FILE"
                else
                    echo -e "${YELLOW}[RECOVERY]  Failed to restart $SVC_NAME (check sudoers/systemd)${RESET}"
                    echo "[$TIMESTAMP] [RECOVERY] Failed to restart $SVC_NAME" >> "$LOG_FILE"
                fi
            fi
        done

        # Safe Auto-Restart 2: Local Managed Services (Portable / Demo-ready)
        for LOCAL_SVC in "${LOCAL_SERVICES[@]}"; do
            if [[ "$ARGS" == *"$LOCAL_SVC"* ]] && [ -f "$BASE_DIR/$LOCAL_SVC" ]; then
                nohup python3 "$BASE_DIR/$LOCAL_SVC" --normal >/dev/null 2>&1 &
                NEW_PID=$!
                echo -e "${BLUE}[RECOVERY]  Auto-restarted local service: $LOCAL_SVC (New PID: $NEW_PID)${RESET}"
                echo "[$TIMESTAMP] [RECOVERY] Auto-restarted local service: $LOCAL_SVC (New PID: $NEW_PID)" >> "$LOG_FILE"
            fi
        done

        echo "==================================================================" >> "$LOG_FILE"

    # 7. TIER 2: 60%–89% OR running from /tmp or /dev/shm -> YELLOW (Suspicious)
    elif [ "$CPU" -ge "$SUS_THRESHOLD" ] || [ "$MEM" -ge "$SUS_THRESHOLD" ] || [[ "$ARGS" == *"/tmp/"* ]] || [[ "$ARGS" == *"/dev/shm/"* ]]; then
        TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
        echo -e "${YELLOW}[SUSPECT]   PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% -> Flagged for monitoring${RESET}"
        echo "[$TIMESTAMP] [SUSPECT] PID $PID ($COMM) flagged | CPU: ${CPU_RAW}% | MEM: ${MEM_RAW}% | Cmd: $ARGS" >> "$LOG_FILE"

    # 8. TIER 1: Normal Operation -> WHITE
    else
        echo -e "${WHITE}[NORMAL]    PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}%${RESET}"
    fi
done
