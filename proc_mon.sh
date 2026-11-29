#!/bin/bash

# ==============================================================================
# SENTINELS EDR - Core Behavioral Process Monitor & Self-Healing Engine
# ==============================================================================

# --- CONFIGURATION ---
BASE_DIR="$HOME/programming/projects/sentinels"
LOG_DIR="$BASE_DIR/logs"
QUARANTINE_DIR="$BASE_DIR/quarantine"
STATE_DIR="/dev/shm/sentinels_state"

AUDIT_LOG="$LOG_DIR/audit.log"
REPORT_FILE="$LOG_DIR/incident_reports.txt"
BASHRC_BAK="$BASE_DIR/.bashrc.sentinels.bak"

TARGET_FILTER="${1:-ALL}"
CORES=$(nproc)

# ANSI Terminal Colors
WHITE="\e[1;37m"
YELLOW="\e[1;33m"
RED="\e[1;31m"
BLUE="\e[1;34m"
RESET="\e[0m"

# Two-Layer Protection: Exact OS/Launcher Binaries & Trusted Game Paths
WHITELIST="^(systemd|init|kthreadd|rcu_sched|migration|watchdog|sshd|cron|Xorg|wayland|gnome-shell|plasmashell|dbus-daemon|NetworkManager|pulseaudio|pipewire|proc_mon\.sh|sentinel_daemon\.sh|ps|awk|grep|sleep|renice|stat|readlink|steam|steamwebhelper|wine|wine64|wineserver|proton|lutris|heroic)$"
TRUSTED_PATHS="(/Steam/|/steamapps/|/Games/|/lutris/|/heroic/)"
PARENT_SAFE_BOUNDARY="^(systemd|init|sshd|gnome-shell|plasmashell|Xorg|wayland|bash|zsh|fish|tmux|screen|konsole|gnome-terminal-server|alacritty|kitty|xterm)$"

# Optional Critical Services to Auto-Restart ("process_name:restart_command")
CRITICAL_SERVICES=(
    # Example: "nginx:sudo systemctl restart nginx"
)

mkdir -p "$LOG_DIR" "$QUARANTINE_DIR" "$STATE_DIR"

# Create baseline .bashrc backup if missing (for D2 rollback)
[ -f "$HOME/.bashrc" ] && [ ! -f "$BASHRC_BAK" ] && cp "$HOME/.bashrc" "$BASHRC_BAK" 2>/dev/null

# Clean stale PID state files from dead processes
for f in "$STATE_DIR"/*; do
    [ -e "$f" ] || continue
    SPID=$(basename "$f")
    [ ! -d "/proc/$SPID" ] && rm -f "$f"
done

# --- HELPER FUNCTIONS ---

neutralize_rogue_parents() {
    local CUR_PPID="$1"
    local KILLED_PARENTS=""
    local DEPTH=0

    while [ -n "$CUR_PPID" ] && [ "$CUR_PPID" -gt 1 ] && [ "$DEPTH" -lt 6 ]; do
        [ ! -d "/proc/$CUR_PPID" ] && break
        local P_COMM P_ARGS NEXT_PPID
        P_COMM=$(ps -p "$CUR_PPID" -o comm= 2>/dev/null | tr -d ' ')
        P_ARGS=$(ps -p "$CUR_PPID" -o args= 2>/dev/null)
        NEXT_PPID=$(ps -p "$CUR_PPID" -o ppid= 2>/dev/null | tr -d ' ')

        # Stop climbing once we hit a protected OS/session boundary
        if [[ "$P_COMM" =~ $WHITELIST ]] || [[ "$P_COMM" =~ $PARENT_SAFE_BOUNDARY ]] || [[ "$P_ARGS" =~ $TRUSTED_PATHS ]]; then
            break
        fi

        kill -15 "$CUR_PPID" 2>/dev/null
        sleep 1
        kill -0 "$CUR_PPID" 2>/dev/null && kill -9 "$CUR_PPID" 2>/dev/null
        KILLED_PARENTS+="$P_COMM(PID:$CUR_PPID) "

        CUR_PPID="$NEXT_PPID"
        ((DEPTH++))
    done

    echo "$KILLED_PARENTS"
}

reverse_side_effects() {
    local ARGS="$1" CODES="$2"
    ROLLBACK_SUMMARY=""

    # 1. Quarantine dropped payload in /tmp, /var/tmp, or /dev/shm (A1 / A2)
    if [[ "$CODES" == *"A1"* ]] || [[ "$CODES" == *"A2"* ]]; then
        local BIN_PATH
        BIN_PATH=$(echo "$ARGS" | awk '{print $1}')
        if [ -f "$BIN_PATH" ] && [[ "$BIN_PATH" == /tmp/* || "$BIN_PATH" == /var/tmp/* || "$BIN_PATH" == /dev/shm/* ]]; then
            local SAFE_NAME="$(date +%s)_$(basename "$BIN_PATH")"
            mv "$BIN_PATH" "$QUARANTINE_DIR/$SAFE_NAME" 2>/dev/null
            chmod 000 "$QUARANTINE_DIR/$SAFE_NAME" 2>/dev/null
            ROLLBACK_SUMMARY+="Quarantined payload to quarantine/$SAFE_NAME (chmod 000); "
        fi
    fi

    # 2. Quarantine staged archives in /tmp (E3)
    if [[ "$CODES" == *"E3"* ]]; then
        local STAGED
        STAGED=$(echo "$ARGS" | grep -oE '/tmp/[^ ]+\.(tar\.gz|tgz|zip)')
        if [ -n "$STAGED" ] && [ -f "$STAGED" ]; then
            mv "$STAGED" "$QUARANTINE_DIR/" 2>/dev/null
            ROLLBACK_SUMMARY+="Quarantined staged archive $STAGED; "
        fi
    fi

    # 3. Restore ~/.bashrc permissions & flag baseline diff (D2)
    if [[ "$CODES" == *"D2"* ]] && [ -f "$HOME/.bashrc" ]; then
        chmod 644 "$HOME/.bashrc" 2>/dev/null
        if [ -f "$BASHRC_BAK" ] && ! cmp -s "$HOME/.bashrc" "$BASHRC_BAK"; then
            ROLLBACK_SUMMARY+="Locked ~/.bashrc (644) — baseline diff detected against .bashrc.sentinels.bak; "
        else
            ROLLBACK_SUMMARY+="Locked ~/.bashrc permissions (644); "
        fi
    fi

    [ -z "$ROLLBACK_SUMMARY" ] && ROLLBACK_SUMMARY="No reversible disk artifacts found (memory-only termination)."
}

write_user_report() {
    local TS="$1" PID="$2" USER="$3" COMM="$4" ARGS="$5" SCORE="$6" CODES="$7" CONTAIN="$8" ROLLBACK="$9" MANUAL="${10}"
    local INC_ID="INC-$(date '+%Y%m%d-%H%M%S')-$PID"
    local MEM_INFO
    MEM_INFO=$(free -h | awk '/^Mem:/ {print $3 " / " $2}')

    {
        echo "========================================================================"
        echo "              SENTINELS EDR — USER SECURITY INCIDENT REPORT"
        echo "========================================================================"
        echo "Incident ID   : $INC_ID"
        echo "Timestamp     : $TS"
        echo "Severity      : CRITICAL (Risk Score: ${SCORE} / 100)"
        echo "------------------------------------------------------------------------"
        echo "1. WHAT WAS DETECTED"
        echo "   Process    : $COMM (PID: $PID) | User: $USER"
        echo "   Command    : $ARGS"
        echo "   Threat Tags: $CODES"
        echo ""
        echo "2. ACTIONS TAKEN (CONTAINMENT & ROLLBACK)"
        echo "   [x] Containment : $CONTAIN"
        echo "   [x] Rollback    : $ROLLBACK"
        echo ""
        echo "3. MANUAL REVIEW / BOUNDARY NOTE"
        echo "   [!] Next Step   : $MANUAL"
        echo ""
        echo "4. SYSTEM HEALTH AT INTERVENTION"
        echo "   RAM Usage  : $MEM_INFO"
        echo "========================================================================"
        echo ""
    } >> "$REPORT_FILE"

    command -v notify-send >/dev/null 2>&1 && \
        notify-send -u critical "SENTINELS EDR Alert ($INC_ID)" "Blocked $COMM (Risk: $SCORE/100). Incident report saved."
}

# --- MAIN SWEEP ---

echo -e "${BLUE}[SENTINELS] Sweep Started at $(date '+%Y-%m-%d %H:%M:%S') | Mode: $TARGET_FILTER | Cores: $CORES${RESET}"

ps -eo pid,ppid,user,%cpu,%mem,comm,args --no-headers | while read -r PID PPID USER CPU_RAW MEM_RAW COMM ARGS; do
    # 1. Skip self and genuine kernel threads (verify no /proc/$PID/exe exists)
    [ "$PID" -eq "$$" ] && continue
    EXE_LINK=$(readlink "/proc/$PID/exe" 2>/dev/null)
    if [[ "$COMM" == \[* ]] && [ -z "$EXE_LINK" ]; then
        continue
    fi

    # 2. Apply optional focus filter
    if [ "$TARGET_FILTER" != "ALL" ] && [[ "$COMM" != *"$TARGET_FILTER"* ]] && [[ "$ARGS" != *"$TARGET_FILTER"* ]]; then
        continue
    fi

    # 3. Normalize CPU across cores & convert MEM to integer
    CPU=$(awk "BEGIN {print int($CPU_RAW / $CORES)}")
    MEM=$(awk "BEGIN {print int($MEM_RAW)}")

    # 4. Two-Layer Protection Gate -> SCORE 0 (WHITE)
    if [[ "$COMM" =~ $WHITELIST ]] || [[ "$ARGS" =~ $TRUSTED_PATHS ]]; then
        echo -e "${WHITE}[NORMAL]    Score: 000 | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% (Protected)${RESET}"
        continue
    fi

    # ==========================================================================
    # 5. DEEP BEHAVIORAL SCORING (A1–E3 + /proc/$PID Telemetry)
    # ==========================================================================
    SCORE=0
    CODES=""
    MANUAL_NOTE="No further user action required."

    # Read open file descriptors once for /proc/$PID checks
    FD_TARGETS=$(ls -l "/proc/$PID/fd" 2>/dev/null)

    # --- CATEGORY A: Execution & Evasion ---
    if [[ "$ARGS" =~ (/tmp/|/var/tmp/|/dev/shm/) ]] || [[ "$EXE_LINK" =~ ^(/tmp/|/var/tmp/|/dev/shm/) ]]; then
        SCORE=$((SCORE + 40)); CODES+="A1:TempExec "
    fi
    if [[ "$ARGS" =~ /\.[a-zA-Z0-9_-]+/ ]]; then
        SCORE=$((SCORE + 25)); CODES+="A2:HiddenDir "
    fi
    if [[ "$EXE_LINK" == *"(deleted)"* ]]; then
        SCORE=$((SCORE + 35)); CODES+="A3:FilelessDeleted "
    fi
    if [[ "$COMM" == \[* ]] && [ -n "$EXE_LINK" ]; then
        SCORE=$((SCORE + 50)); CODES+="A4:FakeKernelThread "
    fi
    if [[ "$ARGS" =~ (base64[[:space:]]+-d|xxd[[:space:]]+-r|openssl[[:space:]]+enc|exec\() ]]; then
        SCORE=$((SCORE + 35)); CODES+="A5:Obfuscated "
    fi

    # --- CATEGORY B: Network & Remote C2 ---
    if [[ "$ARGS" =~ (/dev/tcp/|/dev/udp/|bash[[:space:]]+-i|sh[[:space:]]+-i|nc[[:space:]]+-e|ncat[[:space:]]+-e) ]]; then
        SCORE=$((SCORE + 60)); CODES+="B1:ReverseShell "
        MANUAL_NOTE="External C2 socket detected — verify firewall rules and remote IP logs."
    elif [[ "$EXE_LINK" =~ ^(/tmp/|/dev/shm/) ]] && [[ "$FD_TARGETS" == *"socket:["* ]]; then
        SCORE=$((SCORE + 50)); CODES+="B1:CovertTempSocket "
        MANUAL_NOTE="Hidden socket opened from temporary directory — check outbound network connections."
    fi
    if [[ "$COMM" =~ ^(curl|wget|tftp)$ ]] || [[ "$ARGS" =~ (curl|wget)[[:space:]].*\|[[:space:]]*(sh|bash) ]]; then
        SCORE=$((SCORE + 30)); CODES+="B2:RemoteDownloader "
    fi
    if [[ "$COMM" =~ ^(nmap|masscan|zmap|tcpdump)$ ]]; then
        SCORE=$((SCORE + 35)); CODES+="B3:ReconSniffer "
    fi
    if [[ "$ARGS" =~ (ssh[[:space:]]+-R|ssh[[:space:]]+-D|chisel|ngrok|socat) ]]; then
        SCORE=$((SCORE + 40)); CODES+="B4:CovertTunnel "
    fi

    # --- CATEGORY C: Resource Hijacking (DoS) ---
    if [ "$CPU" -ge 85 ] || [ "$MEM" -ge 85 ]; then
        SCORE=$((SCORE + 50)); CODES+="C1:CritResourceLoad "
    elif [ "$CPU" -ge 50 ] || [ "$MEM" -ge 50 ]; then
        SCORE=$((SCORE + 25)); CODES+="C2:ModResourceLoad "
    fi
    if [[ "$ARGS" =~ (xmrig|stratum\+tcp|minerd|cpuminer) ]]; then
        SCORE=$((SCORE + 50)); CODES+="C2:CryptoMiner "
    fi
    if [[ "$ARGS" =~ (dd[[:space:]]+if=/dev/zero|yes[[:space:]]*\>) ]]; then
        SCORE=$((SCORE + 45)); CODES+="C3:DiskFlood "
    fi

    # --- CATEGORY D: Persistence & PrivEsc ---
    if [ "$PPID" -eq 1 ] && [ "$USER" != "root" ] && [[ ! "$EXE_LINK" =~ ^(/usr/|/bin/|/sbin/|/lib/) ]]; then
        SCORE=$((SCORE + 15)); CODES+="D1:OrphanBgProc "
    fi
    if [[ "$ARGS" =~ (crontab|systemctl[[:space:]]+enable|\.bashrc|\.profile) ]]; then
        SCORE=$((SCORE + 30)); CODES+="D2:PersistenceTamper "
        MANUAL_NOTE="Inspect ~/.bashrc and user crontab for unauthorized startup entries."
    fi
    if [[ "$ARGS" =~ (perm[[:space:]]+-4000|perm[[:space:]]+/4000|linpeas|sudo[[:space:]]+-l|chmod[[:space:]]+\+s) ]]; then
        SCORE=$((SCORE + 45)); CODES+="D3:PrivEscProbe "
    fi

    # --- CATEGORY E: Data Theft & Sabotage ---
    if [[ "$ARGS" =~ (/etc/shadow|id_rsa|authorized_keys|Login\ Data) ]] || [[ "$FD_TARGETS" =~ (/etc/shadow|id_rsa|authorized_keys) ]]; then
        SCORE=$((SCORE + 50)); CODES+="E1:CredentialAccess "
        MANUAL_NOTE="Sensitive credential/SSH file accessed — rotate SSH keys or passwords if unauthorized."
    fi
    if [[ "$ARGS" =~ (xinput|evtest|x11grab|arecord) ]]; then
        SCORE=$((SCORE + 40)); CODES+="E2:SpywareCapture "
    fi
    if [[ "$ARGS" =~ (tar[[:space:]].*/home/.*(/tmp/|/dev/shm/)|zip[[:space:]].*/home/.*(/tmp/|/dev/shm/)|shred[[:space:]]) ]]; then
        SCORE=$((SCORE + 45)); CODES+="E3:DataStagingSabotage "
    fi

    # ==========================================================================
    # 6. MULTI-SWEEP STATE MEMORY (/dev/shm/sentinels_state)
    # ==========================================================================
    STATE_FILE="$STATE_DIR/$PID"
    PREV_TIER="NORMAL"
    SUS_STREAK=0
    CLEAN_STREAK=0
    THROTTLED=0

    if [ -f "$STATE_FILE" ]; then
        source "$STATE_FILE"
    fi

    # Escalate persistent Yellow processes stuck for 3+ consecutive sweeps
    if [ "$SCORE" -ge 40 ] && [ "$SCORE" -lt 90 ]; then
        ((SUS_STREAK++))
        CLEAN_STREAK=0
        if [ "$SUS_STREAK" -ge 3 ]; then
            SCORE=$((SCORE + 15))
            CODES+="PERSIST_3X "
        fi
    elif [ "$SCORE" -lt 40 ]; then
        SUS_STREAK=0
        ((CLEAN_STREAK++))
    fi

    # Cap total risk score at 100
    [ "$SCORE" -gt 100 ] && SCORE=100
    [ -z "$CODES" ] && CODES="None"

    # ==========================================================================
    # 7. GRADUATED RESPONSE PIPELINE
    # ==========================================================================
    TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')

    # --- TIER 4: 90–100 -> RED [CRITICAL] + BLUE [INTERVENE] ---
    if [ "$SCORE" -ge 90 ]; then
        echo -e "${RED}[CRITICAL]  Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% | Tags: $CODES${RESET}"
        echo -e "${BLUE}[INTERVENE] Neutralizing PID $PID ($COMM) + checking rogue parents & rollback...${RESET}"

        {
            echo "=================================================================="
            echo "[$TIMESTAMP] [CRITICAL] Risk Score: $SCORE/100"
            echo "Offender: $COMM (PID: $PID | PPID: $PPID | User: $USER) | CPU: ${CPU}% | MEM: ${MEM}%"
            echo "Tags:     $CODES"
            echo "Command:  $ARGS"
            echo "--- HARDWARE & MEMORY SNAPSHOT ---"
            free -h
            echo "--- TOP 5 RESOURCE CONSUMERS ---"
            ps -eo pid,user,comm,%mem,%cpu --sort=-%cpu | head -n 6
            echo "--- AUTOMATED INTERVENTION & ROLLBACK ---"
        } >> "$AUDIT_LOG"

        # Terminate child process
        kill -15 "$PID" 2>/dev/null
        sleep 2
        if kill -0 "$PID" 2>/dev/null; then
            kill -9 "$PID" 2>/dev/null
            KILL_MSG="Force-killed hung child $COMM (PID $PID)"
        else
            KILL_MSG="Gracefully terminated child $COMM (PID $PID)"
        fi

        # Trace & terminate un-whitelisted rogue parent processes
        PARENTS_KILLED=$(neutralize_rogue_parents "$PPID")
        if [ -n "$PARENTS_KILLED" ]; then
            KILL_MSG+="; terminated rogue parent(s): $PARENTS_KILLED"
            echo -e "${BLUE}[INTERVENE] Terminated rogue parent chain: $PARENTS_KILLED${RESET}"
        fi
        echo "[$TIMESTAMP] [INTERVENE] $KILL_MSG" >> "$AUDIT_LOG"

        # Execute reversible rollback & quarantine
        reverse_side_effects "$ARGS" "$CODES"
        echo "[$TIMESTAMP] [ROLLBACK]  $ROLLBACK_SUMMARY" >> "$AUDIT_LOG"

        # Restart if registered in CRITICAL_SERVICES
        for ENTRY in "${CRITICAL_SERVICES[@]}"; do
            SVC_NAME="${ENTRY%%:*}"
            SVC_CMD="${ENTRY#*:}"
            if [[ "$ARGS" == *"$SVC_NAME"* ]]; then
                eval "$SVC_CMD"
                echo -e "${BLUE}[RECOVERY]  Restarted critical service: $SVC_NAME${RESET}"
                echo "[$TIMESTAMP] [RECOVERY]  Restarted critical service: $SVC_NAME" >> "$AUDIT_LOG"
            fi
        done
        echo "==================================================================" >> "$AUDIT_LOG"

        # Generate Plain-English User Incident Report
        write_user_report "$TIMESTAMP" "$PID" "$USER" "$COMM" "$ARGS" "$SCORE" "$CODES" "$KILL_MSG" "$ROLLBACK_SUMMARY" "$MANUAL_NOTE"
        rm -f "$STATE_FILE"

    # --- TIER 3: 70–89 -> YELLOW [THROTTLE] ---
    elif [ "$SCORE" -ge 70 ]; then
        echo -e "${YELLOW}[THROTTLE]  Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% | Tags: $CODES${RESET}"
        if [ "$THROTTLED" -eq 0 ]; then
            renice +15 -p "$PID" >/dev/null 2>&1
            THROTTLED=1
            echo "[$TIMESTAMP] [THROTTLE] PID $PID ($COMM) Score: $SCORE | Lowered priority (renice +15) | Tags: $CODES" >> "$AUDIT_LOG"
        fi
        printf "PREV_TIER=THROTTLE\nSUS_STREAK=%d\nCLEAN_STREAK=0\nTHROTTLED=1\n" "$SUS_STREAK" > "$STATE_FILE"

    # --- TIER 2: 40–69 -> YELLOW [SUSPECT] ---
    elif [ "$SCORE" -ge 40 ]; then
        echo -e "${YELLOW}[SUSPECT]   Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% | Tags: $CODES${RESET}"
        if [ "$PREV_TIER" = "NORMAL" ]; then
            echo "[$TIMESTAMP] [SUSPECT] PID $PID ($COMM) Score: $SCORE | Tags: $CODES | Cmd: $ARGS" >> "$AUDIT_LOG"
        fi
        printf "PREV_TIER=SUSPECT\nSUS_STREAK=%d\nCLEAN_STREAK=0\nTHROTTLED=%d\n" "$SUS_STREAK" "$THROTTLED" > "$STATE_FILE"

    # --- TIER 1: 0–39 -> WHITE [NORMAL] (+ Auto-Unthrottle Recovery) ---
    else
        if [ "$THROTTLED" -eq 1 ] && [ "$CLEAN_STREAK" -ge 3 ]; then
            renice 0 -p "$PID" >/dev/null 2>&1
            THROTTLED=0
            echo -e "${BLUE}[RECOVERY]  Score: $SCORE | PID: $PID | $COMM normalized for 3 sweeps -> Priority restored (renice 0)${RESET}"
            echo "[$TIMESTAMP] [RECOVERY] PID $PID ($COMM) normalized -> Restored priority (renice 0)" >> "$AUDIT_LOG"
        else
            echo -e "${WHITE}[NORMAL]    Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}%${RESET}"
        fi
        printf "PREV_TIER=NORMAL\nSUS_STREAK=0\nCLEAN_STREAK=%d\nTHROTTLED=%d\n" "$CLEAN_STREAK" "$THROTTLED" > "$STATE_FILE"
    fi
done
