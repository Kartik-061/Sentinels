#!/bin/bash

# ==============================================================================
# SENTINELS EDR - Hardened Behavioral Monitor & Self-Healing Engine
# Safe by default (dry-run). Pass --enforce to kill, throttle, or quarantine.
# ==============================================================================

export LC_ALL=C

# --- DYNAMIC PATHS & PRIVATE STATE ---
BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
LOG_DIR="$BASE_DIR/logs"
QUARANTINE_DIR="$BASE_DIR/quarantine"
BASELINE_DIR="$BASE_DIR/.baselines"
STATE_DIR="$BASE_DIR/.state"
CONF_FILE="$BASE_DIR/sentinels.conf"
LOCK_FILE="$STATE_DIR/proc_mon.lock"

AUDIT_LOG="$LOG_DIR/audit.log"
REPORT_FILE="$LOG_DIR/incident_reports.txt"
MAX_AUDIT_BYTES=5242880   # 5 MB rotation threshold

# --- CLI ARGUMENTS ---
ENFORCE=0
QUIET=0
TARGET_FILTER="ALL"

while [ $# -gt 0 ]; do
    case "$1" in
        --enforce) ENFORCE=1 ;;
        --quiet)   QUIET=1 ;;
        -h|--help)
            echo "Usage: $0 [--enforce] [--quiet] [TARGET_FILTER]"
            echo "  Default mode is DRY-RUN (logs actions without killing/modifying processes)."
            exit 0
            ;;
        *) TARGET_FILTER="$1" ;;
    esac
    shift
done

mkdir -p "$LOG_DIR" "$QUARANTINE_DIR" "$BASELINE_DIR" "$STATE_DIR"
chmod 700 "$STATE_DIR" "$QUARANTINE_DIR" "$BASELINE_DIR" 2>/dev/null

# Prevent overlapping sweeps via flock
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    [ "$QUIET" -eq 0 ] && echo "[SENTINELS] Another sweep is already running; skipping."
    exit 0
fi

# ANSI Terminal Colors (console only — never written to audit.log)
WHITE="\e[1;37m"
YELLOW="\e[1;33m"
RED="\e[1;31m"
BLUE="\e[1;34m"
RESET="\e[0m"

# --- PROTECTION GATES (VERIFIED AGAINST /proc/<pid>/exe) ---
TRUSTED_BIN_PREFIX="^(/usr/bin/|/usr/sbin/|/bin/|/sbin/|/usr/lib/|/usr/libexec/|/lib/|/lib64/)"
WHITELIST="^(systemd|systemd-.*|init|openrc|runit|runsvdir|s6-.*|sshd|cron|crond|anacron|dbus-daemon|dbus-broker|polkitd|udisksd|upowerd|elogind|udevd|agetty|NetworkManager|wpa_supplicant|iwd|dhcpcd|dhclient|connmand|avahi-daemon|bluetoothd|cupsd|pulseaudio|pipewire|pipewire-pulse|wireplumber|jackd|Xorg|Xwayland|wayland|gdm|gdm3|sddm|lightdm|gnome-shell|plasmashell|kwin_x11|kwin_wayland|xfwm4|xfce4-session|xfce4-panel|cinnamon|mate-session|marco|lxqt-session|openbox|i3|sway|Hyprland|waybar|polybar|picom|mutter|dockerd|containerd|podman|snapd|flatpak|packagekitd|ps|awk|gawk|mawk|grep|sleep|renice|stat|readlink|free|nproc|tr|tail|mv|cat|flock)$"
TRUSTED_EXE_PATHS="(/Steam/|/steamapps/|/Games/|/lutris/|/heroic/|/snap/|/var/lib/flatpak/|/\.local/share/flatpak/|/\.local/share/Steam/)"
SAFE_DOTDIRS="(/\.venv/|/venv/|/\.python/|/\.local/|/\.config/|/\.cache/|/\.vscode|/\.nvm/|/\.cargo/|/\.rustup/|/\.pyenv/|/\.conda/|/\.nix-profile/|/\.mozilla/|/\.steam/|/\.var/app/|/\.oh-my-zsh/|/\.gnupg/|/\.npm/|/\.pnpm/|/\.poetry/|/\.uv/)"

# Safe Auto-Restart Allowlists (No eval)
SYSTEMD_SERVICES=()
LOCAL_SERVICES=("critical_worker.py")

# Safely parse optional sentinels.conf (key=value only; no arbitrary code execution)
if [ -f "$CONF_FILE" ] && [ -O "$CONF_FILE" ]; then
    while IFS='=' read -r ck cv; do
        [[ "$ck" =~ ^[[:space:]]*# || -z "$ck" ]] && continue
        cv="${cv%\"}"; cv="${cv#\"}"
        case "$ck" in
            EXTRA_WHITELIST)     [ -n "$cv" ] && WHITELIST="${WHITELIST%\$}|${cv})$" ;;
            EXTRA_TRUSTED_PATHS) [ -n "$cv" ] && TRUSTED_EXE_PATHS="${TRUSTED_EXE_PATHS%)}|${cv})" ;;
            SYSTEMD_SERVICE)     [ -n "$cv" ] && SYSTEMD_SERVICES+=("$cv") ;;
            LOCAL_SERVICE)       [ -n "$cv" ] && LOCAL_SERVICES+=("$cv") ;;
        esac
    done < "$CONF_FILE"
fi

# Rotate audit.log if > 5 MB
if [ -f "$AUDIT_LOG" ]; then
    AUDIT_SIZE=$(stat -c%s "$AUDIT_LOG" 2>/dev/null || wc -c < "$AUDIT_LOG" 2>/dev/null || echo 0)
    if [ "$AUDIT_SIZE" -gt "$MAX_AUDIT_BYTES" ]; then
        mv "$AUDIT_LOG" "${AUDIT_LOG}.1" 2>/dev/null
    fi
fi

# Create shell RC baselines for D2 diff checks
for RC_FILE in ".bashrc" ".zshrc" ".profile"; do
    if [ -f "$HOME/$RC_FILE" ] && [ ! -f "$BASELINE_DIR/${RC_FILE}.bak" ]; then
        cp "$HOME/$RC_FILE" "$BASELINE_DIR/${RC_FILE}.bak" 2>/dev/null
    fi
done

# Record own ancestor chain so SENTINELS never flags its own shell/IDE
ANCESTOR_PIDS=" $$ "
_APID=$$
_DEPTH=0
while [ -n "$_APID" ] && [ "$_APID" -gt 1 ] && [ "$_DEPTH" -lt 12 ]; do
    if read -r _s < "/proc/$_APID/stat" 2>/dev/null; then
        _s=${_s##*) }
        set -- $_s
        _APID="$2"
        [ -n "$_APID" ] && ANCESTOR_PIDS+="${_APID} "
    else
        break
    fi
    ((_DEPTH++))
done

# Clean stale PID state files
for f in "$STATE_DIR"/pid_*; do
    [ -e "$f" ] || continue
    SPID="${f##*pid_}"
    [ ! -d "/proc/$SPID" ] && rm -f "$f"
done

# --- HELPER FUNCTIONS ---

get_mem_snapshot() {
    free -h 2>/dev/null || free -m 2>/dev/null || grep -E '^(MemTotal|MemFree|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null
}

# Safe state parser (never uses `source`)
load_state() {
    local sf="$1" k v
    PREV_TIER="NORMAL"; SUS_STREAK=0; CLEAN_STREAK=0; THROTTLED=0; SAVED_START=""
    [ -f "$sf" ] || return 0
    while IFS='=' read -r k v; do
        case "$k" in
            PREV_TIER)    [[ "$v" =~ ^(NORMAL|SUSPECT|THROTTLE)$ ]] && PREV_TIER="$v" ;;
            SUS_STREAK)   [[ "$v" =~ ^[0-9]+$ ]] && SUS_STREAK="$v" ;;
            CLEAN_STREAK) [[ "$v" =~ ^[0-9]+$ ]] && CLEAN_STREAK="$v" ;;
            THROTTLED)    [[ "$v" =~ ^[01]$ ]] && THROTTLED="$v" ;;
            STARTTIME)    [[ "$v" =~ ^[0-9]+$ ]] && SAVED_START="$v" ;;
        esac
    done < "$sf"
}

# Verify PID has not been reused before sending any signal
verify_pid_starttime() {
    local pid="$1" expected_start="$2" s
    { read -r s < "/proc/$pid/stat"; } 2>/dev/null || return 1
    s=${s##*) }
    set -- $s
    [ "${20}" = "$expected_start" ]
}

# Log ancestor chain for forensics (never kills parents)
trace_parent_chain() {
    local cur="$1" depth=0 chain="" pcomm s
    while [ -n "$cur" ] && [ "$cur" -gt 1 ] && [ "$depth" -lt 6 ]; do
        [ -r "/proc/$cur/stat" ] || break
        read -r pcomm < "/proc/$cur/comm" 2>/dev/null || pcomm="unknown"
        chain+="${pcomm}(PID:${cur}) <- "
        read -r s < "/proc/$cur/stat" 2>/dev/null || break
        s=${s##*) }
        set -- $s
        cur="$2"
        ((depth++))
    done
    echo "${chain% <- }"
}

reverse_side_effects() {
    local ARGS="$1" CODES="$2" EXE_PATH="$3"
    ROLLBACK_SUMMARY=""

    if [[ "$CODES" == *"A1"* ]] || [[ "$CODES" == *"A2"* ]]; then
        local BIN_PATH="${EXE_PATH% (deleted)}"
        [ -z "$BIN_PATH" ] && BIN_PATH="${ARGS%% *}"
        if [ -f "$BIN_PATH" ] && [[ "$BIN_PATH" == /tmp/* || "$BIN_PATH" == /var/tmp/* || "$BIN_PATH" == /dev/shm/* ]]; then
            local SAFE_NAME="$(date +%s)_$(basename -- "$BIN_PATH")"
            if [ "$ENFORCE" -eq 1 ]; then
                mv -- "$BIN_PATH" "$QUARANTINE_DIR/$SAFE_NAME" 2>/dev/null
                chmod 000 "$QUARANTINE_DIR/$SAFE_NAME" 2>/dev/null
                ROLLBACK_SUMMARY+="Quarantined payload to quarantine/$SAFE_NAME (chmod 000); "
            else
                ROLLBACK_SUMMARY+="[DRY-RUN] Would quarantine $BIN_PATH -> quarantine/$SAFE_NAME; "
            fi
        fi
    fi

    if [[ "$CODES" == *"D2"* ]]; then
        for RC_FILE in ".bashrc" ".zshrc" ".profile"; do
            if [ -f "$HOME/$RC_FILE" ] && [ -f "$BASELINE_DIR/${RC_FILE}.bak" ] && ! cmp -s "$HOME/$RC_FILE" "$BASELINE_DIR/${RC_FILE}.bak"; then
                ROLLBACK_SUMMARY+="Baseline diff detected on ~/$RC_FILE against .baselines/${RC_FILE}.bak; "
            fi
        done
    fi

    [ -z "$ROLLBACK_SUMMARY" ] && ROLLBACK_SUMMARY="No reversible disk artifacts found."
}

write_user_report() {
    local TS="$1" PID="$2" USER="$3" COMM="$4" ARGS="$5" SCORE="$6" CODES="$7" CONTAIN="$8" ROLLBACK="$9" MANUAL="${10}" PARENTS="${11}"
    local INC_ID="INC-$(date '+%Y%m%d-%H%M%S')-$PID"
    local MODE_LABEL="DRY-RUN"
    [ "$ENFORCE" -eq 1 ] && MODE_LABEL="ENFORCE"

    {
        echo "========================================================================"
        echo "          SENTINELS EDR — SECURITY INCIDENT REPORT ($MODE_LABEL)"
        echo "========================================================================"
        echo "Incident ID   : $INC_ID"
        echo "Timestamp     : $TS"
        echo "Severity      : CRITICAL (Risk Score: ${SCORE} / 100)"
        echo "------------------------------------------------------------------------"
        echo "Process       : $COMM (PID: $PID) | User: $USER"
        echo "Parent Chain  : ${PARENTS:-None}"
        echo "Command       : $ARGS"
        echo "Threat Tags   : $CODES"
        echo "Containment   : $CONTAIN"
        echo "Rollback      : $ROLLBACK"
        echo "Next Step     : $MANUAL"
        echo "========================================================================"
        echo ""
    } >> "$REPORT_FILE"
}

# --- TWO-SAMPLE /proc/<pid>/stat TELEMETRY ---
CLK_TCK=$(getconf CLK_TCK 2>/dev/null || echo 100)
PAGE_KB=$(( $(getconf PAGESIZE 2>/dev/null || echo 4096) / 1024 ))
MEM_TOTAL_KB=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 1)
[ "${MEM_TOTAL_KB:-0}" -lt 1 ] && MEM_TOTAL_KB=1
T1_MS=$(date +%s%3N)

MODE_STR="DRY-RUN (pass --enforce to act)"
[ "$ENFORCE" -eq 1 ] && MODE_STR="ENFORCE"
[ "$QUIET" -eq 0 ] && echo -e "${BLUE}[SENTINELS] Sweep Started at $(date '+%Y-%m-%d %H:%M:%S') | Mode: $MODE_STR | Filter: $TARGET_FILTER${RESET}"

declare -A TICKS1 START1

# Sample 1
for pdir in /proc/[0-9]*; do
    pid=${pdir#/proc/}
    if { read -r s < "$pdir/stat"; } 2>/dev/null; then
        s=${s##*) }
        set -- $s
        TICKS1[$pid]=$(( ${12} + ${13} ))
        START1[$pid]=${20}
    fi
done

sleep 0.5
T2_MS=$(date +%s%3N)
SAMPLE_MS=$(( T2_MS - T1_MS ))
[ "$SAMPLE_MS" -lt 100 ] && SAMPLE_MS=500

# Sample 2 & Evaluation
for pdir in /proc/[0-9]*; do
    PID=${pdir#/proc/}
    [[ "$ANCESTOR_PIDS" == *" $PID "* ]] && continue

    # Read Sample 2 from /proc/$PID/stat
    { read -r s < "$pdir/stat"; } 2>/dev/null || continue
    s=${s##*) }
    set -- $s
    PPID_="$2"
    TICKS2=$(( ${12} + ${13} ))
    START2="${20}"
    RSS_PAGES="${22}"

    # Read comm & cmdline
    read -r COMM < "$pdir/comm" 2>/dev/null || continue
    ARGS=$(tr '\0' ' ' < "$pdir/cmdline" 2>/dev/null)
    ARGS="${ARGS% }"
    EXE_LINK=$(readlink "$pdir/exe" 2>/dev/null)

    # Skip genuine kernel threads (empty cmdline AND no /proc/$PID/exe)
    if [ -z "$ARGS" ] && [ -z "$EXE_LINK" ]; then
        continue
    fi

    # Skip SENTINELS own helper scripts
    if [[ "$COMM" == "proc_mon.sh" || "$COMM" == "sentinel_daemon.sh" ]]; then
        continue
    fi

    # Apply optional target filter
    if [ "$TARGET_FILTER" != "ALL" ] && [[ "$COMM" != *"$TARGET_FILTER"* ]] && [[ "$ARGS" != *"$TARGET_FILTER"* ]]; then
        continue
    fi

    # Single-core %CPU delta (no core division) & %MEM
    CPU=0
    if [ -n "${TICKS1[$PID]}" ] && [ "${START1[$PID]}" = "$START2" ]; then
        DELTA=$(( TICKS2 - TICKS1[$PID] ))
        [ "$DELTA" -gt 0 ] && CPU=$(( (DELTA * 100000) / (CLK_TCK * SAMPLE_MS) ))
    fi
    MEM=$(( (RSS_PAGES * PAGE_KB * 100) / MEM_TOTAL_KB ))

    # Owner UID & Username
    OWNER_UID=""
    while read -r k v _; do
        if [ "$k" = "Uid:" ]; then OWNER_UID="$v"; break; fi
    done < "$pdir/status" 2>/dev/null
    USER_NAME=$(stat -c '%U' "$pdir" 2>/dev/null || echo "${OWNER_UID:-unknown}")

    # Identity-Verified Protection Gate (uses /proc/$PID/exe, not spoofable $COMM/$ARGS)
    if { [[ "$EXE_LINK" =~ $TRUSTED_BIN_PREFIX ]] && [[ "$COMM" =~ $WHITELIST ]]; } || [[ "$EXE_LINK" =~ $TRUSTED_EXE_PATHS ]]; then
        [ "$QUIET" -eq 0 ] && echo -e "${WHITE}[NORMAL]    Score: 000 | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% (Protected)${RESET}"
        continue
    fi

    # ==========================================================================
    # BEHAVIORAL SCORING (A1–E3 + /proc/$PID Telemetry)
    # ==========================================================================
    SCORE=0
    CODES=""
    MANUAL_NOTE="No further user action required."
    FD_TARGETS=$(ls -l "$pdir/fd" 2>/dev/null)

    # --- CATEGORY A: Execution & Evasion ---
    if [[ "$EXE_LINK" =~ ^(/tmp/|/var/tmp/|/dev/shm/) ]] || [[ "$ARGS" =~ (^|[[:space:]])(/tmp/|/var/tmp/|/dev/shm/) ]]; then
        SCORE=$((SCORE + 40)); CODES+="A1:TempExec "
    fi
    if [[ "$ARGS" =~ /\.[a-zA-Z0-9_-]+/ ]] && [[ ! "$ARGS" =~ $SAFE_DOTDIRS ]]; then
        SCORE=$((SCORE + 25)); CODES+="A2:HiddenDir "
    fi
    if [[ "$EXE_LINK" == *"(deleted)"* ]]; then
        SCORE=$((SCORE + 35)); CODES+="A3:FilelessDeleted "
    fi
    # Fixed A4: check $ARGS (not $COMM) for bracketed kernel-thread spoofing
    if [[ "$ARGS" == \[* ]] && [ -n "$EXE_LINK" ]; then
        SCORE=$((SCORE + 50)); CODES+="A4:FakeKernelThread "
    fi
    if [[ "$ARGS" =~ (base64[[:space:]]+-d|xxd[[:space:]]+-r|openssl[[:space:]]+enc) ]]; then
        SCORE=$((SCORE + 35)); CODES+="A5:Obfuscated "
    fi

    # --- CATEGORY B: Network & Remote C2 ---
    if [[ "$ARGS" =~ (/dev/tcp/|/dev/udp/|bash[[:space:]]+-i|sh[[:space:]]+-i|nc[[:space:]]+-e|ncat[[:space:]]+-e) ]]; then
        SCORE=$((SCORE + 60)); CODES+="B1:ReverseShell "
        MANUAL_NOTE="Interactive reverse-shell pattern detected — inspect network sockets."
    elif [[ "$EXE_LINK" =~ ^(/tmp/|/dev/shm/) ]] && [[ "$FD_TARGETS" == *"socket:["* ]]; then
        SCORE=$((SCORE + 50)); CODES+="B1:CovertTempSocket "
        MANUAL_NOTE="Socket opened from temporary directory — check outbound connections."
    fi
    if [[ "$ARGS" =~ (curl|wget)[[:space:]].*\|[[:space:]]*(sh|bash) ]]; then
        SCORE=$((SCORE + 45)); CODES+="B2:PipedDownloader "
    fi
    if [[ "$COMM" =~ ^(nmap|masscan|zmap|tcpdump)$ ]]; then
        SCORE=$((SCORE + 35)); CODES+="B3:ReconSniffer "
    fi
    if [[ "$ARGS" =~ (ssh[[:space:]]+-R|ssh[[:space:]]+-D|chisel|ngrok|socat) ]]; then
        SCORE=$((SCORE + 40)); CODES+="B4:CovertTunnel "
    fi

    # --- CATEGORY C: Resource Hijacking (Single-Core Live Delta) ---
    if [ "$CPU" -ge 90 ] || [ "$MEM" -ge 85 ]; then
        SCORE=$((SCORE + 90)); CODES+="C1:CritResourceLoad "
    elif [ "$CPU" -ge 60 ] || [ "$MEM" -ge 60 ]; then
        SCORE=$((SCORE + 50)); CODES+="C2:ModResourceLoad "
    fi
    if [[ "$ARGS" =~ (xmrig|stratum\+tcp|minerd|cpuminer) ]]; then
        SCORE=$((SCORE + 50)); CODES+="C2:CryptoMiner "
    fi
    if [[ "$ARGS" =~ (dd[[:space:]]+if=/dev/zero|yes[[:space:]]*\>) ]]; then
        SCORE=$((SCORE + 45)); CODES+="C3:DiskFlood "
    fi

    # --- CATEGORY D: Persistence & PrivEsc ---
    if [ "$PPID_" -eq 1 ] && [ "${OWNER_UID:-0}" -ne 0 ] && [[ ! "$EXE_LINK" =~ ^(/usr/|/bin/|/sbin/|/lib/|/snap/|/nix/store/) ]]; then
        SCORE=$((SCORE + 15)); CODES+="D1:OrphanBgProc "
    fi
    if [[ "$ARGS" =~ (crontab|systemctl[[:space:]]+enable) ]] || { [[ "$ARGS" =~ (\.bashrc|\.zshrc|\.profile) ]] && [[ ! "$COMM" =~ ^(vim|vi|nvim|nano|less|more|cat|head|tail|grep|rg|code)$ ]]; }; then
        SCORE=$((SCORE + 30)); CODES+="D2:PersistenceTamper "
        MANUAL_NOTE="Inspect shell RC files and user crontab for unauthorized startup entries."
    fi
    if [[ "$ARGS" =~ (perm[[:space:]]+-4000|perm[[:space:]]+/4000|linpeas|sudo[[:space:]]+-l|chmod[[:space:]]+\+s) ]]; then
        SCORE=$((SCORE + 45)); CODES+="D3:PrivEscProbe "
    fi

    # --- CATEGORY E: Data Theft & Sabotage ---
    if { [[ "$ARGS" =~ (/etc/shadow|id_rsa|authorized_keys|Login\ Data) ]] || [[ "$FD_TARGETS" =~ (/etc/shadow|id_rsa|authorized_keys) ]]; } && [[ ! "$COMM" =~ ^(ssh|scp|sftp|ssh-add|ssh-agent)$ ]]; then
        SCORE=$((SCORE + 50)); CODES+="E1:CredentialAccess "
        MANUAL_NOTE="Sensitive credential/SSH file accessed — verify and rotate keys if unauthorized."
    fi
    if [[ "$ARGS" =~ (xinput|evtest|x11grab|arecord) ]]; then
        SCORE=$((SCORE + 40)); CODES+="E2:SpywareCapture "
    fi
    if [[ "$ARGS" =~ (tar[[:space:]].*/home/.*(/tmp/|/dev/shm/)|zip[[:space:]].*/home/.*(/tmp/|/dev/shm/)|shred[[:space:]]) ]]; then
        SCORE=$((SCORE + 45)); CODES+="E3:DataStagingSabotage "
    fi

    # ==========================================================================
    # MULTI-SWEEP STATE MEMORY (Safe Parser + Starttime Check)
    # ==========================================================================
    STATE_FILE="$STATE_DIR/pid_$PID"
    load_state "$STATE_FILE"
    if [ -n "$SAVED_START" ] && [ "$SAVED_START" != "$START2" ]; then
        PREV_TIER="NORMAL"; SUS_STREAK=0; CLEAN_STREAK=0; THROTTLED=0
    fi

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

    [ "$SCORE" -gt 100 ] && SCORE=100
    [ -z "$CODES" ] && CODES="None"
    TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')

    # ==========================================================================
    # GRADUATED RESPONSE PIPELINE
    # ==========================================================================
    if [ "$SCORE" -ge 90 ]; then
        PARENT_CHAIN=$(trace_parent_chain "$PPID_")
        echo -e "${RED}[CRITICAL]  Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% | Tags: $CODES${RESET}"

        if [ "$ENFORCE" -eq 1 ]; then
            echo -e "${BLUE}[INTERVENE] Terminating PID $PID ($COMM) and capturing forensic snapshot...${RESET}"
            if verify_pid_starttime "$PID" "$START2"; then
                kill -15 "$PID" 2>/dev/null
                sleep 1
                if verify_pid_starttime "$PID" "$START2" && kill -0 "$PID" 2>/dev/null; then
                    kill -9 "$PID" 2>/dev/null
                    KILL_MSG="Force-killed hung PID $PID ($COMM)"
                else
                    KILL_MSG="Gracefully terminated PID $PID ($COMM)"
                fi
            else
                KILL_MSG="Skipped kill: PID $PID exited or was reused before signal"
            fi
        else
            echo -e "${BLUE}[DRY-RUN]   Would terminate PID $PID ($COMM) | Parent chain: ${PARENT_CHAIN:-None}${RESET}"
            KILL_MSG="[DRY-RUN] Would terminate PID $PID ($COMM)"
        fi

        reverse_side_effects "$ARGS" "$CODES" "$EXE_LINK"

        {
            echo "=================================================================="
            echo "[$TIMESTAMP] [CRITICAL] Risk Score: $SCORE/100 (Mode: $MODE_STR)"
            echo "Offender: $COMM (PID: $PID | PPID: $PPID_ | User: $USER_NAME) | Live CPU: ${CPU}% | MEM: ${MEM}%"
            echo "Exe:      ${EXE_LINK:-N/A}"
            echo "Parents:  ${PARENT_CHAIN:-None}"
            echo "Tags:     $CODES"
            echo "Command:  $ARGS"
            echo "--- HARDWARE & MEMORY SNAPSHOT ---"
            get_mem_snapshot
            echo "--- TOP 5 RESOURCE CONSUMERS ---"
            ps -eo pid,user,comm,%mem,%cpu --sort=-%cpu | head -n 6
            echo "--- AUTOMATED INTERVENTION & ROLLBACK ---"
            echo "[$TIMESTAMP] [INTERVENE] $KILL_MSG"
            echo "[$TIMESTAMP] [ROLLBACK]  $ROLLBACK_SUMMARY"
        } >> "$AUDIT_LOG"

        # Safe Auto-Restart (no eval; exact unit/script match)
        if [ "$ENFORCE" -eq 1 ]; then
            for UNIT in "${SYSTEMD_SERVICES[@]}"; do
                if [[ "$COMM" == "$UNIT" ]]; then
                    if sudo -n systemctl restart "$UNIT" 2>/dev/null; then
                        echo -e "${BLUE}[RECOVERY]  Restarted systemd service: $UNIT${RESET}"
                        echo "[$TIMESTAMP] [RECOVERY] Restarted systemd service: $UNIT" >> "$AUDIT_LOG"
                    fi
                fi
            done
            for LOCAL_SVC in "${LOCAL_SERVICES[@]}"; do
                if [[ "$ARGS" == *"$LOCAL_SVC"* ]] && [ -f "$BASE_DIR/$LOCAL_SVC" ]; then
                    nohup python3 "$BASE_DIR/$LOCAL_SVC" --normal >/dev/null 2>&1 &
                    NEW_PID=$!
                    echo -e "${BLUE}[RECOVERY]  Auto-restarted local service: $LOCAL_SVC (New PID: $NEW_PID)${RESET}"
                    echo "[$TIMESTAMP] [RECOVERY] Auto-restarted local service: $LOCAL_SVC (New PID: $NEW_PID)" >> "$AUDIT_LOG"
                fi
            done
        fi

        echo "==================================================================" >> "$AUDIT_LOG"
        write_user_report "$TIMESTAMP" "$PID" "$USER_NAME" "$COMM" "$ARGS" "$SCORE" "$CODES" "$KILL_MSG" "$ROLLBACK_SUMMARY" "$MANUAL_NOTE" "$PARENT_CHAIN"
        rm -f "$STATE_FILE"

    elif [ "$SCORE" -ge 70 ]; then
        echo -e "${YELLOW}[THROTTLE]  Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% | Tags: $CODES${RESET}"
        if [ "$THROTTLED" -eq 0 ]; then
            if [ "$ENFORCE" -eq 1 ] && verify_pid_starttime "$PID" "$START2"; then
                renice +15 -p "$PID" >/dev/null 2>&1
                THROTTLED=1
                echo "[$TIMESTAMP] [THROTTLE] PID $PID ($COMM) Score: $SCORE | Applied renice +15 | Tags: $CODES" >> "$AUDIT_LOG"
            else
                echo "[$TIMESTAMP] [DRY-RUN] [THROTTLE] PID $PID ($COMM) Score: $SCORE | Would apply renice +15 | Tags: $CODES" >> "$AUDIT_LOG"
            fi
        fi
        printf "PREV_TIER=THROTTLE\nSUS_STREAK=%d\nCLEAN_STREAK=0\nTHROTTLED=%d\nSTARTTIME=%s\n" "$SUS_STREAK" "$THROTTLED" "$START2" > "$STATE_FILE"

    elif [ "$SCORE" -ge 40 ]; then
        echo -e "${YELLOW}[SUSPECT]   Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}% | Tags: $CODES${RESET}"
        if [ "$PREV_TIER" = "NORMAL" ]; then
            echo "[$TIMESTAMP] [SUSPECT] PID $PID ($COMM) Score: $SCORE | Tags: $CODES | Cmd: $ARGS" >> "$AUDIT_LOG"
        fi
        printf "PREV_TIER=SUSPECT\nSUS_STREAK=%d\nCLEAN_STREAK=0\nTHROTTLED=%d\nSTARTTIME=%s\n" "$SUS_STREAK" "$THROTTLED" "$START2" > "$STATE_FILE"

    else
        if [ "$THROTTLED" -eq 1 ] && [ "$CLEAN_STREAK" -ge 3 ]; then
            if [ "$ENFORCE" -eq 1 ] && verify_pid_starttime "$PID" "$START2"; then
                renice 0 -p "$PID" >/dev/null 2>&1
                THROTTLED=0
                echo -e "${BLUE}[RECOVERY]  Score: $SCORE | PID: $PID | $COMM normalized -> Priority restored (renice 0)${RESET}"
                echo "[$TIMESTAMP] [RECOVERY] PID $PID ($COMM) normalized -> Restored priority (renice 0)" >> "$AUDIT_LOG"
            fi
        else
            [ "$QUIET" -eq 0 ] && echo -e "${WHITE}[NORMAL]    Score: $SCORE | PID: $PID | $COMM | CPU: ${CPU}% | MEM: ${MEM}%${RESET}"
        fi
        printf "PREV_TIER=NORMAL\nSUS_STREAK=0\nCLEAN_STREAK=%d\nTHROTTLED=%d\nSTARTTIME=%s\n" "$CLEAN_STREAK" "$THROTTLED" "$START2" > "$STATE_FILE"
    fi
done