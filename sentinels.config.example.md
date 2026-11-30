# ==============================================================================
# SENTINELS EDR - Optional Local Machine Configuration
# ==============================================================================
# Place this file in the root of your SENTINELS directory.
# Tip: Commit a copy as 'sentinels.conf.example' and add 'sentinels.conf'
# to your .gitignore so each user's local overrides stay private.

# ------------------------------------------------------------------------------
# 1. EXTRA WHITELISTED PROCESS NAMES (Exact $COMM regex, pipe-separated)
# ------------------------------------------------------------------------------
# Add custom apps, local AI runners, databases, or IDEs that should stay at Score 0.
# Example: EXTRA_WHITELIST="ollama|blender|obs|postgres|mongod"
EXTRA_WHITELIST=""

# ------------------------------------------------------------------------------
# 2. EXTRA TRUSTED DIRECTORIES (Substring regex, pipe-separated)
# ------------------------------------------------------------------------------
# Processes running from these paths will be treated as protected (Score 0).
# Example: EXTRA_TRUSTED_PATHS="/mnt/my_games/|/opt/my_company_tools/"
EXTRA_TRUSTED_PATHS=""

# ------------------------------------------------------------------------------
# 3. CRITICAL SERVICES TO AUTO-RESTART ON INTERVENTION
# ------------------------------------------------------------------------------
# Format: "process_or_script_name:restart_command"
# If SENTINELS terminates a critical process matching the name, it runs the command.
CRITICAL_SERVICES=(
    # "nginx:sudo systemctl restart nginx"
    # "critical_worker.py:python3 critical_worker.py --normal &"
)

# ------------------------------------------------------------------------------
# 4. DAEMON SETTINGS (Used by sentinel_daemon.sh)
# ------------------------------------------------------------------------------
# Seconds between each full process sweep (default: 5)
SWEEP_INTERVAL=5

# Maximum size of logs/live_stream.log in bytes before rotation (default: 5242880 = 5 MB)
MAX_LOG_BYTES=5242880