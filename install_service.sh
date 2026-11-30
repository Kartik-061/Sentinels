#!/bin/bash
set -e

BASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
TEMPLATE="$BASE_DIR/sentinels.service"
TARGET_USER="${SUDO_USER:-$(whoami)}"
SERVICE_DEST="/etc/systemd/system/sentinels.service"

if ! command -v systemctl >/dev/null 2>&1; then
    echo "[ERROR] systemd (systemctl) not detected on this distro."
    echo "        Run ./sentinel_daemon.sh directly or add it to your init system/cron."
    exit 1
fi

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Please run with sudo: sudo ./install_service.sh"
    exit 1
fi

chmod +x "$BASE_DIR/proc_mon.sh" "$BASE_DIR/sentinel_daemon.sh"

sed \
    -e "s|__SENTINELS_USER__|${TARGET_USER}|g" \
    -e "s|__SENTINELS_DIR__|${BASE_DIR}|g" \
    "$TEMPLATE" > "$SERVICE_DEST"

systemctl daemon-reload
systemctl enable --now sentinels.service
echo "[OK] Installed and started sentinels.service for user '$TARGET_USER' at '$BASE_DIR'."
