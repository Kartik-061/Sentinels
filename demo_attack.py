#!/usr/bin/env python3
"""
Controlled threat simulator for SENTINELS live demonstration.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKER_PATH = os.path.join(BASE_DIR, "critical_worker.py")
TMP_DIR = "/tmp" if (os.path.isdir("/tmp") and os.access("/tmp", os.W_OK)) else tempfile.gettempdir()
TMP_PAYLOAD = os.path.join(TMP_DIR, "sentinel_dropper")


def prepare_tmp_payload():
    """Create an executable /tmp payload that works across all Linux distros (including BusyBox/NixOS)."""
    if os.path.lexists(TMP_PAYLOAD):
        try:
            os.unlink(TMP_PAYLOAD)
        except OSError:
            pass

    sleep_bin = shutil.which("sleep")
    real_sleep = os.path.realpath(sleep_bin) if sleep_bin else ""

    # Copy native sleep binary unless it is missing or a BusyBox multicall binary
    if sleep_bin and "busybox" not in os.path.basename(real_sleep).lower():
        try:
            shutil.copy2(sleep_bin, TMP_PAYLOAD)
            os.chmod(TMP_PAYLOAD, 0o755)
            return [TMP_PAYLOAD, "30"]
        except OSError:
            pass

    # Universal fallback script if /bin/sleep is unavailable, BusyBox, or busy
    with open(TMP_PAYLOAD, "w", encoding="utf-8") as f:
        f.write(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n")
    os.chmod(TMP_PAYLOAD, 0o755)
    return [TMP_PAYLOAD]


def launch_tmp_threat():
    """Tier 2 (Yellow): Suspicious binary executing from /tmp."""
    cmd = prepare_tmp_payload()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    print(f"[DEMO] Launched Tier 2 (/tmp execution)    -> PID {proc.pid} ({' '.join(cmd)})")


def launch_cpu_spike():
    """Tier 3 & 4 (Red + Blue): Unmanaged rogue process burning 100% CPU."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; end=time.monotonic()+120\nwhile time.monotonic()<end: pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    print(f"[DEMO] Launched Tier 3/4 (Rogue CPU spike) -> PID {proc.pid} (python3 infinite loop)")


def launch_hijacked_service():
    """Tier 3 & 4 + Auto-Recovery: Managed service goes rogue, gets killed & respawned healthy."""
    if not os.path.exists(WORKER_PATH):
        print(f"[ERROR] {WORKER_PATH} not found.")
        sys.exit(1)

    proc = subprocess.Popen(
        [sys.executable, WORKER_PATH, "--rogue"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    print(f"[DEMO] Launched Hijacked Service (Recovery)-> PID {proc.pid} (critical_worker.py --rogue)")


def main():
    parser = argparse.ArgumentParser(description="SENTINELS Controlled Threat Simulator")
    parser.add_argument("--tmp", action="store_true", help="Trigger Yellow alert (/tmp execution)")
    parser.add_argument("--cpu", action="store_true", help="Trigger Red+Blue kill (100%% CPU spike)")
    parser.add_argument("--hijack", action="store_true", help="Trigger Red+Blue kill + Auto-Restart")
    parser.add_argument("--all", action="store_true", help="Launch all three test scenarios")
    args = parser.parse_args()

    if not any([args.tmp, args.cpu, args.hijack, args.all]):
        parser.print_help()
        sys.exit(1)

    if args.all or args.tmp:
        launch_tmp_threat()
    if args.all or args.cpu:
        launch_cpu_spike()
    if args.all or args.hijack:
        launch_hijacked_service()

    print("\n[DEMO] Threats active. Watch SENTINELS respond in logs/audit.log.")


if __name__ == "__main__":
    main()
