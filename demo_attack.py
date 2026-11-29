#!/usr/bin/env python3
"""
Controlled threat simulator for SENTINELS live demonstration.
"""
import argparse
import os
import shutil
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKER_PATH = os.path.join(BASE_DIR, "critical_worker.py")
TMP_PAYLOAD = "/tmp/sentinel_dropper"


def launch_tmp_threat():
    """Tier 2 (Yellow): Suspicious binary executing from /tmp."""
    shutil.copy("/bin/sleep", TMP_PAYLOAD)
    os.chmod(TMP_PAYLOAD, 0o755)
    proc = subprocess.Popen(
        [TMP_PAYLOAD, "30"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    print(f"[DEMO] Launched Tier 2 (/tmp execution)    -> PID {proc.pid} ({TMP_PAYLOAD} 30)")


def launch_cpu_spike():
    """Tier 3 & 4 (Red + Blue): Unmanaged rogue process burning 100%% CPU."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "while True: pass"],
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
    