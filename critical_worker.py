#!/usr/bin/env python3
"""
Simulated critical service for SENTINELS auto-recovery testing.
  --normal : Low-CPU healthy background worker
  --rogue  : Simulates a runaway/hijacked process (100% single-core CPU)
"""
import argparse
import signal
import sys
import time


def handle_exit(signum, frame):
    sys.exit(0)


def main():
    signal.signal(signal.SIGTERM, handle_exit)
    signal.signal(signal.SIGINT, handle_exit)

    parser = argparse.ArgumentParser(description="SENTINELS Managed Worker")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--normal", action="store_true", help="Run in healthy low-CPU mode")
    group.add_argument("--rogue", action="store_true", help="Simulate runaway 100%% CPU anomaly")
    parser.add_argument("--timeout", type=int, default=120, help="Auto-exit timeout in seconds for --rogue (default: 120)")
    args = parser.parse_args()

    if args.rogue:
        end = time.monotonic() + args.timeout
        while time.monotonic() < end:
            pass
    else:
        while True:
            time.sleep(2)


if __name__ == "__main__":
    main()
