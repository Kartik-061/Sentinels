# SENTINELS

**Autonomous Linux Endpoint Detection, Response (EDR) & Self-Healing Daemon**

SENTINELS is a lightweight, native Linux process monitor and autonomous recovery engine built for **Linux & Shell Programming (CSET-213)**. Unlike passive log analyzers, SENTINELS continuously samples real-time process telemetry, isolates anomalous or runaway processes, captures forensic hardware snapshots, terminates rogue workloads, and automatically restores critical services.

---

## Architecture

```text
                  ┌─────────────────────────────┐
                  │     sentinel_daemon.sh      │
                  │  (Background Loop / Cron)   │
                  └──────────────┬──────────────┘
                                 │ triggers
                                 ▼
                  ┌─────────────────────────────┐
                  │         proc_mon.sh         │
                  │  Live Telemetry (top/proc)  │
                  └──────────────┬──────────────┘
                                 │
          ┌──────────────────────┼──────────────────────┐
          ▼                      ▼                      ▼
   [TIER 1: NORMAL]      [TIER 2: SUSPECT]     [TIER 3/4: CRITICAL]
   < 60% & Whitelisted   60-89% or /tmp,/shm   >= 90% CPU or MEM
   (Console status)      (Log to audit.log)    (Forensic Snapshot ->
                                                SIGTERM / SIGKILL ->
                                                Service Auto-Recovery)
```

---

## 4-Tier Threat Classification

| Tier | Status | Trigger Condition | Automated Action |
| :--- | :--- | :--- | :--- |
| **Tier 1** | `[NORMAL]` | `< 60%` CPU & MEM, or matched in protected OS/gaming whitelist | Display status; no intervention |
| **Tier 2** | `[SUSPECT]` | `60%–89%` CPU/MEM, or executing from `/tmp/` or `/dev/shm/` | Flag in console and log to `logs/audit.log` |
| **Tier 3** | `[CRITICAL]` | `>= 90%` live single-core CPU or system MEM | Capture `free -h` + top 5 processes forensic snapshot |
| **Tier 4** | `[INTERVENE]` / `[RECOVERY]` | Immediately follows Tier 3 breach | Send `SIGTERM` (escalate to `SIGKILL` after 2s) and auto-restart managed services |

---

## Key Engineering Features

* **Real-Time Interval Telemetry:** Uses `top -b -n 2 -d 0.5` (parsing the second iteration) to measure instantaneous CPU spikes rather than `ps` lifetime averages.
* **Zero-Fork Process Parsing:** Reads process names directly from `/proc/<pid>/comm` and performs numeric truncation with native Bash parameter expansion (`${CPU_RAW%.*}`) to eliminate per-process subshell overhead.
* **Safe, `eval`-Free Self-Healing:** Escalates cleanly from `kill -15` to `kill -9` if a process hangs, then restores affected services from explicit `SYSTEMD_SERVICES` or `LOCAL_SERVICES` allowlists without using `eval`.
* **Dual Scheduling Engine:** `sentinel_daemon.sh` supports both automated 60-second `cron` installation (`install-cron`) and a portable background daemon (`start [seconds]`) for containers and live demos.
* **Clean Forensic Logging:** Strips ANSI escape sequences from `logs/audit.log` for machine-readable post-incident auditing.

---

## Repository Structure

```text
sentinels/
├── proc_mon.sh          # Core live telemetry, 4-tier classification, kill & recovery engine
├── sentinel_daemon.sh   # Daemon controller (start/stop/status) & cron manager
├── critical_worker.py   # Simulated managed service (--normal / --rogue) for recovery testing
├── demo_attack.py       # Controlled threat simulator (--tmp / --cpu / --hijack / --all)
├── logs/                # Runtime logs (audit.log, daemon.log, sentinel.pid) [gitignored]
└── README.md

```

---

## Prerequisites

* **OS:** Linux (tested on Parrot OS, Ubuntu, and GitHub Codespaces)
* **Shell:** Bash 4.0+
* **Standard Utilities:** `top` (`procps`), `ps`, `free`, `awk`, `cron` *(optional, for scheduled mode)*
* **Python:** Python 3.8+ *(for `critical_worker.py` and `demo_attack.py`)*

---

## Quick Start

### 1. Clone and make scripts executable
```bash
git clone [https://github.com/proxCyy/sentinels.git](https://github.com/proxCyy/sentinels.git)
cd sentinels
chmod +x proc_mon.sh sentinel_daemon.sh critical_worker.py demo_attack.py
```

### 2. Run a one-off live scan
```bash
./proc_mon.sh            # Scan all active processes
./proc_mon.sh python3    # Filter scan to matching processes
```

### 3. Manage the background daemon or cron job
```bash
./sentinel_daemon.sh start 60     # Start background daemon (60s interval)
./sentinel_daemon.sh status       # Check daemon & cron status
./sentinel_daemon.sh stop         # Stop background daemon

./sentinel_daemon.sh install-cron # Register 60-second crontab schedule
./sentinel_daemon.sh remove-cron  # Remove crontab schedule
```

---

## Configuration

Thresholds, whitelists, and managed services can be adjusted at the top of `proc_mon.sh`:

* **`SUS_THRESHOLD` / `CRIT_THRESHOLD`:** Default `60%` (Yellow) and `90%` (Red/Blue).
* **`WHITELIST` / `TRUSTED_PATHS`:** Regex allowlists for core OS daemons and trusted directories that are never terminated.
* **`SYSTEMD_SERVICES`:** Array of `systemd` unit names (e.g., `"nginx"`) restarted via `sudo -n systemctl restart` if terminated.
* **`LOCAL_SERVICES`:** Array of local Python worker scripts inside the repo (e.g., `"critical_worker.py"`) respawned in `--normal` mode for portable/containerized demos.

---

## Live Demonstration (Controlled Attack & Recovery)

```bash
# 1. Start the daemon with a fast 4-second demo interval
./sentinel_daemon.sh start 4

# 2. Launch a simulated hijacked critical service (100% CPU loop)
python3 demo_attack.py --hijack

# 3. Wait ~10 seconds, then stop the daemon and inspect the forensic log
sleep 10
./sentinel_daemon.sh stop
cat logs/audit.log
```

Other simulation flags supported by `demo_attack.py`:
* `--tmp` — Launches a benign binary from `/tmp/` to trigger a Tier 2 `[SUSPECT]` alert.
* `--cpu` — Launches an unmanaged 100% CPU loop to trigger Tier 3/4 termination.
* `--all` — Runs all three scenarios simultaneously.

### Verified Forensic Output (`logs/audit.log`)
```text
==================================================================
[2026-11-29 15:21:02] [CRITICAL] SYSTEM ANOMALY DETECTED!
Offender: python3 (PID: 8382 | User: codespa+) | Live CPU: 100.0% | MEM: 0.2%
Command:  /home/codespace/.python/current/bin/python3 /workspaces/sentinels/critical_worker.py --rogue
--- HARDWARE & MEMORY SNAPSHOT ---
               total        used        free      shared  buff/cache   available
Mem:           7.8Gi       1.9Gi       279Mi        65Mi       6.0Gi       5.9Gi
Swap:             0B          0B          0B
--- TOP 5 RESOURCE CONSUMERS ---
    PID USER     COMMAND         %MEM %CPU
   8382 codespa+ python3          0.1 96.9
   1759 codespa+ MainThread       4.2  2.8
   1736 codespa+ MainThread       2.1  0.9
   2065 codespa+ MainThread       1.9  0.5
   2191 codespa+ MainThread       0.8  0.1
--- AUTOMATED INTERVENTION ---
[2026-11-29 15:21:02] [INTERVENE] Gracefully terminated PID 8382 (python3).
[2026-11-29 15:21:02] [RECOVERY] Auto-restarted local service: critical_worker.py (New PID: 8444)
==================================================================
```

---

## Roadmap (Phase 2: Predictive AI Layer)

* **Telemetry Collector (`--collect`):** Export continuous process metrics (`cpu`, `mem`, `threads`, execution path flags) into `logs/telemetry.csv`.
* **Unsupervised Anomaly Detection (`ai_engine/`):** Train a `scikit-learn` **Isolation Forest** model on normal baseline telemetry to flag and terminate stealthy or sub-threshold resource anomalies before they hit 90%.

---

## Contributors

* **Kartikya Motwani**
* **Pratyaksh Mishra**
* **Vaibhav Rawat**

*School of Computer Science Engineering & Technology, Bennett University — CSET-213 (Linux & Shell Programming)*
