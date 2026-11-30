# SENTINELS

**Autonomous Linux Endpoint Detection, Behavioral Response (EDR) & Self-Healing Daemon**

SENTINELS is a lightweight, native Linux Endpoint Detection and Response (EDR) system built in Bash using standard OS utilities (`ps`, `awk`, `grep`, `free`, `nproc`, `renice`, `kill`, `stat`, `readlink`, and `systemd`) for **Linux & Shell Programming (CSET-213)**. Instead of passively logging crashes after a failure, SENTINELS continuously scans live processes, computes a cumulative behavioral risk score out of 100, and executes graduated containment, rogue parent neutralization, state rollback, and dual-audience reporting.

---

## Architecture

```text
[Boot: sentinels.service] (systemd auto-start & self-healing)
        │
        ▼
[Loop: sentinel_daemon.sh] ──► (5-sec sweep + 5 MB log rotation)
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ STAGE 1: DISCOVERY & PROTECTION GATE (proc_mon.sh)                      │
│  • Sweeps all live PIDs (ps -eo) or narrows to optional TARGET_FILTER   │
│  • Skips self ($$) & genuine kernel threads ([kworker] with no /exe)    │
│  • Normalizes CPU% across total cores (nproc)                           │
│  • Protected OS daemons (WHITELIST) & games (TRUSTED_PATHS) -> Score 0  │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ (Unprotected processes)
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ STAGE 2: DEEP BEHAVIORAL SCORING (0–100 across A1–E3 + /proc/$PID)      │
│  • Command-line ($ARGS) + live kernel inspection (/proc/$PID/exe & /fd) │
│  • Accumulates weighted risk points across 5 Threat Categories (A–E)    │
│  • Tracks multi-sweep history in RAM (/dev/shm/sentinels_state)         │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │
        ┌───────────────────────────┼───────────────────────────┐
        ▼                           ▼                           ▼
[0–39: WHITE]               [40–89: YELLOW]             [90–100: RED + BLUE]
[NORMAL]                    [SUSPECT] / [THROTTLE]      [CRITICAL] + [INTERVENE]
• Observe only              • 40–69: Log once           • Hardware snapshot (audit.log)
• Auto-unthrottle           • 70–89: renice +15         • Kill child + rogue parent chain
  if clean for 3 sweeps     • +15 PERSIST_3X bonus      • Quarantine / restore baselines
                              if stuck 3+ sweeps        • Restart CRITICAL_SERVICES
                                                        • Generate User Incident Report
```

---

## Graduated 4-Tier Risk Classification

| Tier | Score | Status | Automated Action |
| :--- | :--- | :--- | :--- |
| **Tier 1** | `0–39` | `[NORMAL]` (White) | Observe only. If previously throttled and clean for 3 consecutive sweeps, automatically restores priority (`renice 0`). |
| **Tier 2** | `40–69` | `[SUSPECT]` (Yellow) | Deduplicated alert logged to `logs/audit.log`. Processes remaining suspicious for 3+ sweeps receive a `+15` (`PERSIST_3X`) escalation bonus. |
| **Tier 3** | `70–89` | `[THROTTLE]` (Yellow) | Applies soft containment (`renice +15`) to starve CPU cycles without destroying unsaved user work. |
| **Tier 4** | `90–100` | `[CRITICAL]` / `[INTERVENE]` (Red + Blue) | Captures forensic snapshot, terminates child (`SIGTERM` → `SIGKILL`) and rogue parent chain, quarantines dropped artifacts, rolls back baselines, restarts critical services, and issues a plain-English Incident Report. |

---

## Behavioral Threat Taxonomy (A1–E3 Matrix)

Every unprotected process starts at `SCORE=0` and accumulates weighted risk points (capped at `100`) across five categories:

| Category | Code | Threat Subtype | Detection Signal | Points |
| :--- | :--- | :--- | :--- | :--- |
| **A: Execution & Evasion** | `A1` | Temp / RAM-Disk Execution | `$ARGS` or `/proc/$PID/exe` runs from `/tmp/`, `/var/tmp/`, or `/dev/shm/` | `+40` |
| | `A2` | Hidden Dot-Folder Execution | `$ARGS` executes inside `/.*` outside `TRUSTED_PATHS` | `+25` |
| | `A3` | Fileless / Self-Deleted Binary | `/proc/$PID/exe` resolves to `(deleted)` | `+35` |
| | `A4` | Kernel Thread Masquerading | `$COMM` uses `[...]` brackets yet `/proc/$PID/exe` exists | `+50` |
| | `A5` | Obfuscated Payload | `$ARGS` contains `base64 -d`, `xxd -r`, `openssl enc`, or `exec(` | `+35` |
| **B: Network & C2** | `B1` | Interactive Reverse Shell | `$ARGS` has `/dev/tcp/`, `bash -i`, `nc -e`, or covert `/tmp` socket | `+60` / `+50` |
| | `B2` | Remote Payload Downloader | Runs `curl`, `wget`, or `tftp` (especially piped to `sh`/`bash`) | `+30` |
| | `B3` | Port Scan / Packet Sniffing | `$COMM` matches `nmap`, `masscan`, `zmap`, or `tcpdump` | `+35` |
| | `B4` | Covert Tunnel / Reverse Proxy | `$ARGS` matches `ssh -R`, `ssh -D`, `chisel`, `ngrok`, or `socat` | `+40` |
| **C: Resource Hijacking** | `C1` | Critical Hardware Exhaustion | Normalized CPU `>= 85%` or RAM `>= 85%` | `+50` |
| | `C2` | Moderate Load / Stealth Miner | Normalized load `50%–84%` (`+25`) or `xmrig`/`stratum+tcp` (`+50`) | `+25` / `+50` |
| | `C3` | Disk Exhaustion / Flooding | `$ARGS` runs `dd if=/dev/zero` or `yes >` | `+45` |
| **D: Persistence & PrivEsc** | `D1` | Orphaned Background Process | `PPID == 1` running as non-root outside `/usr/` and `/bin/` | `+15` |
| | `D2` | Autostart / Crontab Tampering | Modifies `crontab`, `systemctl enable`, `.bashrc`, or `.profile` | `+30` |
| | `D3` | Privilege Escalation Probing | Searches `perm -4000`, `linpeas`, `sudo -l`, or `chmod +s` | `+45` |
| **E: Data Theft & Sabotage** | `E1` | Credential / SSH Key Access | Touches `/etc/shadow`, `id_rsa`, `authorized_keys`, or `Login Data` | `+50` |
| | `E2` | Keylogging / Screen Capture | Invokes `xinput`, `evtest`, `x11grab`, or `arecord` | `+40` |
| | `E3` | Mass Archiving / Encryption | Archives `/home/` into `/tmp/` or `/dev/shm/`, or runs `shred` | `+45` |

---

## Key Engineering Features

* **Two-Layer Anti-False-Positive Gate:** Anchors `WHITELIST` to exact binary names (`$COMM`) for core OS daemons and game launchers, while `TRUSTED_PATHS` protects trusted game directories (`/Steam/`, `/steamapps/`, `/Games/`, `/lutris/`, `/heroic/`) at Score 0.
* **Multi-Core CPU Normalization:** Divides Linux per-core `%CPU` by total system cores (`nproc`) so benign single-threaded spikes do not trigger false kills.
* **Kernel-Level `/proc/$PID` Telemetry:** Inspects `/proc/$PID/exe` (to catch self-deleted binaries and spoofed kernel threads) and `/proc/$PID/fd` (to detect covert sockets and unauthorized access to credential files).
* **Multi-Sweep State Memory:** Uses RAM-backed state files in `/dev/shm/sentinels_state` to track persistent threats (`PERSIST_3X`) and automatically unthrottle processes (`renice 0`) once they stay clean for 3 sweeps.
* **Process Tree Neutralization:** Walks up the `PPID` chain (`neutralize_rogue_parents`) to terminate un-whitelisted rogue parent spawners while stopping safely at `PARENT_SAFE_BOUNDARY` (`systemd`, `bash`, terminal emulators).
* **Reversible Rollback & Quarantine:** Moves dropped `/tmp` binaries (`A1`/`A2`) and staged archives (`E3`) into `quarantine/` with `chmod 000`, locks `~/.bashrc` permissions against `.bashrc.sentinels.bak` (`D2`), and restarts affected `CRITICAL_SERVICES`.
* **Dual-Audience Logging & 5 MB Rotation:**
  * `logs/live_stream.log` — Colorized 5-second console feed for `tail -f`, auto-rotated at 5 MB.
  * `logs/audit.log` — Plain-text technical forensics (`free -h`, top 5 CPU consumers, PPID chain, rollback actions).
  * `logs/incident_reports.txt` + `notify-send` — Plain-English security summaries with recommended manual review steps.

---

## Repository Structure

```text
sentinels/
├── proc_mon.sh          # Core behavioral scanner, A1–E3 scorer, containment & rollback engine
├── sentinel_daemon.sh   # Continuous 5-second sweep wrapper & 5 MB log-rotation guard
├── sentinels.service    # Systemd unit file for boot-time launch & automatic self-healing
├── critical_worker.py   # Simulated managed service (--normal / --rogue) for recovery testing
├── demo_attack.py       # Controlled threat simulator (--tmp / --cpu / --hijack / --all)
├── quarantine/          # Isolated malicious payloads & staged archives (chmod 000) [gitignored]
├── logs/                # Runtime logs (live_stream.log, audit.log, incident_reports.txt) [gitignored]
└── README.md
```

---

## Prerequisites

* **OS:** Linux (tested on Parrot OS, Ubuntu, and Arch-based distros)
* **Shell:** Bash 4.0+
* **Standard Utilities:** `ps`, `awk`, `grep`, `free`, `nproc`, `renice`, `kill`, `stat`, `readlink`, `systemd`
* **Optional:** `libnotify-bin` (`notify-send`) for desktop alert pop-ups; Python 3.8+ for `critical_worker.py` and `demo_attack.py`

---

## Quick Start

### 1. Clone and make scripts executable
```bash
git clone https://github.com/proxCyy/sentinels.git ~/programming/projects/sentinels
cd ~/programming/projects/sentinels
chmod +x proc_mon.sh sentinel_daemon.sh critical_worker.py demo_attack.py
```

### 2. Run a one-off live sweep
```bash
./proc_mon.sh            # Sweep all active processes
./proc_mon.sh python3    # Filter sweep to matching processes
```

### 3. Run continuously via systemd (Recommended)
Update `User=` and `ExecStart=` in `sentinels.service` to match your system username, then install and start the service:
```bash
sudo cp sentinels.service /etc/systemd/system/sentinels.service
sudo systemctl daemon-reload
sudo systemctl enable --now sentinels.service
sudo systemctl status sentinels.service
```

### 4. Monitor live telemetry & reports
```bash
tail -f logs/live_stream.log      # Live colorized 5-second sweep feed
cat logs/audit.log                # Technical forensic logs
cat logs/incident_reports.txt     # Plain-English user incident reports
```

---

## Configuration

Core settings can be customized at the top of `proc_mon.sh`:

* **`BASE_DIR`:** Project root path (default: `$HOME/programming/projects/sentinels`).
* **`WHITELIST` / `TRUSTED_PATHS`:** Regex allowlists for protected OS daemons, monitoring tools, and trusted game directories.
* **`PARENT_SAFE_BOUNDARY`:** Protected session/shell boundaries where `neutralize_rogue_parents` stops climbing the `PPID` chain.
* **`CRITICAL_SERVICES`:** Array of `"process_name:restart_command"` entries (e.g., `"nginx:sudo systemctl restart nginx"`) automatically restarted if terminated.

---

## Live Demonstration (Controlled Attack & Recovery)

```bash
# 1. Start the daemon (or ensure sentinels.service is active)
./sentinel_daemon.sh &

# 2. Launch controlled threat simulations
python3 demo_attack.py --tmp      # Triggers A1 (/tmp execution)
python3 demo_attack.py --cpu      # Triggers C1 (high CPU load)
python3 demo_attack.py --hijack   # Triggers hijacked critical_worker.py
python3 demo_attack.py --all      # Runs all three scenarios simultaneously

# 3. Inspect the forensic audit log & user incident report
cat logs/audit.log
cat logs/incident_reports.txt
```

---

## Roadmap (Phase 2: Predictive AI Layer)

* **Telemetry Collector (`--collect`):** Export continuous process metrics (`cpu`, `mem`, `threads`, behavioral flags) into `logs/telemetry.csv`.
* **Unsupervised Anomaly Detection (`ai_engine/`):** Train a `scikit-learn` **Isolation Forest** model on normal baseline telemetry to flag and contain stealthy, sub-threshold anomalies before they reach critical risk scores.

---

## Contributors

* **Kartikya Motwani**
* **Pratyaksh Mishra**
* **Vaibhav Rawat**

*School of Computer Science Engineering & Technology, Bennett University — CSET-213 (Linux & Shell Programming)*