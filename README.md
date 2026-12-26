# SENTINELS

**Autonomous Linux Endpoint Detection, Behavioral Response (EDR) & Self-Healing Daemon**

SENTINELS is a lightweight, native Linux Endpoint Detection and Response (EDR) system built in Bash using `/proc` kernel telemetry and standard OS utilities (`stat`, `readlink`, `ps`, `free`, `renice`, `kill`, `flock`, `sha256sum`, `cron`, `systemd`) for **Linux & Shell Programming (CSET-213)**. It samples real-time single-core process load and behavioral indicators, computes a cumulative risk score (0–100) across the A1–E3 threat matrix, monitors persistence files via SHA-256 hashing, logs forensic snapshots, and executes graduated containment and service recovery.

[![ShellCheck](https://github.com/Kartik-061/Sentinels/actions/workflows/shellcheck.yml/badge.svg)](https://github.com/Kartik-061/Sentinels/actions/workflows/shellcheck.yml)

> **Safety & Scope:** SENTINELS runs in **dry-run mode by default** (logging detections without modifying or killing processes). Pass `--enforce` to enable `renice`, `SIGTERM`/`SIGKILL`, quarantine, and auto-recovery. When run as an unprivileged user (`EUID != 0`), it strictly filters to processes owned by that UID (`OWNER_UID == EUID`).

---

## Architecture

```text
   [sentinels.service / cron / sentinel_daemon.sh start]
                         │ triggers (--quiet [--enforce])
                         ▼
   ┌───────────────────────────────────────────────────────────┐
   │  STAGE 1: TELEMETRY, FIM & IDENTITY GATE (proc_mon.sh)    │
   │  • flock single-instance lock (FD 9) + chmod 700 .state/  │
   │  • Every-sweep SHA-256 FIM on ~/.bashrc, ~/.profile,      │
   │    ~/.ssh/authorized_keys, and crontab -l                 │
   │  • Two-pass fast /proc/<pid>/stat sampling (live 1-core)  │
   │  • Owner UID filter + anchored /proc/<pid>/exe gate       │
   │    (temp dirs /tmp, /var/tmp, /dev/shm never trusted)     │
   └─────────────────────────────┬─────────────────────────────┘
                                 │ unprotected user processes
                                 ▼
   ┌───────────────────────────────────────────────────────────┐
   │  STAGE 2: BEHAVIORAL SCORING (0–100 across A1–E3)         │
   │  • Inspects /proc/<pid>/cmdline, /exe, /fd, and PPID      │
   │  • Safe key=value state: sustained-load counter (6x hot)  │
   │    and persistence escalation (+15 PERSIST_3X)            │
   └─────────────────────────────┬─────────────────────────────┘
                                 │
        ┌────────────────────────┼────────────────────────┐
        ▼                        ▼                        ▼
   [0–39: NORMAL]         [40–89: SUSPECT/THROTTLE]  [90–100: CRITICAL]
   • Observe only         • 40–69: Log once          • Forensic snapshot
   • Auto-unthrottle      • 70–89: renice +15        • Verify starttime ->
     after 3 clean          (if --enforce)             SIGTERM / SIGKILL
     sweeps               • Burst CPU >=90% stays    • Log parent chain
                            throttled until 6        • Quarantine / Recover
                            consecutive hot sweeps     (FD 9 closed)
                                                     • User Incident Report
```

---

## Graduated 4-Tier Risk Classification

| Tier | Score | Status | Automated Action (`--enforce` required for active response) |
| :--- | :--- | :--- | :--- |
| **Tier 1** | `0–39` | `[NORMAL]` | Observe only; restores priority (`renice 0`) after 3 clean sweeps if previously throttled |
| **Tier 2** | `40–69` | `[SUSPECT]` | Deduplicated alert logged to `logs/audit.log`; non-resource suspects persisting 3+ sweeps receive `+15` (`PERSIST_3X`) |
| **Tier 3** | `70–89` | `[THROTTLE]` | Soft containment (`renice +15`); resource-only spikes (`>= 90%`) stay in Tier 3 until 6 consecutive hot sweeps (~30s at 5s interval) |
| **Tier 4** | `90–100` | `[CRITICAL]` / `[INTERVENE]` | Captures hardware snapshot & ancestor chain, verifies PID `starttime`, terminates (`SIGTERM` → `SIGKILL`), quarantines `/tmp` drops, restarts allowlisted services only if termination succeeded, and writes an Incident Report |

---

## Behavioral Threat Taxonomy (A1–E3 Matrix)

| Category | Code | Threat Subtype | Detection Signal | Points |
| :--- | :--- | :--- | :--- | :--- |
| **A: Execution & Evasion** | `A1` | Temp / RAM-Disk Exec | `/proc/<pid>/exe` or args run from `/tmp/`, `/var/tmp/`, or `/dev/shm/` | `+40` |
| | `A2` | Hidden Dot-Folder Exec | Executes inside `/.*` outside safe tool dirs (`.venv`, `.local`, `.vscode`, etc.) | `+25` |
| | `A3` | Fileless / Deleted Binary | `/proc/<pid>/exe` resolves to `(deleted)` | `+35` |
| | `A4` | Kernel Thread Masquerading | `$ARGS` uses `[...]` brackets while `/proc/<pid>/exe` exists | `+50` |
| | `A5` | Obfuscated Payload | Command contains `base64 -d`, `xxd -r`, or `openssl enc` | `+35` |
| **B: Network & C2** | `B1` | Reverse Shell / Covert Socket | `/dev/tcp/`, `bash -i`, `nc -e`, or socket FD from `/tmp/` or `/dev/shm/` | `+60` / `+50` |
| | `B2` | Piped Remote Downloader | `curl` or `wget` piped directly into `sh` / `bash` | `+45` |
| | `B3` | Recon / Sniffing | Process matches `nmap`, `masscan`, `zmap`, or `tcpdump` | `+35` |
| | `B4` | Covert Tunnel / Proxy | Matches `ssh -R`, `ssh -D`, `chisel`, `ngrok`, or `socat` | `+40` |
| **C: Resource Hijacking** | `C1` | Sustained Critical Load | Live 1-core CPU `>= 90%` or process RSS share `>= 85%` (burst: `+70`; 6x sustained or paired with another tag: `+90`) | `+70` / `+90` |
| | `C2` | Moderate Load / Miner | Live CPU/MEM `60%–89%` (`+50`) or `xmrig`/`stratum+tcp` (`+50`) | `+50` |
| | `C3` | Disk Flooding | Matches `dd if=/dev/zero` or `yes >` | `+45` |
| **D: Persistence & PrivEsc** | `D1` | Orphaned Background Proc | `PPID == 1`, non-root, executing outside system/package paths | `+15` |
| | `D2` | Persistence Tampering | `crontab`, `systemctl enable`, non-editor shell RC access, plus every-sweep SHA-256 FIM alerts | `+30` |
| | `D3` | PrivEsc Probing | `perm -4000`, `linpeas`, `sudo -l`, or `chmod +s` | `+45` |
| **E: Data Theft & Sabotage** | `E1` | Credential Access | Non-SSH access to `/etc/shadow`, `id_rsa`, `authorized_keys`, or `Login Data` | `+50` |
| | `E2` | Spyware Capture | Invokes `xinput`, `evtest`, `x11grab`, or `arecord` | `+40` |
| | `E3` | Data Staging / Sabotage | Archives `/home/` into `/tmp/` or `/dev/shm/`, or runs `shred` | `+45` |

---

## Key Hardening & Engineering Highlights

* **Two-Pass Fast `/proc` Telemetry:** Captures all `/proc/<pid>/stat` ticks in two tight read-only passes bracketed by `T1_MS`/`T2_MS` before scoring, eliminating sweep-duration CPU inflation on busy hosts.
* **Sustained-Load Guard:** Short CPU bursts (compiles, scripts) are throttled (`+70`) rather than killed immediately; resource-only processes escalate to `CRITICAL` (`+90`) only after 6 consecutive hot sweeps (~30s).
* **PID-Reuse & Honest Kill Verification:** Re-verifies `/proc/<pid>/stat` field 20 (`starttime`) before every signal and after `SIGTERM`/`SIGKILL`; auto-recovery runs only when termination actually succeeds and closes FD 9 (`9>&-`) so respawned workers never hold the `flock` lock.
* **Spoof-Resistant Whitelisting:** Anchors trusted paths to `^`, excludes `/tmp/`, `/var/tmp/`, and `/dev/shm/` from ever passing the protection gate, skips own helper children by `PPID == $$`, and enforces `OWNER_UID == EUID` when non-root.
* **Zero `eval` & Zero `source` of Runtime State:** State files live in a private `chmod 700` `.state/` directory parsed strictly as `key=value`; `audit.log`, `incident_reports.txt`, and `daemon.log` all strip ANSI codes and rotate at 5 MB.

---

## Measured Test Results

Measured on Linux (GitHub Codespaces, Bash 5.2, unprivileged user) on the `fix/hardening-v2` build (5 consecutive runs per scenario where applicable):

| Scenario | Mode | Expected Tier | Measured Score & Tags | Sweep Time (`min / mean / max`) | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CPU Spinner** (`demo_attack.py --cpu`, 120s timeout) | Dry-Run | Tier 3 → Tier 4 (sweep 6) | `70` (`BurstLoad 5/6`) → `90` (`SustainedCritLoad 6x`) | `597 / 602 / 615 ms` | Throttled sweeps 1–5; escalated to `CRITICAL` on sweep 6 |
| **Hijacked Service** (`demo_attack.py --hijack`) | `--enforce` | Tier 4 + Recovery | `90` (`SustainedCritLoad 6x`) | 6 sweeps | Terminated PID `10047`; respawned healthy PID `10589` (`--normal`); post-recovery lock check passed |
| **`/tmp` Execution** (`demo_attack.py --tmp`) | Dry-Run | Tier 2 → Tier 3 (`PERSIST_3X`) | `55` → `70` (`A1`, `D1`, `PERSIST_3X`) | `586 / 590 / 599 ms` | Flagged and escalated after 3 sweeps |
| **Reverse Shell String** (localhost safe test) | Dry-Run | Tier 2 → Tier 3 (`PERSIST_3X`) | `60` → `75` (`B1:ReverseShell`, `PERSIST_3X`) | `592 / 592 / 594 ms` | Flagged `bash` PID `8374` without killing |
| **Deleted-Binary Process** (`/tmp/ghost_bin`) | Dry-Run | Tier 3 → Tier 4 (`PERSIST_3X`) | `75` → `90` (`A1`, `A3`, `PERSIST_3X`) | `597 / 614 / 629 ms` | Detected `(deleted)` exe + logged full parent chain |
| **Whitelist Evasion** (`/tmp/Games/sneaky_bin`) | Dry-Run | Tier 2 (`SUSPECT`) | `40` (`A1:TempExec`) | `< 600 ms` | Temp path blocked from passing `TRUSTED_EXE_PATHS` |
| **Benign Dev Workload** (idle VS Code Server, Node, Python, Bash — single `--quiet` sweep) | Dry-Run | Tier 1 (`NORMAL`) | `0` alerts | `~590 ms` | **0 false positives** (for heavier desktop/compile testing, run a 10-min `--enforce` soak test in a VM) |

---

## Repository Structure

```text
sentinels/
├── proc_mon.sh            # Core /proc telemetry, FIM, A1–E3 scorer, containment & recovery
├── sentinel_daemon.sh     # Daemon controller (start/stop/status/cron/foreground) + log rotation
├── sentinels.service      # Portable systemd unit template (do not enable PrivateTmp=)
├── install_service.sh     # Auto-installer that populates user/path for systemd hosts
├── sentinels.conf.example # Safe key=value local override template
├── critical_worker.py     # Simulated managed service (--normal / --rogue with 120s timeout)
├── demo_attack.py         # Controlled threat simulator (--tmp / --cpu / --hijack / --all)
├── logs/                  # Runtime logs (audit.log, daemon.log, incident_reports.txt) [gitignored]
├── .state/                # Private (chmod 700) per-PID state, FIM hashes & flock file [gitignored]
└── quarantine/            # Isolated payloads (chmod 000) [gitignored]
```

---

## Quick Start

```bash
git clone https://github.com/Kartik-061/Sentinels.git
cd sentinels
chmod +x proc_mon.sh sentinel_daemon.sh install_service.sh critical_worker.py demo_attack.py

# 1. Safe dry-run scan (default — logs only, never kills)
./proc_mon.sh
./proc_mon.sh --quiet          # Print alerts only

# 2. Active enforcement scan (test in a VM/container)
./proc_mon.sh --enforce

# 3. Daemon & cron controls
./sentinel_daemon.sh start 5            # Background daemon (dry-run, 5s interval)
./sentinel_daemon.sh start 5 --enforce  # Background daemon (active enforcement)
./sentinel_daemon.sh status
./sentinel_daemon.sh stop
./sentinel_daemon.sh install-cron       # 60-second crontab (dry-run)
./sentinel_daemon.sh remove-cron

# 4. Optional systemd installation (full Linux hosts; defaults to dry-run)
sudo ./install_service.sh
```

## Limitations
- Run and tested as an unprivileged user only.
- Risk weights were tuned on demo scenarios.
- Not tested against real malware.
- Only a limited check against normal workloads.
- Use --enforce only inside a VM.

---

## Future Work

* **Predictive Anomaly Layer (`ai_engine/`):** Export continuous process telemetry to CSV and train an unsupervised **Isolation Forest** model (`scikit-learn`) to detect stealthy, sub-threshold anomalies. *(Scoped as post-coursework extension beyond core shell programming.)*

---


## Contributors

* **Kartikya Motwani** (@Kartik-061)
* **Vaibhav Rawat** (@notproxyy)
* **Pratyaksh Mishra** (@drath1400)

*School of Computer Science Engineering & Technology, Bennett University — CSET-213 (Linux & Shell Programming)*
