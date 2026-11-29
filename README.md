# SENTINELS

**Autonomous Linux Endpoint Detection, Behavioral Response (EDR) & Self-Healing Daemon**

SENTINELS is a lightweight, native Linux Endpoint Detection and Response (EDR) system built in Bash using `/proc` kernel telemetry and standard OS utilities (`stat`, `readlink`, `ps`, `free`, `renice`, `kill`, `flock`, `cron`, `systemd`) for **Linux & Shell Programming (CSET-213)**. It samples real-time single-core process load and behavioral indicators, computes a cumulative risk score (0–100) across the A1–E3 threat matrix, logs forensic snapshots, and executes graduated containment and service recovery.

> **Safety & Scope:** SENTINELS runs in **dry-run mode by default** (logging all detections without modifying or killing processes). Pass `--enforce` to enable `renice`, `SIGTERM`/`SIGKILL`, quarantine, and auto-recovery. When run as an unprivileged user, it inspects and acts only on processes owned by that user.

---

## Architecture

```text
   [sentinels.service / cron / sentinel_daemon.sh start]
                         │ triggers (--quiet [--enforce])
                         ▼
   ┌───────────────────────────────────────────────────────────┐
   │  STAGE 1: TELEMETRY & IDENTITY GATE (proc_mon.sh)         │
   │  • flock single-instance lock + private chmod 700 .state/ │
   │  • Two-sample /proc/<pid>/stat delta (live 1-core %CPU)   │
   │  • Skips self, ancestor chain & kernel threads (no /exe)  │
   │  • Identity verified via /proc/<pid>/exe + owner UID      │
   └─────────────────────────────┬─────────────────────────────┘
                                 │ unprotected processes
                                 ▼
   ┌───────────────────────────────────────────────────────────┐
   │  STAGE 2: BEHAVIORAL SCORING (0–100 across A1–E3)         │
   │  • Inspects /proc/<pid>/cmdline, /exe, /fd, and PPID      │
   │  • Safe key=value multi-sweep state (+15 PERSIST_3X)      │
   └─────────────────────────────┬─────────────────────────────┘
                                 │
        ┌────────────────────────┼────────────────────────┐
        ▼                        ▼                        ▼
   [0–39: NORMAL]         [40–89: SUSPECT/THROTTLE]  [90–100: CRITICAL]
   • Observe only         • 40–69: Log once          • Forensic snapshot
   • Auto-unthrottle      • 70–89: renice +15        • Verify starttime ->
     after 3 clean          (if --enforce)             SIGTERM / SIGKILL
     sweeps                                          • Log parent chain
                                                     • Quarantine / Recover
                                                     • User Incident Report
```

---

## Graduated 4-Tier Risk Classification

| Tier | Score | Status | Automated Action (`--enforce` required for active response) |
| :--- | :--- | :--- | :--- |
| **Tier 1** | `0–39` | `[NORMAL]` | Observe only; restores priority (`renice 0`) after 3 clean sweeps if previously throttled |
| **Tier 2** | `40–69` | `[SUSPECT]` | Deduplicated alert logged to `logs/audit.log`; processes persisting 3+ sweeps receive `+15` (`PERSIST_3X`) |
| **Tier 3** | `70–89` | `[THROTTLE]` | Soft containment (`renice +15`) to starve CPU cycles without destroying unsaved work |
| **Tier 4** | `90–100` | `[CRITICAL]` / `[INTERVENE]` | Captures hardware snapshot & ancestor chain, verifies PID `starttime`, terminates (`SIGTERM` → `SIGKILL`), quarantines `/tmp` drops, restarts allowlisted services, and writes an Incident Report |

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
| **C: Resource Hijacking** | `C1` | Critical Resource Load | Live single-core CPU `>= 90%` or system RAM `>= 85%` | `+90` |
| | `C2` | Moderate Load / Miner | Live CPU/MEM `60%–89%` (`+50`) or `xmrig`/`stratum+tcp` (`+50`) | `+50` |
| | `C3` | Disk Flooding | Matches `dd if=/dev/zero` or `yes >` | `+45` |
| **D: Persistence & PrivEsc** | `D1` | Orphaned Background Proc | `PPID == 1`, non-root, executing outside system/package paths | `+15` |
| | `D2` | Persistence Tampering | `crontab`, `systemctl enable`, or non-editor access to shell RC files | `+30` |
| | `D3` | PrivEsc Probing | `perm -4000`, `linpeas`, `sudo -l`, or `chmod +s` | `+45` |
| **E: Data Theft & Sabotage** | `E1` | Credential Access | Non-SSH access to `/etc/shadow`, `id_rsa`, `authorized_keys`, or `Login Data` | `+50` |
| | `E2` | Spyware Capture | Invokes `xinput`, `evtest`, `x11grab`, or `arecord` | `+40` |
| | `E3` | Data Staging / Sabotage | Archives `/home/` into `/tmp/` or `/dev/shm/`, or runs `shred` | `+45` |

---

## Key Hardening & Engineering Highlights

* **Real-Time `/proc` Telemetry:** Computes single-core `%CPU` from a two-sample `/proc/<pid>/stat` tick delta over measured wall-clock milliseconds instead of `ps` lifetime averages or core-divided metrics.
* **PID-Reuse Protection:** Re-verifies field 20 (`starttime`) of `/proc/<pid>/stat` immediately before sending `renice`, `SIGTERM`, or `SIGKILL`.
* **Spoof-Resistant Whitelisting:** Verifies trusted binaries against `/proc/<pid>/exe` paths rather than process-controlled `$COMM` or `$ARGS` strings.
* **Zero `eval` & Zero `source` of Runtime State:** State files live in a private `chmod 700` `.state/` directory and are parsed strictly as `key=value` pairs; service recovery uses explicit allowlists (`SYSTEMD_SERVICES` / `LOCAL_SERVICES`) instead of `eval`.
* **Safe Forensics:** Logs the full parent process chain (`trace_parent_chain`) without killing ancestor shells/IDEs, strips ANSI escape codes from log files, rotates logs at 5 MB, and prevents overlapping sweeps with `flock`.

---

## Verified Test Results

Measured on Linux (GitHub Codespaces, Bash 5.2, unprivileged user) on the `fix/canonical-edr` build:

| Scenario | Mode | Expected Tier | Measured Score & Tags | Detection Time | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CPU Spinner** (`demo_attack.py --cpu`) | Dry-Run | Tier 4 (`CRITICAL`) | `90` (`C1:CritResourceLoad`) | `0.63s` | Logged forensic snapshot; dry-run preserved process |
| **Hijacked Service** (`demo_attack.py --hijack`) | `--enforce` | Tier 4 + Recovery | `90` (`C1:CritResourceLoad`) | `< 1.0s` | Terminated PID `7737`; auto-respawned healthy PID `7882` (`--normal`) |
| **`/tmp` Execution** (`demo_attack.py --tmp`) | Dry-Run | Tier 2 (`SUSPECT`) | `55` (`A1:TempExec`, `D1:OrphanBgProc`) | `0.58s` | Flagged and logged to `logs/audit.log` |
| **Reverse Shell String** (localhost safe test) | Dry-Run | Tier 2 (`SUSPECT`) | `60` (`B1:ReverseShell`) | `0.60s` | Flagged `bash` PID `11015` without killing |
| **Deleted-Binary Process** (`/tmp/ghost_bin`) | Dry-Run | Tier 3 (`THROTTLE`) | `75` (`A1:TempExec`, `A3:FilelessDeleted`) | `0.60s` | Detected `(deleted)` `/proc/<pid>/exe` link |
| **Benign Dev Workload** (VS Code, Node, Python, shells) | Dry-Run (`--quiet`) | Tier 1 (`NORMAL`) | `0` alerts | `~0.60s` | **0 false positives** across all active processes |

---

## Repository Structure

```text
sentinels/
├── proc_mon.sh            # Core /proc telemetry, A1–E3 scorer, containment & recovery engine
├── sentinel_daemon.sh     # Daemon controller (start/stop/status/cron/foreground) + log rotation
├── sentinels.service      # Portable systemd unit template
├── install_service.sh     # Auto-installer that populates user/path for systemd hosts
├── sentinels.conf.example # Safe key=value local override template
├── critical_worker.py     # Simulated managed service (--normal / --rogue)
├── demo_attack.py         # Controlled threat simulator (--tmp / --cpu / --hijack / --all)
├── logs/                  # Runtime logs (audit.log, daemon.log, incident_reports.txt) [gitignored]
├── .state/                # Private (chmod 700) per-PID sweep memory & flock file [gitignored]
└── quarantine/            # Isolated payloads (chmod 000) [gitignored]
```

---

## Quick Start

```bash
git clone [https://github.com/proxCyy/sentinels.git](https://github.com/proxCyy/sentinels.git)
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

# 4. Optional systemd installation (full Linux hosts)
sudo ./install_service.sh
```

---

## Future Work

* **Predictive Anomaly Layer (`ai_engine/`):** Export continuous process telemetry to CSV and train an unsupervised **Isolation Forest** model (`scikit-learn`) to detect stealthy, sub-threshold anomalies. *(Scoped as post-coursework extension beyond core shell programming.)*

---

## Contributors

* **Kartikya Motwani**
* **Pratyaksh Mishra**
* **Vaibhav Rawat**

*School of Computer Science Engineering & Technology, Bennett University — CSET-213 (Linux & Shell Programming)*