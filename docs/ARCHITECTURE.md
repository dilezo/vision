# Architecture & Living Specification

This document defines the technical boundaries and architecture of **Vision** (**v0.2.0**), adhering to a strict core principle: **zero pip dependencies, zero exposed listening ports, and 100% local-first analysis by default**.

## 1. Exact Project Boundaries

| Domain | Delegated Tools (Standard) | Vision Value-Add |
| :--- | :--- | :--- |
| **System & Time** | `platform`, `shutil`, `/etc/os-release`, `timedatectl`/`chronyc`/`w32tm` | Disk usage thresholds, OS End-Of-Life (EOL) lookup, NTP sync verification across Linux & Windows. |
| **Storage & Memory** | `GlobalMemoryStatusEx`, `/proc/meminfo`, `statvfs`, `os.getloadavg`, `journalctl`/`dmesg`, `mdadm`, `zpool`, `smartctl`, `Get-PhysicalDisk` | RAM/Swap pressure, Linux inode exhaustion, CPU load spikes, OOM Killer detection, RAID/ZFS/S.M.A.R.T. health. |
| **Updates & Reboots** | `apt-get`, `dnf`, `apk`, `Get-HotFix`, `winget`, `/var/run/reboot-required`, Windows `winreg` | Unified Linux + Windows update visibility, security vs general updates, pending reboot flags. |
| **Network Exposure** | `ss -tulpn`, `netstat -ano` + `tasklist`, `ufw`, `firewall-cmd`, `nft`, `netsh advfirewall`, `Get-NetFirewallRule` | Detects `0.0.0.0`/`::` sockets outside whitelist with binary names + firewall status (Allow rules minus overriding Block rules) + diff tracking; flags an OpenSSH server (`sshd`) on Windows workstations despite the whitelist. |
| **Cryptography & PQC** | `openssl`, Python `ssl`, `ssh -V`, `ssh -G` / `sshd -T`, `ssh-audit`, `sshd_config`, `Cert:\LocalMachine\My` | OpenSSH version check, generic PQC classification (`CLASSICAL` / `HYBRID` / `HYBRID ENFORCED`), local & TLS cert expiry. |
| **Databases** | `postgres`, `psql`, `mariadbd`, `mysqld`, `redis-server`, `mongod`, `docker ps`, read-only DB configs | Credential-free engine inventory, EOL detection, `CRITICAL` alert on exposed DB ports (`0.0.0.0`), config checks. |
| **CVE (OS & Images)** | `trivy` | Strict `--severity HIGH,CRITICAL --ignore-unfixed` filter, aggregated per target, `NOT INSTALLED` status if absent. |
| **Containers** | `docker ps`, `docker inspect` | Catches containers binding `0.0.0.0` (bypassing UFW) and `--privileged` flags. |
| **AppSec (Opt-In)** | `osv-scanner`, `trivy fs`, `gitleaks`, `trivy config`, `hadolint`, `semgrep` (`--sast`) | Scans configured local repos for vulnerable dependencies (SCA), secret leaks, IaC issues, and on-demand SAST. |
| **AI, MCP & Skills** | `ollama`, `claude`, `codex`, `gemini`, `agy`, `lms`, `vllm`, MCP JSONs, `SKILL.md` / `.mdc` | Inventories AI CLIs, checks exposed inference ports (`11434`, `1234`, `8188`), audits MCP secrets/HTTP/shell wrappers, and scans skills for prompt injection, hidden Unicode, RCE, and exfiltration. |
| **Local Hardening** | `os.stat`, `/proc/sys`, `lsblk`, `mokutil`, `lynis`, `winreg`, `manage-bde` | Critical file perms, ASLR/sysctl, LUKS/Secure Boot on Linux; UAC, RDP/NLA, SMBv1, LSA `RunAsPPL`, Secure Boot, HVCI, BitLocker on Windows. |
| **Persistence** | `/etc/passwd`, `/etc/group`, `authorized_keys`, `/etc/cron.d`, `/var/spool/cron`, `systemctl`, `winreg`, `net localgroup`, `schtasks` | Deterministic SHA-256 baselines for startup services, Run keys, scheduled tasks, admins/sudoers, and SSH keys to catch drift in `--diff`. |
| **Local Backups** | `os.walk` / `os.stat` | Verifies presence, non-zero size, and freshness (`max_age_hours`) on configured backup directories. |
| **Runtime & IDS** | `systemctl --failed`, `cscli`, `fail2ban-client`, `journalctl`, `Get-MpComputerStatus`, Event 4625, `Win32_Service` | Unified service health, endpoint protection, and authentication failure summary without an open daemon. |

## 2. Repository Structure

```text
vision.py                  # CLI entrypoint (--format, --diff, --check, --sast, --info, --list-modules)
config.example.json        # Default configuration template
vision_core/
  models.py                # Severity (incl. NOT INSTALLED), Finding, CheckResult, Report
  config.py                # JSON config loader with deep-merge defaults
  runner.py                # Safe subprocess wrapper (shell=False, timeout, stdin=DEVNULL, cwd=); prefetch_cmds() background prefetch; which() also finds WinGet Links/Packages & MSI tools not yet on PATH
  diff.py                  # Baseline comparison against state/last_report.json
  history.py               # Rotating local scan history (state/history.jsonl)
  checks/
    system.py              # OS metadata, disks, OS EOL, NTP sync
    storage.py             # RAM/Swap, inodes, CPU load, OOM killer, RAID/ZFS/SMART/PhysicalDisk
    updates.py             # apt/dnf/apk, Get-HotFix, winget, pending reboots
    network.py             # Listening sockets, PID->exe, firewall status & inbound rules
    crypto.py              # OpenSSH version, PQC posture (CLASSICAL/HYBRID/ENFORCED), local & TLS certs
    databases.py           # Local & Docker DB engines, EOL, exposed ports, config hardening
    cve.py                 # Filtered Trivy JSON wrapper
    containers.py          # Docker exposed ports + --privileged audit
    appsec.py              # Opt-in SCA, Secrets, IaC + on-demand --sast
    ai.py                  # AI runtimes, exposed inference ports, MCP audit, skill vulnerability scanner
    hardening.py           # Linux & Windows baseline OS & workstation hardening
    persistence.py         # Startup services, Run keys, tasks/crons, admins/sudo/SSH baselines
    backups.py             # Local backup freshness check
    runtime.py             # Systemd failed, CrowdSec/Fail2ban, Defender, Event 4625, Win32 services stopped with an error
  output/
    console.py             # Local terminal dashboard (ANSI auto, ASCII-safe)
    html.py                # Standalone Master-Detail HTML dashboard (Action Required vs Visibility)
    progress.py            # stderr TTY-only spinner: 'Scanning [done/N done] <running modules>... Ns' while checks run
deploy/
  linux/                   # install.sh, vision.service, vision.timer
  windows/                 # run-vision.ps1, register-task.ps1
```

## 3. Module Contract

Every module in `vision_core/checks/<name>.py` exposes `run_check(config: dict) -> CheckResult` and follows 5 rules:

1. **Graceful degradation**: never crash on missing binaries or unprivileged runs; return `Severity.NOT_INSTALLED` (missing optional CLI) or `Severity.OK` with an `INFO` note.
2. **Deterministic `Finding.id`**: sort lists before hashing so `diff.py` never generates false-positive diffs.
3. **Bounded timeouts**: pass explicit `timeout` values to `vision_core.runner.run_cmd()`.
4. **Zero unsolicited network traffic**: no outbound connection unless remote targets (`crypto.tls_targets`) are explicitly configured.
5. **Thread-safe**: `vision.py` runs up to 6 modules concurrently (`ThreadPoolExecutor`, report order = registry order). Never `os.chdir()` or mutate `os.environ`; pass `cwd=` to `run_cmd()`. Independent read-only commands can be started early with `runner.prefetch_cmds([(args, timeout), ...])`: the later `run_cmd(args)` with identical args returns the prefetched result.

## 4. JSON Output Schema (`--format json`)

- `version`, `timestamp` (UTC ISO-8601), `hostname`, `os_name`, `os_version`, `platform`
- `summary`: `overall_status`, `counts` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `NOT INSTALLED`), `checks_run`
- `checks[]`: `name`, `category`, `status`, `summary`, `tool_used`, `available`, `findings[]`, `metadata`
- `diff` (when enabled or previous state exists): `has_previous`, `previous_timestamp`, `added[]`, `resolved[]`, `unchanged_count`

> This JSON schema is intentionally stable so future **Fleet Mode** (hourly push/pull to a central dashboard) can ingest it directly.
