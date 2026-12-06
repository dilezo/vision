# Roadmap & Scope Tracking

This document tracks **Vision** capabilities, strictly separating:
1. **100% local checks** (no third-party server, no mandatory outbound traffic).
2. **Network / multi-host / external features** scheduled for future releases.

---

## 1. Implemented in v0.2 (100% Local, Linux, Windows & macOS)

- **RAM / Swap, CPU Load, Inodes, OOM & RAID/ZFS/S.M.A.R.T.** ([storage.py](../vision_core/checks/storage.py)): `GlobalMemoryStatusEx` on Windows; `/proc/meminfo`, `os.statvfs("/")`, `os.getloadavg()`, OOM killer log scan (`journalctl`/`dmesg`), `/proc/mdstat`, `zpool status -x`, `smartctl -H` on Linux; `Get-PhysicalDisk` on Windows.
- **NTP Time Sync & OS End-Of-Life (EOL)** ([system.py](../vision_core/checks/system.py)): `timedatectl` / `chronyc` on Linux, `w32tm /query /status` on Windows, plus built-in local EOL lookup (`/etc/os-release` & Windows build).
- **Updates & Pending Reboots** ([updates.py](../vision_core/checks/updates.py)): `apt-get`, `dnf`, `apk`, `Get-HotFix`, `winget`, plus `/var/run/reboot-required` and Windows Update/CBS reboot registry flags.
- **Network Exposure & Firewall Rules** ([network.py](../vision_core/checks/network.py)): `0.0.0.0`/`::` listeners outside whitelist with binary names (`ss`/`netstat` + `tasklist`), host firewall state (`ufw`, `firewalld`, `nftables`, `netsh advfirewall`), and Windows inbound Allow rule count (`Get-NetFirewallRule`), with inbound Block rules overriding Allow rules on the Public profile, and an `sshd` alert on Windows workstations.
- **Cryptography, OpenSSH & PQC Posture** ([crypto.py](../vision_core/checks/crypto.py)): `ssh -V` version audit, generic PQC classification (`CLASSICAL` / `HYBRID` / `HYBRID ENFORCED`) for TLS targets (with optional `starttls`) and SSH (`ssh-audit` / `sshd -T` / `ssh -G`), local certificate expiry (`/etc/letsencrypt/live`, `Cert:\LocalMachine\My`).
- **Databases (Zero Credentials)** ([databases.py](../vision_core/checks/databases.py)): local & Docker DB engine detection + EOL checks (PostgreSQL, MariaDB, MySQL, Redis, MongoDB), `CRITICAL` alert on exposed DB ports (`0.0.0.0`/`::`), read-only config hardening (`redis.conf`, `pg_hba.conf`, `mysqld.cnf`).
- **AppSec (Opt-In + `--sast`)** ([appsec.py](../vision_core/checks/appsec.py)): SCA (`osv-scanner` / `trivy fs`), Secrets (`gitleaks`), IaC/Docker (`trivy config` / `hadolint`), and on-demand SAST (`semgrep` via `--sast`).
- **AI Runtimes, MCP Servers & Skill Scanner** ([ai.py](../vision_core/checks/ai.py)): local AI CLI inventory, exposed inference ports (`11434`, `1234`, `8188`), MCP JSON security audit (hardcoded secrets, plaintext HTTP, shell wrappers, baseline diff), built-in static scanning of agent `SKILL.md`/`.mdc` files (hidden Unicode smuggling, prompt injection, pipe-to-shell RCE, credential exfiltration), and optional wrappers for NVIDIA `skillspector` (`--no-llm`) and `snyk-agent-scan` / `mcp-scan`.
- **OS & Workstation Hardening** ([hardening.py](../vision_core/checks/hardening.py)): file permissions, `sysctl`, LUKS (`lsblk`), Secure Boot (`mokutil`), optional `lynis` on Linux; UAC, RDP/NLA, SMBv1, LSA `RunAsPPL`, UEFI Secure Boot, HVCI (Memory Integrity), and BitLocker (`manage-bde`) on Windows; FileVault (`fdesetup`), SIP (`csrutil`), and Gatekeeper (`spctl`) on macOS.
- **Startup Services & Persistence Baselines** ([persistence.py](../vision_core/checks/persistence.py)): deterministic SHA-256 baselines for startup services (`systemctl list-unit-files` / `winreg Services`), Run keys, scheduled tasks (`schtasks` / `cron.d` / user crons / systemd timers), admins/`sudo`, and SSH `authorized_keys`.
- **Local Backups & Runtime** ([backups.py](../vision_core/checks/backups.py), [runtime.py](../vision_core/checks/runtime.py)): backup freshness, `systemctl --failed`, CrowdSec/Fail2ban, SSH brute-force logs, Defender status, Event 4625, `Automatic` Windows services stopped with an error.
- **Master-Detail HTML Dashboard & Local History** ([html.py](../vision_core/output/html.py), [history.py](../vision_core/history.py)): `Action Required` vs `Visibility` separation, `NOT INSTALLED` status with 1-sentence fixes, rotating `state/history.jsonl`.

---

## 2. Planned for v0.3+ (Network, External Probes & Fleet Mode)

### A. Fleet Mode — Hourly JSON Export & Central Multi-Host Dashboard
- **Design**: reuse the exact JSON output of `vision.py --format json` and push it **hourly** (authenticated HTTPS POST) to a lightweight central collector, or pull it over SSH/WinRM from an admin workstation.
- **Goal**: unified multi-host dashboard (Linux + Windows) highlighting `CRITICAL`/`HIGH` findings, PQC readiness, pending reboots, and certificate expirations across an entire fleet while keeping every host 100% autonomous locally.

### B. External Probes, KEV & Native Alert Connectors
- **CISA KEV prioritization**: cross-reference Trivy CVE IDs with the public CISA Known Exploited Vulnerabilities catalog to flag actively exploited CVEs.
- **External `nmap` probe**: verify real Internet/NAT exposure from a bastion host outside the machine.
- **Remote registry image updates (`Diun`) & `apt` ↔ CVE correlation**: detect newer upstream container digests and map pending OS packages directly to fixed CVEs.
- **Native notification connectors**: Matrix client API, Telegram Bot API, and SMTP (`smtplib`) alongside generic webhooks.
- **Public DNS / RBL & HTTP security headers**: DNSBL checks, SPF/DMARC/DKIM, and HSTS validation for public endpoints.
