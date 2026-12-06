# Roadmap & Scope Tracking

This document tracks **Vision** capabilities, strictly separating:
1. **100% local checks** (no third-party server, no mandatory outbound traffic).
2. **Network / multi-host / external features** scheduled for future releases.

---

## 1. Implemented in v0.2 (100% Local, Linux, Windows & macOS)

- **RAM / Swap, CPU Load, Inodes, OOM & RAID/ZFS/S.M.A.R.T.** ([storage.py](../vision_core/checks/storage.py)): `GlobalMemoryStatusEx` on Windows; `/proc/meminfo`, `os.statvfs("/")`, `os.getloadavg()`, OOM killer log scan (`journalctl`/`dmesg`), `/proc/mdstat`, `zpool status -x`, `smartctl -H` on Linux; `Get-PhysicalDisk` on Windows; `vm_stat`, `diskutil info /`, and `getloadavg()` on macOS.
- **NTP Time Sync & OS End-Of-Life (EOL)** ([system.py](../vision_core/checks/system.py)): `timedatectl` / `chronyc` on Linux, `w32tm /query /status` on Windows, `timed` on macOS, plus built-in local EOL lookup (`/etc/os-release`, Windows build, and macOS version).
- **Updates & Pending Reboots** ([updates.py](../vision_core/checks/updates.py)): `apt-get`, `dnf`, `apk`, `Get-HotFix`, `winget`, `softwareupdate`, `brew`, plus `/var/run/reboot-required` and Windows Update/CBS reboot registry flags.
- **Network Exposure & Firewall Rules** ([network.py](../vision_core/checks/network.py)): `0.0.0.0`/`::` listeners outside whitelist with binary names (`ss`/`netstat` + `tasklist`, `lsof` on macOS), host firewall state (`ufw`, `firewalld`, `nftables`, `netsh advfirewall`, `socketfilterfw`), and Windows inbound Allow rule count (`Get-NetFirewallRule`), with inbound Block rules overriding Allow rules on the Public profile, and an `sshd` alert on Windows workstations.
- **Cryptography, OpenSSH & PQC Posture** ([crypto.py](../vision_core/checks/crypto.py)): `ssh -V` version audit, generic PQC classification (`CLASSICAL` / `HYBRID` / `HYBRID ENFORCED`) for TLS targets (with optional `starttls`) and SSH (`ssh-audit` / `sshd -T` / `ssh -G`), local certificate expiry (`/etc/letsencrypt/live`, `Cert:\LocalMachine\My`), and private key cipher/permission audits.
- **Databases (Zero Credentials)** ([databases.py](../vision_core/checks/databases.py)): local & Docker DB engine detection + EOL checks (PostgreSQL, MariaDB, MySQL, Redis, MongoDB), `CRITICAL` alert on exposed DB ports (`0.0.0.0`/`::`), read-only config hardening (`redis.conf`, `pg_hba.conf`, `mysqld.cnf`).
- **AppSec (Opt-In + `--sast`)** ([appsec.py](../vision_core/checks/appsec.py)): SCA (`osv-scanner` / `trivy fs`), Secrets (`gitleaks`), IaC/Docker (`trivy config` / `hadolint`), and on-demand SAST (`semgrep` via `--sast`).
- **AI Runtimes, MCP Servers & Skill Scanner** ([ai.py](../vision_core/checks/ai.py)): local AI CLI inventory, exposed inference ports (`11434`, `1234`, `8188`), MCP JSON security audit (hardcoded secrets, plaintext HTTP, shell wrappers, baseline diff), built-in static scanning of agent `SKILL.md`/`.mdc` files (hidden Unicode smuggling, prompt injection, pipe-to-shell RCE, credential exfiltration), and optional wrappers for NVIDIA `skillspector` (`--no-llm`) and `snyk-agent-scan` / `mcp-scan`.
- **Browser Posture, Forced Policies & Proxies** ([browsers.py](../vision_core/checks/browsers.py)): cross-platform Chrome/Chromium/Edge/Brave/Firefox extension inventory with SHA-256 baseline diffing and high-risk permission flagging (`<all_urls>`, `nativeMessaging`, `debugger`, `proxy`, `webRequestBlocking`), forced enterprise/adware policies (`ExtensionInstallForcelist`, `ProxyServer`, `ProxyPacUrl`), and active WinINET/PAC/environment proxy detection (with credential redaction).
- **OS, Boot/Kernel/Partitions, Governance & Opt-In Compliance Scanners** ([hardening.py](../vision_core/checks/hardening.py)):
  - *Native controls*: file permissions, `sysctl`, `/tmp` sticky bit, empty `/etc/shadow` hashes, LUKS (`lsblk`), Secure Boot (`mokutil`), UEFI/BIOS mode, TPM presence, kernel `lockdown` & `tainted`, GRUB password check, default `systemd` target, `lsblk` partitions baseline, `realm`/`sssd`/config agents, PAM `pwquality`/`login.defs` on Linux; UAC, RDP/NLA, SMBv1, LSA `RunAsPPL`, UEFI Secure Boot, HVCI, BitLocker (`manage-bde`), `bcdedit` integrity flags, TPM 2.0 (`Get-Tpm`), VBS/Credential Guard, Kernel DMA protection, `Get-Partition` hidden/EFI/recovery baseline, informative CPU clock, `dsregcmd`, GPO policy keys, `net accounts`, Family Safety (`WpcMonSvc`), `Guest`/`PasswordRequired`/`PasswordNeverExpires` on Windows; FileVault (`fdesetup`), SIP (`csrutil`), and Gatekeeper (`spctl`) on macOS.
  - *Opt-in CLI scanners*: `Lynis` (`run_lynis`) and `OpenSCAP` (`oscap`, `run_openscap`) on Linux; `HardeningKitty` (`run_hardeningkitty`) and `PingCastle` (`run_pingcastle`, restricted to AD domain-joined hosts) on Windows.
- **Startup Services, Persistence Baselines & Opt-In `autorunsc`** ([persistence.py](../vision_core/checks/persistence.py)): deterministic SHA-256 baselines and binary trust (`WinVerifyTrust`, `codesign`, `dpkg`/`rpm`) for startup services, Run/RunOnce keys, `AppInit_DLLs`/`Winlogon`/`IFEO`, `ld.so.preload`/`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, scheduled tasks/crons/systemd timers, admins/`sudo`, enabled Windows local users, system-account interactive login shells, SSH `authorized_keys`, plus optional Sysinternals `autorunsc` (`run_autorunsc`).
- **Local Backups, Runtime Health, 24h Critical Events & Passive Sysmon** ([backups.py](../vision_core/checks/backups.py), [runtime.py](../vision_core/checks/runtime.py)): backup freshness, live non-OS process signature checks, `systemctl --failed`, CrowdSec/Fail2ban/`auditd`, Defender/XProtect health, 24h critical event summaries (Windows Security/System/Defender `1102`/`104`, `41`/`1001`, `7045`, `1116`/`5001`, `4720`/`4732`, `4625`; Linux `journalctl -p crit..emerg`, `dmesg` panic/oops, `sudo` & SSH failure spikes), `Automatic` Windows services stopped with non-zero exit codes, and passive read-only `Sysmon` telemetry (`Microsoft-Windows-Sysmon/Operational` 24h Events `1`/`7`/`10` & `sysmonforlinux` `journalctl -u sysmon`).
- **Master-Detail HTML Dashboard & Local History** ([html.py](../vision_core/output/html.py), [history.py](../vision_core/history.py)): `Action Required` vs `Visibility` separation, `NOT INSTALLED` status with 1-sentence fixes, rotating `state/history.jsonl`.

---

## 2. Deferred / Kept for Later (v0.3+)

### A. Multi-Host / Network — Fleet Mode & External Probes
- **Fleet Mode (Hourly JSON Export & Central Dashboard)**: reuse the exact JSON output of `vision.py --format json` and push it **hourly** (authenticated HTTPS POST) to a lightweight central collector, or pull it over SSH/WinRM from an admin workstation, delivering a unified multi-host dashboard (Linux + Windows + macOS) highlighting `CRITICAL`/`HIGH` findings, PQC readiness, pending reboots, and certificate expirations while keeping every host 100% autonomous locally.
- **CISA KEV prioritization**: cross-reference Trivy CVE IDs with the public CISA Known Exploited Vulnerabilities catalog to flag actively exploited CVEs.
- **External `nmap` probe**: verify real Internet/NAT exposure from a bastion host outside the machine.
- **Remote registry image updates (`Diun`) & `apt` ↔ CVE correlation**: detect newer upstream container digests and map pending OS packages directly to fixed CVEs.
- **Native notification connectors**: Matrix client API, Telegram Bot API, and SMTP (`smtplib`) alongside generic webhooks.
- **Public DNS / RBL & HTTP security headers**: DNSBL checks, SPF/DMARC/DKIM, and HSTS validation for public endpoints.

### B. Host / Future Posture Enhancements Kept for Later
- **Vendor-specific WMI BIOS password & tamper checks**: Dell CCTK / Command Monitor, Lenovo ThinkVantage WMI, and HP BIOS WMI providers (deferred because no universal OS interface exists for consumer BIOS passwords).
- **Browser extension offline threat-intel feeds**: local hash/reputation lookup feeds to enrich extension baseline alerts with known-malicious extension IDs.
- **Linux FreeIPA / Samba AD parity**: opt-in directory healthchecks (`ipa-healthcheck` / `samba-tool dbcheck`) mirroring `PingCastle` on domain-joined Linux hosts.
