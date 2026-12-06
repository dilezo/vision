# Market Positioning & Existing Tool Analysis

This document answers two key questions:
1. **How do administrators actually manage servers today** amid the proliferation of security tools (EDR, XDR, NDR, SIEM, IPS/IDS)?
2. **Where does Vision sit** so it stays sharp and avoids "doing everything and nothing at once"?

---

## 1. Open-Source Landscape & Real-World Practices

Today, the building blocks exist but are fragmented across **five families of tools** that solve different problems:

| Category / Known Tool | What It Excels At | Gap for Light Ops / Homelab / SMB Admins |
| :--- | :--- | :--- |
| **XDR / SIEM (Wazuh, Graylog, Elastic Security)** | Real-time detection, log correlation, compliance (PCI/CIS), fleet visibility. | **Heavy to operate**: resource-hungry central stack (RAM/disk/OpenSearch), noisy rules requiring tuning, steep learning curve. |
| **State Querying (osquery + FleetDM)** | SQL queries across OS state (packages, processes, sockets, registry). | Does not natively surface TLS/PQC posture, action-first diffs, or CVE summaries without operating Fleet. |
| **System Metrics (Prometheus/Grafana, Netdata, Beszel, Uptime Kuma)** | Per-second CPU, RAM, disk, network graphs, and HTTP/TCP uptime. | **Blind to security & exposure posture**: misses a Docker port bypassing UFW, a PQC regression, an added `sudoer`, or fixable CVEs. |
| **Specialized CLI Scanners (Lynis, Trivy, testssl.sh, ssh-audit, ss)** | Best-in-class single-purpose audit and scan engines. | **Scattered and verbose**: requires running 6+ tools separately, filtering hundreds of lines, with no simple **diff** between yesterday and today. |
| **Local Web Consoles (Cockpit, Windows Admin Center)** | Interactive single-host administration UI. | Exposes an admin web service and lacks unified crypto/PQC/CVE/persistence snapshots + portable JSON export. |

### How Most Server Admins Actually Cope Today

Outside large enterprises with dedicated SOC/Wazuh/CrowdStrike teams:
- **Most admins still rely on ad-hoc manual commands** (`apt upgrade`, `ss -tulpn`, `docker ps`, `openssl s_client`, `journalctl`, `Get-HotFix`) **or fragile homegrown cron scripts**.
- Those who run dashboards typically use **Beszel / Netdata / Grafana** for **resource metrics** and **Uptime Kuma** for **availability**, yet have **no lightweight equivalent** for **security & exposure posture**.

> **The gap in the ecosystem**: great open-source tools exist for *metrics* (Beszel) and heavy *SOC/SIEM* (Wazuh), but almost nothing universal (Linux + Windows), daemonless, and database-free that delivers a **clean, differential security & exposure snapshot** in one place.

---

## 2. Vision's Strict Positioning

To stay focused and maintainable, **Vision is the "Beszel of security & exposure posture"**: a periodic **Posture Snapshot + Diff + Actionable Visibility** tool.

### What Vision IS
1. **A posture & exposure aggregator** (`0.0.0.0` ports, firewall, Docker, TLS/PQC & local certs, updates/fixable CVEs, OS & workstation hardening, persistence baselines, databases, backups, storage).
2. **A strict anti-noise filter + diff engine**: highlights **what needs fixing (`Action Required`)** vs **what is currently running (`Visibility`)**, plus **what changed (`+new / -resolved`)**.
3. **100% local-first by default**: zero open ports on the audited host, zero mandatory outbound traffic, readable in terminal or static HTML.

### What Vision Is NOT
- **Not a real-time EDR/XDR**: does not replace CrowdSec/Fail2ban, Windows Defender, or Wazuh for millisecond-level incident response.
- **Not a per-second metrics collector**: use Beszel or Prometheus for CPU/IO time-series graphs.
- **Not a proprietary CVE database**: delegates scanning to Trivy, `apt`, `openssl`, `ssh-audit`, etc.

---

## 3. Why Future "Fleet Mode" (Hourly JSON Push/Pull) Makes Sense

The most natural next step without sacrificing simplicity is a **JSON Snapshot Push/Pull model**:

```text
[Linux Server 1] --(vision.py --format json, hourly)--> +
[Linux Server 2] --(HTTPS POST or SSH Pull)-----------> +--> [Lightweight Central Collector] --> Fleet HTML Dashboard
[Windows Host 3] -------------------------------------> +     (Global CRIT/HIGH/PQC/Diff overview)
```

- **Why this beats heavy agents**:
  - Each host stays tiny: a scheduled script (`systemd` timer / Windows Scheduled Task) with zero resident daemon RAM overhead.
  - The central collector requires no OpenSearch cluster: it ingests 10–30 KB JSON snapshots per host and renders a consolidated multi-host view (PQC readiness across servers, pending reboots, exposed ports, certificate expiry).
  - If the central collector goes offline, every machine still generates its local console & HTML reports independently.

---

## 4. Architectural Choices: Vision vs. EDR/SIEM, Retained Tools & Excluded Tools

### The Vision vs. EDR/SIEM Boundary

Vision is intentionally designed as a **periodic Posture Snapshot + Baseline Diff + 24h Critical Summary** aggregator:

- **Zero resident daemon, zero exposed ports, deterministic SHA-256 diffs**: Vision runs on demand or via a lightweight OS schedule (`systemd` timer, Windows Scheduled Task, `launchd` LaunchAgent), inspects host state and recent critical logs, compares SHA-256 baselines with `--diff`, and exits.
- **Zero-prerequisite ergonomics (`--launch`, `launch.sh`, `launch.ps1`, `--install-missing`)**: Built purely on the Python 3.10+ standard library with zero `pip install` steps; `--launch` (and the `launch.sh` / `launch.ps1` bootstrap scripts) auto-detects desktop GUI vs. headless/SSH sessions to open the HTML dashboard or render the console, while `--install-missing` surfaces native OS commands and prompts `[y/N]` before installing optional external scanners.
- **Zero-Trust firewall rule philosophy (`network`)**: Audits all non-whitelisted inbound `Allow` rules across every profile (`Public`, `Private`, `Domain`, `Any`) rather than assuming `Private` LANs are trusted, while respecting explicit `Block` precedence over `Allow` (`Blocked (overridden)` with zero alert). OS-required DHCPv4/v6 client ports (`UDP/68` & `UDP/546`) are marked `OS Required (DHCP)` and surface as `LOW` (`Action Required`) when absent from `network.exposed_ports_whitelist`, explicitly noting they are nearly mandatory for DHCP and should be whitelisted once verified.
- **What belongs to EDR / EPP / SIEM instead**: continuous millisecond process/syscall interception, active process termination or firewall auto-blocking, kernel-driver telemetry collection, and high-volume raw event streaming belong to dedicated runtime defenses such as **Windows Defender**, **CrowdSec**, **Fail2ban**, or **Wazuh**. Vision checks that those defenses are healthy and surfaces concise 24h summaries rather than competing with them.

### Retained Checks & Opt-In Tools (Cross-Platform Parity)

| Capability Area | Linux | Windows | macOS |
| :--- | :--- | :--- | :--- |
| **Boot, Firmware, Kernel & Partition Baselines** (`hardening`) | UEFI (`/sys/firmware/efi`), TPM presence (`/sys/class/tpm/tpm0`), kernel `lockdown` & `tainted` bitmask, GRUB password protection, `/boot` permissions, default `systemd` target, `lsblk -J` partition SHA-256 baseline. | UEFI Secure Boot, `bcdedit /enum {current}` (`testsigning`, `nointegritychecks`, `debug`), TPM 2.0 (`Get-Tpm`), VBS / Credential Guard (`Win32_DeviceGuard`), Kernel DMA Protection, `Get-Partition` hidden/EFI/recovery baseline, informative CPU clock (`Win32_Processor`). | FileVault (`fdesetup`), System Integrity Protection (`csrutil`), Gatekeeper (`spctl`). |
| **Governance, GPO, MDM, Accounts & Parental Controls** (`hardening`, `persistence`) | `realm list` / `/etc/sssd/sssd.conf` domain join, config/MDM agents (`ansible`, `salt-minion`, `puppet`, `fleetd`), PAM `pwquality` (`minlen`) & `/etc/login.defs`, system-account interactive login shells (`/etc/passwd`). | `dsregcmd /status` (AD / Entra ID / MDM URL), `HKLM\SOFTWARE\Policies` GPO subkey count, `net accounts` password/lockout policy, Family Safety (`WpcMonSvc` / `Parental Controls`), `Get-LocalUser` (`Guest`, `PasswordRequired`, `PasswordNeverExpires`) + enabled local users baseline. | Local admin group membership (`dscl . -read /Groups/admin`), `/etc/sudoers` & `/etc/ssh/sshd_config` permissions. |
| **24h Critical Event Summaries** (`runtime`) | `journalctl -p crit..emerg` (24h critical/emergency events), `dmesg` kernel panic / oops / MCE lines, `sudo` failure spikes (`journalctl -t sudo` / `/var/log/auth.log`), SSH brute-force logs. | 24h Event Log triage: `1102`/`104` (log cleared), `41`/`1001` (BSOD/crash), `7045` (new service), `1116`/`5001` (Defender threat/tamper), `4720`/`4732` (account/admin group changes), `4625` (failed logons). | Built-in XProtect verification and live non-Apple process `codesign` & path checks (`ps`). |
| **Browser Posture** (`browsers`) | Chrome, Chromium, Edge, Brave & Firefox extensions SHA-256 baseline + high-risk permissions, forced policies (`/etc/.../policies`), active `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`. | Chrome, Edge, Brave & Firefox extensions SHA-256 baseline + high-risk permissions, forced GPO/adware policies (`winreg`), active WinINET proxy / PAC URL (`AutoConfigURL`) & env proxies. | Chrome, Edge, Brave & Firefox extensions SHA-256 baseline + high-risk permissions, `/Library/Managed Preferences` policies, active env proxies. |
| **Passive `Sysmon` Telemetry** (`runtime`, **read-only**) | Passive detection of `sysmon` (`sysmonforlinux`) service + 24h `journalctl -u sysmon` summary, alongside `auditd`, `CrowdSec`, and `Fail2ban`. | Passive detection of `Sysmon64`/`Sysmon` + read-only 24h summary of `Microsoft-Windows-Sysmon/Operational` Events `1` (Temp exec), `7` (unsigned DLL), and `10` (`lsass.exe` access), alongside Defender. | — (uses native XProtect + `codesign` + `launchctl`). |
| **Opt-In CLI Scanners** (`hardening`, `persistence`, `cve`, `appsec`, `ai`) | `OpenSCAP` (`oscap`), `Lynis`, `Trivy`, `Gitleaks`, `osv-scanner`, `hadolint`, `Semgrep` (`--sast`), `skillspector`, `snyk-agent-scan`. | `HardeningKitty`, Sysinternals `autorunsc`, `PingCastle` (AD domain-joined hosts only), `Trivy`, `Gitleaks`, `osv-scanner`, `hadolint`, `Semgrep` (`--sast`), `skillspector`, `snyk-agent-scan`. | `Trivy`, `Gitleaks`, `osv-scanner`, `hadolint`, `Semgrep` (`--sast`), `skillspector`, `snyk-agent-scan`. |

### Explicitly Excluded / Rejected Tools & Scope Limits (and Why)

| Excluded / Rejected Item | Why Excluded from Vision | Retained Alternative / Scope Boundary |
| :--- | :--- | :--- |
| **Microsoft Security Compliance Toolkit (SCT / Policy Analyzer)** vs. **CIS-CAT Lite** | **SCT / Policy Analyzer** is primarily a manual GUI/GPO comparison bundle rather than a lightweight scriptable scanner. **CIS-CAT Lite** relies on a heavier Java/commercial-tiered GUI/wrapper workflow. | **HardeningKitty** (native PowerShell, clean scriptable CLI audit on Windows) and **OpenSCAP** (`oscap` + SCAP Security Guide datastreams on Linux) provide clean, headless, automatable compliance summaries. |
| **Purple Knight** | GUI-first Active Directory assessment tool without a clean headless automation CLI suited for periodic background runs. | Opt-in **PingCastle** (`--healthcheck --no-enum-limit`, strictly gated to AD domain-joined Windows hosts). |
| **BloodHound / SharpHound** | Requires a Neo4j / Community Edition graph database backend and performs domain-wide AD attack-path graphing, violating Vision's zero-database, single-host posture scope. | Single-host AD posture is covered via opt-in **PingCastle** when domain-joined (*Linux equivalent note*: `ipa-healthcheck` / `samba-tool dbcheck` are tracked for future AD/FreeIPA parity). |
| **Auto-installing or running the Sysmon kernel driver** | Violates Vision's daemonless, zero-driver-footprint posture principle; installing kernel drivers carries operational and compatibility risk. | Vision **passively detects** whether Sysmon is already installed/running and reads its 24h telemetry read-only. |
| **Universal BIOS/UEFI password & hardware overclocking enforcement** | No universal, cross-vendor OS interface exists to query consumer BIOS passwords; Dell/Lenovo/HP rely on proprietary WMI providers. Hardware clock ratios vary legitimately under turbo/power-saving states. | Vendor-specific WMI BIOS checks are deferred to a future release; `Win32_Processor` CPU clock speed is recorded strictly for **visibility**, not as a security alert. |
| **Real-time log streaming, active blocking & SIEM correlation** | Requires resident daemons, high-volume ingestion pipelines, and state-machine rule engines with significant RAM/CPU overhead. | Delegated to dedicated runtime defenses (**Windows Defender**, **CrowdSec**, **Fail2ban**, **Wazuh**); Vision aggregates 24h critical summaries and health checks. |
