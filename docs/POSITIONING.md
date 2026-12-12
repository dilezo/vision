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

## 3. Why Future "Fleet Mode" (Hourly JSON Push/Pull, Deferred to v0.6.0+) Makes Sense

> **Note**: **Fleet Mode** and **Native Notifications (Matrix, Telegram, SMTP, Webhooks)** were intentionally kept out of `v0.5.0` and remain deferred to `v0.6.0+` so every host stays 100% autonomous and local-first.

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
| **Boot, Firmware, Kernel & Partition Baselines** (`hardening`) | UEFI (`/sys/firmware/efi`), TPM presence (`/sys/class/tpm/tpm0`), kernel `lockdown` & `tainted` bitmask, GRUB password protection, `/boot` permissions, default `systemd` target, `/proc/mounts` (`/tmp`, `/dev/shm` `noexec`/`nosuid`/`nodev`), `lsblk -J` partition SHA-256 baseline. | UEFI Secure Boot, `bcdedit /enum {current}` (`testsigning`, `nointegritychecks`, `debug`), TPM 2.0 (`Get-Tpm`), VBS / Credential Guard & `WDAC` (`Win32_DeviceGuard`), Defender `Controlled Folder Access`, Kernel DMA Protection, `Get-Partition` hidden/EFI/recovery baseline, informative CPU clock (`Win32_Processor`). | FileVault (`fdesetup`), System Integrity Protection (`csrutil`), Gatekeeper (`spctl`). |
| **Governance, GPO, MDM, Accounts & Parental Controls** (`hardening`, `persistence`) | `realm list` / `/etc/sssd/sssd.conf` domain join, opt-in FreeIPA / Samba AD healthchecks (`hardening.run_linux_ad_audit`: `ipa-healthcheck` / `samba-tool dbcheck`), config/MDM agents (`ansible`, `salt-minion`, `puppet`, `fleetd`), `/etc/ssh/sshd_config` (`PermitRootLogin`/`PasswordAuthentication`), PAM `pwquality` (`minlen`) & `/etc/login.defs`, system-account interactive login shells (`/etc/passwd`). | `dsregcmd /status` (AD / Entra ID / MDM URL), `HKLM\SOFTWARE\Policies` GPO subkey count, `net accounts` password/lockout policy, Family Safety (`WpcMonSvc` / `Parental Controls`), `Get-LocalUser` (`Guest`, `PasswordRequired`, `PasswordNeverExpires`) + enabled local users baseline. | Local admin group membership (`dscl . -read /Groups/admin`), `/etc/sudoers` & `/etc/ssh/sshd_config` permissions. |
| **24h Critical Event Summaries & Offline Sigma** (`runtime`, `hardening`) | `journalctl -p crit..emerg` (24h critical/emergency events), `dmesg` kernel panic / oops / MCE lines, `sudo` failure spikes (`journalctl -t sudo` / `/var/log/auth.log`), SSH brute-force logs, plus built-in & custom offline JSON Sigma rules (`vision_core/sigma.py`, `runtime.sigma_rules_path`). | `auditpol /get /category:*` audit-policy readiness + 24h Event Log triage (`1102`/`104`, `41`/`1001`, `7045`, `1116`/`5001`, `4720`/`4732`, `4625`, `4697`, `4698`, `4722`, `4724`, `4728`, `5447`/`5157`, `4104`), plus offline JSON Sigma rules (`vision_core/sigma.py`, `runtime.sigma_rules_path`). | Built-in XProtect verification, live non-Apple process `codesign` & path checks (`ps`), plus offline JSON Sigma rules (`vision_core/sigma.py`, `runtime.sigma_rules_path`). |
| **Browser Posture** (`browsers`) | Chrome, Chromium, Edge, Brave & Firefox extensions SHA-256 baseline + high-risk permissions, optional offline extension blocklist (`browsers.threat_intel_file`), forced policies (`/etc/.../policies`), active `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`. | Chrome, Edge, Brave & Firefox extensions SHA-256 baseline + high-risk permissions, optional offline extension blocklist (`browsers.threat_intel_file`), forced GPO/adware policies (`winreg`), active WinINET proxy / PAC URL (`AutoConfigURL`) & env proxies. | Chrome, Edge, Brave & Firefox extensions SHA-256 baseline + high-risk permissions, optional offline extension blocklist (`browsers.threat_intel_file`), `/Library/Managed Preferences` policies, active env proxies. |
| **Cryptography, OS TLS Policy & GPG** (`crypto`) | OpenSSH version/config & PQC readiness, local certs (`/etc/letsencrypt/live`), private key ciphers/permissions, `/etc/crypto-policies/state/current` & `openssl.cnf` `MinProtocol`, local GPG secret key count (`gpg --list-secret-keys --with-colons`). | OpenSSH version/config & PQC readiness, `Cert:\LocalMachine\My` expiry, private key ciphers/permissions, Windows Schannel legacy SSL 3.0 / TLS 1.0 / TLS 1.1 & `FipsAlgorithmPolicy`, local GPG secret key count (`gpg --list-secret-keys --with-colons`). | OpenSSH version/config & PQC readiness, private key ciphers/permissions, local GPG secret key count (`gpg --list-secret-keys --with-colons`). |
| **Passive Security Telemetry & AV Health** (`runtime`, **read-only**) | Passive detection of `sysmon` (`sysmonforlinux`) service + 24h `journalctl -u sysmon` summary, `ClamAV` binary/daemon presence (`clamd`/`clamscan` in metadata, no heavy disk scans), `auditd`, `CrowdSec`, and `Fail2ban`. | Passive detection of `Sysmon64`/`Sysmon` + read-only 24h summary of `Microsoft-Windows-Sysmon/Operational` Events `1` (Temp exec), `7` (unsigned DLL), and `10` (`lsass.exe` access), alongside Defender. | Native XProtect verification + `codesign` + `launchctl`. |
| **Virtual Switches, VPNs, Wi-Fi & Bluetooth Hygiene** (`network`) | Classifies `VirtualBox` (`vboxnet`), `VMware` (`vmnet`), `Docker`, `Tailscale`, and `ZeroTier` virtual switches, passively detects active VPN tunnels (`WireGuard`, `OpenVPN`, `Tailscale`, `ZeroTier`, `IPsec`), and audits `nmcli` Wi-Fi security + `bluetoothctl show`. | Classifies `vEthernet`/`WSL`/`Hyper-V`, `VirtualBox`/`vboxnet`, `VMware`/`vmnet`, `Docker`, `Tailscale`, and `ZeroTier` switches, passively detects active VPN tunnels (`ipconfig /all` + `rasdial`), and audits `netsh wlan show profiles` (never `key=clear`) + `bthserv`. | Interface scope classification, active `utun*`/`ipsec*`/`scutil --nc list`/`tailscale` VPN tunnel posture, and `com.apple.Bluetooth` power/discoverable state. |
| **Instantaneous Reverse-Shell & Cmdline Triage** (`network`, `runtime`) | `ESTABLISHED` non-loopback outbound TCP connections (`ss -H -tpn state established`) owned by shells/LOLBins (`bash`, `sh`, `nc`, `socat`, etc.), plus `/proc/*/cmdline` inspection for `/dev/tcp`, `curl \| sh`, etc. (with secret redaction & self-PID exclusion). | `ESTABLISHED` non-loopback outbound TCP connections (`netstat -ano` + `tasklist`) owned by shells/LOLBins (`cmd.exe`, `powershell.exe`, `mshta.exe`, `certutil.exe`, etc.), plus `Win32_Process` cmdline inspection for `powershell -enc`, `mshta`, `certutil -urlcache`, etc. (with secret redaction & self-PID exclusion). | `ESTABLISHED` non-loopback outbound TCP connections (`lsof -nP -iTCP -sTCP:ESTABLISHED`) owned by shells/LOLBins, plus `ps` cmdline inspection for `/dev/tcp`, `curl \| sh`, etc. (with secret redaction & self-PID exclusion). |
| **Posture DLP (Exposure & USB/Share Hygiene)** (`hardening`) | NFS/SMB network share audits (`/etc/exports`, `/etc/samba/smb.conf`), metadata-only exposure scans of `Desktop`/`Downloads`/`/tmp` (`.kdbx`, `.pfx`, `.p12`, `.ovpn`, `.sql`, non-template `.env`, recent ≥100 MB archives — zero file contents read), and USB restriction posture (`usbguard`, `modprobe` `usb-storage` blacklist). | Non-administrative SMB shares (`net share`), metadata-only exposure scans of `Desktop`/`Downloads`/`C:\Users\Public` (`.kdbx`, `.pfx`, `.p12`, `.ovpn`, `.sql`, non-template `.env`, recent ≥100 MB archives — zero file contents read), and USB removable storage policy (`USBSTOR`, `RemovableStorageDevices`). | NFS export checks (`/etc/exports`) and metadata-only exposure scans of `Desktop`/`Downloads`/`/tmp` (`.kdbx`, `.pfx`, `.p12`, `.ovpn`, `.sql`, non-template `.env`, recent ≥100 MB archives — zero file contents read). |
| **Backups, Restic & BorgBackup Freshness** (`backups`) | Directory/file `mtime` freshness plus optional read-only `restic -r <repo> snapshots --json --last` (`backups.restic_repos`) and `borg list --json --last 1` (`backups.borg_repos`). | Directory/file `mtime` freshness plus optional read-only `restic -r <repo> snapshots --json --last` (`backups.restic_repos`) and `borg list --json --last 1` (`backups.borg_repos`). | Directory/file `mtime` freshness plus optional read-only `restic` and `borg` snapshot checks. |
| **MITRE Enrichment & Opt-In Scanners** (`mitre.py`, `hardening`, `persistence`, `cve`, `appsec`, `ai`) | Automatic MITRE ATT&CK / ATLAS / D3FEND tags (`mitre` JSON field + HTML badges); opt-in `OpenSCAP` (`oscap`), `Lynis`, `ipa-healthcheck`/`samba-tool dbcheck`, `Trivy` (+ opt-in `cve.check_kev`), `Gitleaks`, `osv-scanner`, `hadolint`, `Semgrep` (`--sast`), `skillspector`, `snyk-agent-scan`. | Automatic MITRE ATT&CK / ATLAS / D3FEND tags (`mitre` JSON field + HTML badges); opt-in `HardeningKitty`, Sysinternals `autorunsc`, `PingCastle` (AD domain-joined hosts only), `Trivy` (+ opt-in `cve.check_kev`), `Gitleaks`, `osv-scanner`, `hadolint`, `Semgrep` (`--sast`), `skillspector`, `snyk-agent-scan`. | Automatic MITRE ATT&CK / ATLAS / D3FEND tags (`mitre` JSON field + HTML badges); opt-in `Trivy` (+ opt-in `cve.check_kev`), `Gitleaks`, `osv-scanner`, `hadolint`, `Semgrep` (`--sast`), `skillspector`, `snyk-agent-scan`. |

### Explicitly Excluded / Rejected Tools & Scope Limits (and Why)

| Excluded / Rejected Item | Why Excluded from Vision | Retained Alternative / Scope Boundary |
| :--- | :--- | :--- |
| **Wazuh** | Full SIEM/XDR stack requiring a resident agent, OpenSearch/indexer cluster, and continuous real-time log ingestion/correlation. | Vision remains daemonless and database-free (periodic snapshots + `--diff` + 24h critical log triage). |
| **pfSense / OPNsense** | External network perimeter firewall/router appliances rather than a local host OS. | Vision audits the host's own firewall (`ufw`, `firewalld`, `nftables`, Windows Defender Firewall, macOS `socketfilterfw`) and listening sockets. |
| **OpenVAS (Greenbone)** | Heavy active network vulnerability scanner requiring a persistent PostgreSQL/NVT feed daemon and intrusive network probing. | Local CLI **Trivy** (`cve.py`) for fast, zero-daemon container and optional rootfs CVE scanning. |
| **OWASP ZAP** | Active DAST web crawler/fuzzer requiring running HTTP targets and generating intrusive attack traffic. | Local static **AppSec** pipeline (`osv-scanner`, `trivy`, `gitleaks`, `hadolint`, opt-in `Semgrep`) analyzing repositories offline. |
| **OpenCTI / MISP / TheHive** | Centralized threat-intelligence (IOC/STIX/TAXII) and multi-analyst SOC case-management platforms requiring server/database stacks outside single-host posture scope. | Standalone JSON/HTML snapshot exports (`reports/vision-report.html`, `state/last_report.json`), optional offline browser blocklist (`browsers.threat_intel_file`), and opt-in **CISA KEV** correlation (`cve.check_kev`, `false` by default) implemented in `v0.4.0` (see [SECURITY_LANDSCAPE.md](SECURITY_LANDSCAPE.md)). |
| **OSINT / CYBINT / SIGINT / IMINT / GEOINT, Dorking, Geolocation & Link Analysis** | External intelligence-gathering, search-engine dorking, geolocation, and graph investigations are manual analyst workflows outside local host posture supervision. | Vision focuses strictly on local host OS, network listener, and configuration posture (use external analyst workflows for off-host intelligence). |
| **CyberChef & `bgp.tools`** | Interactive analyst decoding workbench (`CyberChef`) and external BGP/ASN Internet routing explorer (`bgp.tools`) rather than host posture checks. | Complementary manual analyst utilities; Vision surfaces raw posture indicators locally for analyst triage. |
| **Offensive Playbooks, Physical Security, Radio (`RFID`/`HID`) & Mobile (`Android`/`iOS`)** | Offensive pivoting/phishing/evasion execution (`ired.team`, `thehacker.recipes`, `EDRSilencer`), physical lockpicking, RF/RFID/wireless HID sniffing, mobile OSes, and `MITRE ATT&CK for ICS/Mobile/IoT` are outside desktop/server defensive posture scope. | Defensive posture, local Wi-Fi/Bluetooth hygiene (`network.py`), and evasion-detection controls on Linux/Windows/macOS hosts only (see [SECURITY_LANDSCAPE.md](SECURITY_LANDSCAPE.md) for the full defense/gap matrix). |
| **Google Cloud (GCP) / AWS / Azure (CSPM)** | Cloud Infrastructure / IAM posture auditing requires cloud API credentials, SDKs, and continuous outbound cloud queries. | Outside local host OS scope (use dedicated CSPM tools such as Prowler or ScoutSuite for cloud accounts). |
| **VirtualBox (guest VM disk/OS inspection)** | Inspecting internal guest VM OS state from the hypervisor host requires parsing VM images or guest agents. | `network.py` already classifies `VirtualBox`/`vboxnet` virtual switches to eliminate false alerts; audit each guest OS directly from inside the VM (or via future Fleet Mode, deferred to `v0.6.0+`). |
| **Heavy on-demand Antivirus scanning (e.g., full-disk `clamscan`)** | Running full-filesystem AV scans takes hours and consumes heavy CPU/I/O, breaking fast snapshot execution. | Passive presence/health visibility (`clamd`/`clamscan` detection on Linux, **Windows Defender** & **XProtect** health checks in `runtime.py`). |
| **Microsoft Security Compliance Toolkit (SCT / Policy Analyzer)** vs. **CIS-CAT Lite** | **SCT / Policy Analyzer** is primarily a manual GUI/GPO comparison bundle rather than a lightweight scriptable scanner. **CIS-CAT Lite** relies on a heavier Java/commercial-tiered GUI/wrapper workflow. | **HardeningKitty** (native PowerShell, clean scriptable CLI audit on Windows) and **OpenSCAP** (`oscap` + SCAP Security Guide datastreams on Linux) provide clean, headless, automatable compliance summaries. |
| **Purple Knight** | GUI-first Active Directory assessment tool without a clean headless automation CLI suited for periodic background runs. | Opt-in **PingCastle** (`--healthcheck --no-enum-limit`, strictly gated to AD domain-joined Windows hosts). |
| **BloodHound / SharpHound** | Requires a Neo4j / Community Edition graph database backend and performs domain-wide AD attack-path graphing, violating Vision's zero-database, single-host posture scope. | Single-host AD posture is covered via opt-in **PingCastle** (Windows domain-joined) and opt-in **`ipa-healthcheck` / `samba-tool dbcheck`** (`hardening.run_linux_ad_audit`, Linux domain-joined). |
| **Auto-installing or running the Sysmon kernel driver** | Violates Vision's daemonless, zero-driver-footprint posture principle; installing kernel drivers carries operational and compatibility risk. | Vision **passively detects** whether Sysmon is already installed/running and reads its 24h telemetry read-only. |
| **Universal BIOS/UEFI password & hardware overclocking enforcement** | No universal, cross-vendor OS interface exists to query consumer BIOS passwords; Dell/Lenovo/HP rely on proprietary WMI providers. Hardware clock ratios vary legitimately under turbo/power-saving states. | Vendor-specific WMI BIOS checks are deferred to `v0.6.0+`; `Win32_Processor` CPU clock speed is recorded strictly for **visibility**, not as a security alert. |
| **Fleet Mode & Native Notification Daemons/Connectors** | Central multi-host aggregation and outbound Matrix/Telegram/SMTP/Webhook alerting were intentionally excluded from `v0.5.0` to keep single-host runs 100% local-first and outbound-silent by default. | Deferred to `v0.6.0+` (see [ROADMAP.md](ROADMAP.md)); Vision currently writes portable JSON/HTML reports (`reports/vision-report.html`, `state/last_report.json`). |
| **Real-time log streaming, active blocking & SIEM correlation** | Requires resident daemons, high-volume ingestion pipelines, and state-machine rule engines with significant RAM/CPU overhead. | Delegated to dedicated runtime defenses (**Windows Defender**, **CrowdSec**, **Fail2ban**, **Wazuh**); Vision aggregates 24h critical summaries and health checks. |
| **Real-Time / Inline Data Loss Prevention (DLP)** | Continuous clipboard interception, inline email/Slack/web upload inspection, HTTPS MITM proxy inspection, and real-time USB write blocking require resident endpoint drivers or network proxies outside Vision's daemonless snapshot scope. | Vision performs **Posture DLP** (`hardening.py` shares, exposed-file metadata hygiene, USB policy) and **instantaneous reverse-shell/cmdline triage** (`network.py`, `runtime.py`). |
