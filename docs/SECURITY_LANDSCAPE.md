# Security Landscape, Framework Mapping & Prioritized Gap Analysis

This document maps **Vision (`v0.5.0`)** against industry security frameworks, defensive hardening projects, offensive/detection knowledge bases, and SOC event engineering standards. It serves as an architectural reference to keep Vision focused on what it does best while explicitly documenting gaps and permanent scope boundaries.

For Vision's runtime architecture and tool positioning against EDR/SIEM stacks, see [POSITIONING.md](./POSITIONING.md) and [ROADMAP.md](./ROADMAP.md). For the full module registry, see [`vision_core/checks/__init__.py`](../vision_core/checks/__init__.py).

---

## 1. Purpose & Red / Blue / Purple Team Framing

**Vision (`v0.5.0`) is a Blue / Purple Team daemonless host posture & drift validator — NOT an offensive framework, threat-intel platform, or real-time EDR/SIEM.**

Every run executes 15 read-only check modules (`system`, `storage`, `updates`, `network`, `crypto`, `databases`, `cve`, `containers`, `appsec`, `ai`, `browsers`, `hardening`, `persistence`, `backups`, `runtime`) purely on the Python 3.10+ standard library (with optional opt-in CLI scanners), enriches findings with **MITRE ATT&CK / ATLAS / D3FEND** tags ([`vision_core/mitre.py`](../vision_core/mitre.py) -> JSON `mitre` field + HTML badge rendering), evaluates built-in and custom offline JSON Sigma rules ([`vision_core/sigma.py`](../vision_core/sigma.py)), computes deterministic SHA-256 baselines, surfaces 24-hour critical log summaries, and exits with zero resident daemon overhead and zero open listening ports.

| Team Perspective | How Vision (`v0.5.0`) Fits | Boundary (What Vision Does NOT Do) |
| :--- | :--- | :--- |
| **Red Team** (Offensive Simulation & Attack-Path Discovery) | Serves as an **attack-surface pre-flight & post-exercise audit**: reveals what an attacker would find locally without running exploits (`0.0.0.0` listeners in `network`, exposed DBs in `databases`, weak `crypto`/PQC posture, unquoted Windows service paths or `/etc/ld.so.preload` in `persistence`, exposed `.kdbx`/`.env` metadata in `hardening`, insecure MCP/`SKILL.md` configs in `ai`, and unpatched container CVEs in `cve`). | Does **not** execute exploits, brute-force credentials, pivot across hosts, run phishing campaigns, or graph domain-wide AD attack paths (use `BloodHound`, `The Hacker Recipes`, or `iRed.team` playbooks separately). |
| **Blue Team** (Preventive Hardening & Passive 24h Triage) | Acts as a **lightweight preventive posture aggregator & 24h triage lens**: validates OS hardening (`hardening`), patch/reboot hygiene (`updates`, `system`), backup freshness (`backups`), AV/XProtect/Defender/Sysmon/CrowdSec/Fail2ban health (`runtime`), browser extension & proxy hygiene (`browsers`), and instantaneous reverse-shell/LOLBin process anomalies (`network`, `runtime`). | Does **not** replace real-time EDR/EPP/SIEM agents (`Windows Defender`, `CrowdSec`, `Fail2ban`, `Wazuh`), intercept syscalls in milliseconds, auto-quarantine files, or stream raw telemetry continuously. |
| **Purple Team** (Control Validation & Drift Engineering) | Enables **repeatable baseline verification via `--diff`**: validates whether defensive controls actually hold before and after a Red Team exercise (`persistence` SHA-256 diffs on services/Run keys/crons/`authorized_keys`, `network` listener & VPN tunnel diffs, `browsers` forced-policy/extension diffs, `ai` MCP config diffs, and `runtime` 24h event triage for `4625`, `1102`, `7045`, `4720`/`4732`, `1116`/`5001`, and Sysmon `1`/`7`/`10`). | Does **not** orchestrate automated adversary emulation (`Atomic Red Team`, `Caldera`) or central multi-analyst case management (`TheHive`, `MISP`). |

---

## 2. Security Frameworks Mapping (MITRE & Cyber Kill Chain)

### 2.1 MITRE ATT&CK (Enterprise)

| ATT&CK Tactic | Vision (`v0.5.0`) Current Coverage | Identified Gaps |
| :--- | :--- | :--- |
| **Initial Access** | Audits non-loopback `0.0.0.0`/`::` listeners, host firewall inbound `Allow` rules across all profiles (`network`), local Wi-Fi & Bluetooth hygiene (`netsh wlan show profiles` without `key=clear` + `bthserv`, `nmcli` + `bluetoothctl show`, macOS Bluetooth power state in `network`), unauthenticated/exposed DB ports (`databases`), pending OS/container patches (`updates`, `cve`) + opt-in CISA KEV (`cve.check_kev`), Linux `sshd_config` (`PermitRootLogin`/`PasswordAuthentication`) & SSH/RDP/NLA/SMBv1 posture, Windows SMB signing, LLMNR/NetBIOS/WPAD disablement & NTLM `LmCompatibilityLevel` (`hardening`), Windows Schannel & Linux `crypto-policies`/`openssl.cnf` `MinProtocol` (`crypto`), static repo secrets/SCA/IaC/SAST via `--sast` (`appsec`), forced browser extensions/policies + offline `browsers.threat_intel_file` blocklist (`browsers`), and AI `SKILL.md`/MCP exposure (`ai`). | External bastion `nmap` probing and public DNS/RBL/HSTS checks (`v0.5.0+`). *(Local Wi-Fi/Bluetooth hygiene, Linux `sshd_config`, Schannel/`crypto-policies`, `browsers.threat_intel_file`, and opt-in CISA KEV implemented in `v0.4.0`).* |
| **Execution** | Detects active LOLBin/reverse-shell command lines (`powershell -enc`, `mshta`, `certutil -urlcache`, `curl \| sh`, `/dev/tcp`) and unsigned non-OS processes via `WinVerifyTrust`/`codesign`/`dpkg`/`rpm` (`runtime`), built-in & custom offline JSON Sigma rules (`vision_core/sigma.py`, `runtime.sigma_rules_path`), passive Sysmon Event `1` (Temp exec) / `7` (unsigned DLL) & `sysmonforlinux` (`runtime`), PowerShell Script Block Logging (`Event 4104`), `Event 4688` / `auditpol /get /category:*` readiness, Windows `WDAC` (`Win32_DeviceGuard`), `Controlled Folder Access`, ASR rules, Linux `/proc/mounts` `noexec`/`nosuid`/`nodev` on `/tmp` & `/dev/shm` (`hardening`, `runtime`), and `SKILL.md` pipe-to-shell RCE patterns (`ai`). | None critical in local snapshot scope. *(Offline JSON Sigma rules, `auditpol`, `WDAC`, `Controlled Folder Access`, and `/proc/mounts` hardening implemented in `v0.4.0`).* |
| **Persistence** | Maintains SHA-256 baselines and binary trust across Windows startup services, unquoted service paths, `Run`/`RunOnce`, `AppInit_DLLs`, `Winlogon`, `IFEO`, scheduled tasks/crons/`systemd` timers, `ld.so.preload`/`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, SSH `authorized_keys`, local admins/`sudo`/`wheel`, system-account login shells, and opt-in `autorunsc` (`persistence`), plus 24h Events `7045`, `4697`, `4698`, `4722`, `4724`, `4728` (`runtime`) and forced browser extensions + `browsers.threat_intel_file` (`browsers`). | None critical in local snapshot scope. |
| **Privilege Escalation** | Checks UAC, LSA `RunAsPPL`, HVCI, VBS/Credential Guard, `WDAC`, `bcdedit` integrity flags, unquoted service paths (`hardening`, `persistence`), non-root UID `0` accounts, empty `/etc/shadow` hashes, `/tmp` sticky bit & `/proc/mounts` `nosuid`/`nodev` on `/tmp` & `/dev/shm`, world-writable files/units, `sudo`/`wheel` membership, Linux `GTFOBins` SUID/SGID scan (`find ... -perm /6000`), `sudoers` `NOPASSWD` rules (`hardening`, `persistence`), and `--privileged` Docker containers (`containers`). | Windows `SeImpersonatePrivilege`/service ACL deep enumeration (`v0.5.0+`). |
| **Defense Evasion** | Audits host firewall status (`network`), `bcdedit` (`testsigning`, `nointegritychecks`, `debug`), kernel `lockdown`/`tainted`, Secure Boot, SIP, Gatekeeper, Linux `AppArmor`/`SELinux` enforcing mode, Defender exclusions (`Get-MpPreference`), Tamper Protection, `Controlled Folder Access`, `WDAC`, ASR rules, `auditpol /get /category:*` readiness (`hardening`), Defender/XProtect/`auditd`/CrowdSec/Fail2ban health, cleared logs (`Event 1102`/`104`), Defender tamper/threat (`Event 5001`/`1116`), `EDRSilencer`/WFP tampering (`Event 5447`/`5157` + `netsh wfp show filters`), offline JSON Sigma log-tampering rules (`sigma.py`), `Automatic` Windows services stopped with non-zero exit codes, and `WinVerifyTrust`/`codesign` process verification (`runtime`). | None critical in local snapshot scope. *(`WDAC`, `Controlled Folder Access`, `auditpol`, and `sigma.py` implemented in `v0.4.0`).* |
| **Credential Access** | Audits LSA `RunAsPPL`, Credential Guard & NTLM `LmCompatibilityLevel` (`hardening`), passive Sysmon Event `10` (`lsass.exe` access) & `4625` / `sudo` / SSH auth-failure spikes (`runtime`), `/etc/shadow` permissions & empty hashes (`hardening`), private key permissions/ciphers & local GPG secret key count (`gpg --list-secret-keys --with-colons` in `crypto`), `gitleaks` repo secrets (`appsec`), hardcoded MCP secrets (`ai`), and exposed `.kdbx`/`.pfx`/`.p12`/`.ovpn`/`.env` metadata (`hardening`). | Windows WDigest `UseLogonCredential` check (`v0.5.0+`). *(Local GPG secret key inventory implemented in `v0.4.0`).* |
| **Discovery** | Inventories host OS, hardware/storage/partitions (`system`, `storage`, `hardening`), network interfaces/VPNs/sockets/Wi-Fi/Bluetooth (`network`), running processes (`runtime`), local DBs (`databases`), AI CLIs/MCPs (`ai`), browser extensions (`browsers`), and AD posture via `dsregcmd`, opt-in `PingCastle`, and opt-in Linux FreeIPA/Samba AD audit (`hardening.run_linux_ad_audit`: `ipa-healthcheck` / `samba-tool dbcheck` in `hardening`). | Active AD/LDAP lateral recon enumeration (intentionally limited to single-host `dsregcmd` and opt-in `PingCastle` / `ipa-healthcheck` / `samba-tool dbcheck` to avoid BloodHound-style domain graphing). |
| **Lateral Movement** | Audits RDP/NLA, SMBv1, SMB signing (`RequireSecuritySignature`), LLMNR/NetBIOS/WPAD disablement, NTLM `LmCompatibilityLevel`, non-admin SMB/NFS shares (`hardening`), OpenSSH version/config, Schannel/`crypto-policies` & PQC readiness (`crypto`), Docker `0.0.0.0` bypasses (`containers`), active VPN split-tunnel/interface drift (`network`), WFP `Event 5157` blocks (`runtime`), and `ssh` `authorized_keys` (`persistence`). | Multi-host lateral path graphing remains Out-of-Scope (`BloodHound`). |
| **Collection** | Performs Posture DLP metadata checks for exposed sensitive archives/DB dumps (`.sql`, recent `>=100 MB` staging archives in `Desktop`/`Downloads`/`Public`/`/tmp`) without reading file contents (`hardening`), and flags high-risk browser permissions like `<all_urls>` or `nativeMessaging` (`browsers`). | Real-time clipboard, screen-capture, or inline file-access monitoring (permanently out-of-scope for a daemonless snapshot tool). |
| **Exfiltration** | Detects instantaneous `ESTABLISHED` outbound TCP connections owned by interactive shells or LOLBins (`network`, `runtime`), active system/WinINET/PAC proxies (`browsers`), USB removable storage policy (`USBSTOR`/`usbguard`/`modprobe` in `hardening`), and `SKILL.md` secret-exfiltration patterns (`ai`). | Inline HTTPS MITM DLP inspection or DNS-tunneling packet capture (out-of-scope; belongs to NDR/proxy/EDR). |
| **Impact** | Monitors local backup directory, Restic (`backups.restic_repos`) & BorgBackup (`backups.borg_repos` `borg list --json --last 1`) snapshot freshness (`backups`), Defender `Controlled Folder Access` & `win-shadow-delete` Sigma rule (`hardening`, `sigma.py`), RAID/ZFS/S.M.A.R.T./disk/RAM/OOM health (`storage`, `system`), BSOD/kernel panics (`Event 41`/`1001`, `dmesg` panic/oops in `runtime`), and Full Disk Encryption (`BitLocker`, `LUKS`, `FileVault` in `hardening`). | Automated ransomware canary/file-entropy monitoring (belongs to real-time EDR). *(BorgBackup snapshot freshness, `Controlled Folder Access`, and `win-shadow-delete` Sigma rule implemented in `v0.4.0`).* |

### 2.2 MITRE D3FEND & Finding Enrichment (`vision_core/mitre.py`)

Starting in `v0.4.0`, [`vision_core/mitre.py`](../vision_core/mitre.py) automatically maps findings across **MITRE ATT&CK**, **MITRE ATLAS** (`AML.T0051`), and **MITRE D3FEND** (`D3-NI`, `D3-NTF`, `D3-PSA`, `D3-HBPI`, `D3-FEV`, `D3-UAC`, `D3-LFP`, `D3-KMC`, `D3-VI`, `D3-BA`, etc.), outputting structured tags in the JSON `mitre` field and rendering visual badges in the HTML dashboard.

| D3FEND Tactic | Vision Coverage & Mapped Modules | Concrete Host Controls Verified |
| :--- | :--- | :--- |
| **Harden** | `hardening`, `crypto`, `updates`, `databases`, `containers`, `appsec`, `ai` | OS & kernel hardening (`sysctl`, `lockdown`, Secure Boot, TPM, VBS/HVCI, `RunAsPPL`, SIP, Gatekeeper, BitLocker/LUKS/FileVault), SSH/TLS PQC posture, patch & reboot state, DB/container config hardening, static SAST/SCA/secrets (`appsec`), MCP & `SKILL.md` static checks (`ai`), and opt-in `HardeningKitty` / `OpenSCAP` / `Lynis`. |
| **Detect** | `runtime`, `persistence`, `network`, `browsers` | 24h critical log triage (`4625`, `1102`, `104`, `41`, `1001`, `7045`, `1116`, `5001`, `4720`, `4732`, `journalctl -p crit..emerg`, `dmesg`), passive Sysmon `1`/`7`/`10` & `sysmonforlinux`, reverse-shell `ESTABLISHED` socket + LOLBin cmdline triage, `WinVerifyTrust`/`codesign`/`dpkg`/`rpm` runtime verification, and `--diff` drift detection across persistence, browser extensions, and VPN tunnels. |
| **Model** | All 15 modules via `Visibility` + `state/last_report.json` + `--diff` | Deterministic asset & configuration inventory across OS/EOL (`system`), storage (`storage`), listeners/VPNs/virtual switches (`network`), certs (`crypto`), DBs (`databases`), containers (`containers`), AI CLIs/MCPs (`ai`), browsers (`browsers`), and local backups (`backups`). |
| **Isolate** | `network`, `hardening`, `containers` | Zero-Trust host firewall inbound rule auditing (`ufw`, `firewalld`, `nftables`, Windows Defender Firewall, macOS `socketfilterfw`), Docker `0.0.0.0` bypass detection (`containers`), network share audits (`net share`, `/etc/exports`, `smb.conf`), and USB removable storage restrictions (`USBSTOR`, `RemovableStorageDevices`, `usbguard`, `modprobe` in `hardening`). |

### 2.3 MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems)

Vision's [`ai.py`](../vision_core/checks/ai.py) module directly addresses **MITRE ATLAS** threats targeting local AI developer tooling, agentic runtimes, and inference endpoints:
- **Local AI Runtime & Exposed Inference Surfaces**: Inventories installed AI CLIs (`Ollama`, `Claude`, `Codex`, `Gemini`, `LM Studio`) and flags unauthenticated/exposed inference ports (`11434`, `1234`, `8188`) bound beyond loopback.
- **MCP (Model Context Protocol) Configuration Audit**: Inspects local MCP JSON configurations for hardcoded API secrets, plaintext HTTP transport, unsafe shell wrappers, and configuration drift via deterministic baseline hashing.
- **Agent Supply-Chain & Prompt Injection (`SKILL.md` / `.mdc`)**: Runs built-in static analysis (plus optional `skillspector --no-llm` and `snyk-agent-scan` / `mcp-scan`) to catch hidden Unicode smuggling, indirect prompt injection directives, pipe-to-shell RCE patterns, and credential exfiltration instructions inside agent skills/rules.

### 2.4 Excluded MITRE Matrices (Out-of-Scope)

| MITRE Matrix | Status | Architectural Rationale |
| :--- | :--- | :--- |
| **MITRE ATT&CK for Mobile** | **Excluded (Out-of-Scope)** | Vision targets general-purpose **Linux, Windows, and macOS** workstations and servers; it does not audit Android/iOS OS internals, mobile app binaries (APK/IPA), or mobile MDM compliance. |
| **MITRE ATT&CK for ICS** | **Excluded (Out-of-Scope)** | Vision does not inspect OT/ICS/SCADA controllers, PLCs, Modbus/DNP3/OPC-UA industrial protocols, or real-time operational safety systems. |
| **MITRE IoT / EMB3D** | **Excluded (Out-of-Scope)** | Vision does not perform embedded firmware extraction, JTAG/UART hardware analysis, RTOS auditing, or consumer IoT device probing. |

### 2.5 Lockheed Martin Cyber Kill Chain

| Kill Chain Phase | Vision's Role (Pre-Exploit Surface Reduction & Post-Exploit Trace Visibility) |
| :--- | :--- |
| **1. Reconnaissance** | Reduces externally discoverable attack surface via non-loopback listener & Zero-Trust firewall audits (`network`), DB port exposure (`databases`), Docker `0.0.0.0` checks (`containers`), and opt-in AD posture (`PingCastle` in `hardening`). |
| **2. Weaponization** | Surfaces vulnerable targets before exploitation via static repo SCA/IaC/secrets/SAST (`appsec`), container/rootfs CVEs via Trivy (`cve`), and pending OS updates (`updates`). |
| **3. Delivery** | Audits delivery vectors on endpoints: browser forced policies, high-risk extensions & proxy/PAC hijacks (`browsers`), exposed AI `SKILL.md`/MCP artifacts (`ai`), and insecure network shares/USB storage (`hardening`). |
| **4. Exploitation** | Verifies OS exploit mitigations (`hardening`: ASLR/`sysctl`, Secure Boot, HVCI, VBS, SIP, Gatekeeper, `bcdedit`), cryptographic posture (`crypto`), and catches exploitation crash/tamper traces (`runtime`: `Event 41`/`1001`, `dmesg` panic/oops, Sysmon `10`). |
| **5. Installation** | Detects host persistence artifacts via SHA-256 `--diff` baselines (`persistence`: services, `Run`/`RunOnce`, `AppInit_DLLs`/`Winlogon`/`IFEO`, `ld.so.preload`, `DYLD_INSERT_LIBRARIES`, crons/tasks, `authorized_keys`, `autorunsc`) and 24h service installs (`Event 7045` in `runtime`). |
| **6. Command & Control** | Surfaces active C2 & proxy channels via instantaneous `ESTABLISHED` shell/LOLBin outbound TCP socket correlation (`network`, `runtime`), LOLBin command-line inspection (`powershell -enc`, `mshta`, `certutil`, `/dev/tcp`), VPN split-tunnel drift (`network`), and browser/system proxy hijacks (`browsers`). |
| **7. Actions on Objectives** | Protects data & recovery posture via Posture DLP metadata exposure & USB/share checks (`hardening`), account/group change alerts (`4720`/`4732` in `runtime`), `Event 1102`/`104` anti-forensic log-clearing alerts (`runtime`), and backup/Restic freshness (`backups`). |

---

## 3. Debloat, Privacy & OS Hardening Projects (Windows, Linux, macOS)

### 3.1 Ecosystem Comparison

| Platform | Project / Reference | Core Purpose | Vision (`v0.5.0`) Integration & Relationship |
| :--- | :--- | :--- | :--- |
| **Windows** | **`Win11Debloat`** (Raphire) | PowerShell script removing Windows 11/10 bloatware, telemetry, Copilot/AI clutter, and Explorer/UI noise. | **Implemented (`v0.3.x`) — Advisory Reference (Not Bundled)**: Vision audits Windows telemetry/bloat posture read-only in [`hardening.py`](../vision_core/checks/hardening.py) (`DiagTrack`, `AllowTelemetry`, `AdvertisingInfo`, `DisableWindowsConsumerFeatures`) and points admins here in `LOW` advisories. |
| **Windows** | **`WinUtil`** (Chris Titus Tech) | Interactive Windows utility for debloating, service tuning, telemetry reduction, and package/update tweaks. | **Implemented (`v0.3.x`) — Advisory Reference (Not Bundled)**: Referenced in `LOW` advisory guidance when Windows telemetry/debloat posture is unhardened. |
| **Windows** | **`privacy.sexy`** | Open-source generator for auditable, reversible privacy & telemetry-hardening scripts (Windows/macOS/Linux). | **Implemented (`v0.3.x`) — Advisory Reference (Not Bundled)**: Referenced as a transparent script-generation option when users want to remediate telemetry findings. |
| **Windows** | **`HardeningKitty`** | Native PowerShell CIS/Microsoft baseline compliance auditor (`Find` / `HailMary` modes). | **Already Integrated (Opt-In)** in [`hardening.py`](../vision_core/checks/hardening.py) (`run_hardeningkitty`). |
| **Windows** | **Windows Zero-Trust Posture** | Native OS controls: BitLocker, Secure Boot, TPM 2.0, VBS/Credential Guard, HVCI, `WDAC`, Controlled Folder Access, LSA `RunAsPPL`, UAC, NLA, `auditpol`, firewall across all profiles. | **Native Coverage (`v0.4.0`)** in [`hardening.py`](../vision_core/checks/hardening.py) and [`network.py`](../vision_core/checks/network.py). |
| **Linux** | **`privacy.sexy`** | Generates auditable Linux privacy & telemetry-removal shell scripts. | **Implemented (`v0.3.x`) — Advisory Reference (Not Bundled)**: Referenced when [`hardening.py`](../vision_core/checks/hardening.py) flags noisy telemetry/crash-reporting daemons (`apport`, `whoopsie`, `popularity-contest`). |
| **Linux** | **`DevSec Linux Baseline`** (Ansible) | Automated CIS-aligned Linux OS & SSH hardening playbook (`dev-sec/ansible-collection-hardening`). | **Complementary IaC Remediation**: Vision audits the resulting state (`sysctl`, `/etc/ssh/sshd_config` `PermitRootLogin`/`PasswordAuthentication`, `/proc/mounts` `noexec`/`nosuid`/`nodev`, PAM, `/etc/shadow`, permissions, `crypto-policies`); DevSec applies configuration management. |
| **Linux** | **`Lynis`** | Lightweight Unix security auditing tool computing a hardening index and configuration warnings. | **Already Integrated (Opt-In)** in [`hardening.py`](../vision_core/checks/hardening.py) (`run_lynis`). |
| **Linux** | **`OpenSCAP`** (`oscap`) | SCAP Security Guide / CIS automated compliance scanner. | **Already Integrated (Opt-In)** in [`hardening.py`](../vision_core/checks/hardening.py) (`run_openscap`). |
| **Linux** | **OS Internals & Mitigations** (`reverseengineering.app` topics) | Kernel ASLR, kernel `lockdown`, `AppArmor`/`SELinux` MAC enforcement, `ptrace_scope`, and ELF binary hardening (RELRO, NX, PIE, stack canaries). | **Implemented (`v0.3.x`) Native Coverage**: [`hardening.py`](../vision_core/checks/hardening.py) checks `sysctl` (including ASLR/`ptrace_scope` where configured), kernel `lockdown`/`tainted`, and explicit `AppArmor`/`SELinux` enforcing mode. |
| **macOS** | **`mSCP`** (NIST macOS Security Compliance Project) | NIST/NSA/DoD open-source framework generating macOS CIS/STIG compliance baselines and profiles. | **Implemented (`v0.3.x`) — Advisory & Baseline Reference**: Vision audits core native controls (`FileVault`, `SIP`, `Gatekeeper`) plus analytics auto-submit (`DiagnosticMessagesHistory`) and references `mSCP` baselines. |
| **macOS** | **`Objective-See` Suite** (`LuLu`, `KnockKnock`, `BlockBlock`) | Lightweight macOS defensive tools: outbound firewall (`LuLu`), persistence inspector (`KnockKnock`), and real-time persistence monitor (`BlockBlock`). | **Complementary Tools**: Vision's `persistence.py` (`DYLD_INSERT_LIBRARIES`, `LaunchAgents`/`LaunchDaemons`, `codesign`) acts like a headless, cross-platform `KnockKnock` snapshot; `LuLu`/`BlockBlock` provide resident blocking outside Vision's daemonless scope. |
| **macOS** | **`privacy.sexy`** | Generates auditable macOS telemetry and privacy-hardening shell snippets. | **Implemented (`v0.3.x`) — Advisory Reference (Not Bundled)**: Referenced for user-driven macOS telemetry cleanup (`DiagnosticMessagesHistory` `AutoSubmit`). |
| **macOS** | **Apple Platform Security** | Native hardware/OS protections: `FileVault` (`fdesetup`), `SIP` (`csrutil`), `Gatekeeper` (`spctl`), `XProtect`, and `TCC` (Transparency, Consent, and Control). | **Native Coverage + Gap**: `FileVault`, `SIP`, `Gatekeeper` (`hardening.py`) and `XProtect`/`codesign` (`runtime.py`) are covered; `TCC` database permission posture is a lightweight future enhancement. |

### 3.2 Vision's Read-Only Advisory Rule for Telemetry & Bloat

> **Architectural Rule**: Vision must **NEVER** blindly modify, disable, or delete OS telemetry services, consumer features, or system packages. Modifying Windows services/registry keys or uninstalling OS packages can break Windows Update, Microsoft Store dependencies, enterprise MDM telemetry, or developer workflows.

Instead, Vision (`v0.5.0`) follows an implemented **read-only audit + actionable `LOW` advisory** pattern:
- **Windows**: Inspect telemetry and consumer-bloat posture read-only (`DiagTrack` service state, `AllowTelemetry` policy, `AdvertisingInfo` / `AdvertisingId`, `DisableWindowsConsumerFeatures`), and emit `LOW` (`Action Required` or `Visibility` per configuration) guidance pointing admins to vetted, user-controlled projects (`Win11Debloat`, `WinUtil`, `privacy.sexy`).
- **Linux**: Inspect non-essential telemetry/crash-upload services read-only (`apport`, `whoopsie`, `popularity-contest`) and suggest native package/service disablement commands or `privacy.sexy` / `DevSec` playbooks.
- **macOS**: Inspect diagnostic/analytics sharing settings read-only (`DiagnosticMessagesHistory.plist` `AutoSubmit`) and emit `LOW` remediation notes referencing `System Settings`, `mSCP`, or `privacy.sexy`.

---

## 4. Offensive/Detection References & SOC Event Engineering

Vision cross-references practitioner knowledge bases — **`The Hacker Recipes`** (`thehacker.recipes`), **`iRed.team`**, **`GTFOBins`**, **`EDRSilencer`**, **`OWASP Top 10`**, **`Ultimate Windows Security`** (`ultimatewindowssecurity.com`), **`EpicDetect`** (`epicdetect.io`), and **`SigmaHQ`** — strictly to improve **defensive host posture auditing and passive log triage**, never to ship offensive exploitation tooling.

### 4.1 Topic-by-Topic Coverage & Gap Matrix

| Domain / Reference Source | Current Vision (`v0.5.0`) Coverage | Status / Scope Decision |
| :--- | :--- | :--- |
| **Active Directory** (`The Hacker Recipes` / `iRed.team`: Recon, Movement, Persistence) | `dsregcmd /status` domain/Entra/MDM visibility, opt-in `PingCastle` (`--healthcheck --no-enum-limit`, strictly on AD domain-joined Windows hosts), opt-in Linux FreeIPA / Samba AD healthchecks (`hardening.run_linux_ad_audit`: `ipa-healthcheck` / `samba-tool dbcheck`), and Windows LAN/AD lateral-movement hygiene (SMB signing `RequireSecuritySignature`, LLMNR `EnableMulticast` / NetBIOS / WPAD disablement, NTLM `LmCompatibilityLevel`) in `hardening.py`; 24h Windows Security `Event 4720` (user created) and `Event 4732` (local admin/security group member added) in `runtime.py`. | **Implemented (`v0.4.0`)**: Opt-in Linux FreeIPA / Samba AD parity (`hardening.run_linux_ad_audit`) alongside `v0.3.x` Windows LAN/AD lateral-movement hygiene. *(Multi-host AD graphing like BloodHound remains Out-of-Scope).* |
| **Systems & Services / PrivEsc** (`GTFOBins`, `/etc/passwd`, services) | Unquoted Windows service paths, `AppInit_DLLs`, `Winlogon`, `IFEO`, `ld.so.preload`/`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `sudo`/`wheel` membership, non-root UID `0`, system-account interactive login shells (`/etc/passwd`), world-writable unit/executable checks (`persistence.py`), empty `/etc/shadow` hashes, `/tmp` sticky bit, `/proc/mounts` (`noexec`/`nosuid`/`nodev` on `/tmp` & `/dev/shm`), Linux **SUID/SGID `GTFOBins`** binary scan (`find ... -perm /6000`), and **`sudoers` `NOPASSWD`** rule audit (`hardening.py`). | **Implemented (`v0.4.0`)**: `/proc/mounts` hardening (`noexec`/`nosuid`/`nodev` on `/tmp`, `/dev/shm`) complementing `v0.3.x` `GTFOBins` & `sudoers` checks. |
| **Defense Evasion** (AV / EDR / **`EDRSilencer`**) | Windows Defender & XProtect/`auditd`/CrowdSec/Fail2ban health, Defender Exclusions (`Get-MpPreference`), Tamper Protection, `Controlled Folder Access`, `WDAC` (`Win32_DeviceGuard`), ASR rules, `auditpol /get /category:*` readiness, **`EDRSilencer` / WFP filter tampering** (`Event 5447`/`5157` + `netsh wfp show filters`), Linux **`AppArmor`/`SELinux`** enforcing mode, PowerShell Script Block Logging (`Event 4104`), Defender threat/tamper events (`1116`/`5001`), cleared logs (`1102`/`104`), `bcdedit` integrity flags (`testsigning`, `nointegritychecks`, `debug`), `WinVerifyTrust`/`codesign` process checks, and passive Sysmon `1`/`7`/`10` + `sysmonforlinux` (`hardening.py`, `runtime.py`). | **Implemented (`v0.4.0`)**: `auditpol /get /category:*` readiness, `WDAC`, and `Controlled Folder Access` alongside `v0.3.x` evasion defenses. |
| **Web Services / `OWASP Top 10`** | Static & local repository `appsec.py` pipeline: SCA (`osv-scanner` / `trivy fs`), secrets (`gitleaks`), IaC/Docker (`trivy config` / `hadolint`), and on-demand SAST (`Semgrep --sast`). | **Out-of-Scope**: Dynamic HTTP fuzzing/crawling (DAST), web exploitation, phishing infrastructure, and post-exploit HTTP pivoting remain excluded (see [POSITIONING.md](./POSITIONING.md)). |
| **Accounts & Sessions / Initial Access Protocols** | `SSH` version/config, Linux `/etc/ssh/sshd_config` (`PermitRootLogin`/`PasswordAuthentication`), Windows Schannel legacy SSL/TLS & FIPS, Linux `crypto-policies`/`openssl.cnf` `MinProtocol`, local GPG secret key count & PQC (`crypto.py`), `RDP`/NLA, `SMBv1`, SMB/NTLM protocol hardening (`hardening.py`), `Get-LocalUser` (`Guest`, `PasswordRequired`, `PasswordNeverExpires`), `net accounts`, PAM `pwquality`/`login.defs`, `Event 4625` failed logons, Security `Event 4722`/`4724`/`4728`, and `sudo`/SSH brute-force spikes (`runtime.py`). | **Implemented (`v0.4.0`)**: Linux `sshd_config` checks and OS-wide crypto policy visibility (Schannel, `crypto-policies`, `openssl.cnf`, GPG keyring count). |
| **Radio** (`Wi-Fi`, `Bluetooth`, `RFID`, Wireless keyboard/mouse) | Host Wi-Fi & Bluetooth hygiene (`network.py`): Windows `netsh wlan show profiles` (never `key=clear`) + `bthserv`, Linux `nmcli` + `bluetoothctl show`, and macOS Bluetooth power/discoverable state (`com.apple.Bluetooth`). | **Split Scope — Host Hygiene Implemented (`v0.4.0`)**: Local saved Open/WEP Wi-Fi and discoverable Bluetooth checks are implemented; hardware RF/RFID/wireless keyboard/mouse sniffing & replay remain **Out-of-Scope**. |
| **`SigmaHQ`** | Built-in pure-stdlib JSON Sigma rules (`win-shadow-delete`, `win-eventlog-clear`, `linux-log-tamper`, `cross-certutil-decode`) plus optional custom rules via `runtime.sigma_rules_path` (`vision_core/sigma.py`, `runtime.py`), alongside 24h native log parsers. | **Implemented (`v0.4.0`)**: Offline JSON Sigma rule evaluation over 24h command lines and event logs with zero SIEM indexer overhead. |

### 4.2 Top Windows Security Event IDs (`ultimatewindowssecurity.com` + `epicdetect.io`)

| Status | Log Channel | Event ID | Security Signal & Meaning |
| :--- | :--- | :--- | :--- |
| **Implemented (`v0.3.0`)** | Security | **`4625`** | Account failed to log on (brute-force / password-spraying spike triage in `runtime.py`). |
| **Implemented (`v0.3.0`)** | Security / System | **`1102` / `104`** | Audit log (`1102` Security) or System/Event log (`104`) cleared (anti-forensic defense evasion). |
| **Implemented (`v0.3.0`)** | System | **`41` / `1001`** | Unexpected reboot / kernel-power crash (`41`) or BugCheck BSOD (`1001`). |
| **Implemented (`v0.3.0`)** | System | **`7045`** | New Windows service installed (`System` channel). |
| **Implemented (`v0.3.0`)** | Windows Defender | **`1116` / `5001`** | Malware/threat detected (`1116`) or Real-Time Protection disabled/tampered (`5001`). |
| **Implemented (`v0.3.0`)** | Security | **`4720` / `4732`** | Local user account created (`4720`) or member added to security-enabled local group such as `Administrators` (`4732`). |
| **Implemented (`v0.3.0`)** | Sysmon Operational | **`1` / `7` / `10`** | Passive read-only triage (when Sysmon is already installed): process execution from Temp/user paths (`1`), unsigned image/DLL load (`7`), and `lsass.exe` process access (`10`). |
| **Implemented (`v0.3.x`)** | Security | **`4697`** | A service was installed in the system (Security-log counterpart to `7045` with caller account/SID context). |
| **Implemented (`v0.3.x`)** | Security | **`4698`** | A scheduled task was created (persistence tracking complementing `persistence.py` task baselines). |
| **Implemented (`v0.3.x`)** | Security | **`4722`** | A user account was enabled (detects re-activation of dormant/built-in accounts). |
| **Implemented (`v0.3.x`)** | Security | **`4724`** | An attempt was made to reset an account's password (account takeover / backdoor indicator). |
| **Implemented (`v0.3.x`)** | Security | **`4728`** | A member was added to a security-enabled global group (AD/domain privilege escalation). |
| **Implemented (`v0.3.x`)** | Security | **`5447`** | A Windows Filtering Platform (WFP) filter was changed — key indicator of **`EDRSilencer`** / EDR network-blackholing tampering. |
| **Implemented (`v0.3.x`)** | Security | **`5157`** | The Windows Filtering Platform has blocked a connection (correlates unexpected WFP blocks affecting EDR/telemetry or lateral movement). |
| **Implemented (`v0.3.x`)** | PowerShell Operational | **`4104`** | PowerShell Script Block Logging (verifies logging is enabled and surfaces high-signal obfuscated/suspicious script blocks in 24h triage). |
| **Implemented (`v0.3.x` / `v0.4.0`)** | Security (Audit Policy) | **`4688` + `auditpol`** | Audits Process Creation (`4688`) + `ProcessCreationIncludeCmdLine_Enabled` (`v0.3.x`) and full `auditpol /get /category:*` SOC subcategory readiness (`v0.4.0` in `hardening.py`). |

---

## 5. Explicitly Studied & Out-of-Scope Disciplines / Platforms (Permanent Memory)

To preserve Vision's daemonless, local-first, single-host posture identity, the following disciplines, platforms, and tools were explicitly evaluated and placed **permanently out-of-scope**:

| Excluded Discipline / Tool | Category | Why Permanently Out-of-Scope for Vision |
| :--- | :--- | :--- |
| **`OSINT`, `CYBINT`, `SIGINT`, `IMINT`, `GEOINT`, `Dorking`, `Geolocation`, `Link Analysis`** | External Intelligence & Investigation | Requires external web scraping, search-engine dorking, imagery/signals analysis, entity-graphing databases, and third-party APIs outside local host OS posture. |
| **`OpenCTI`, `MISP`, `TheHive`** | Threat Intel & SOC Case Platforms | Full multi-user server/database stacks for STIX/TAXII threat intelligence sharing and incident case management. Vision exports portable JSON/HTML snapshots (`reports/vision-report.html`, `state/last_report.json`) for standalone or future Fleet consumption instead. |
| **`CyberChef`** | Manual Analyst Workbench | Interactive browser-based encoding/decoding, hashing, and payload-carving workbench for analysts; not an automated host posture check. |
| **`bgp.tools`** | Internet Routing / ASN Lookup | External BGP prefix, RPKI, and ASN routing intelligence service; unrelated to local host configuration and violates offline-first defaults. |
| **`Offensive Execution & Playbooks`** (`Pivoting`, `Phishing`, `EDRSilencer` offensive binary, `ired.team` / `thehacker.recipes` exploitation recipes) | Red Team Execution | Vision is strictly a read-only Blue/Purple posture & drift validator. It **defends against** techniques like `EDRSilencer` (via WFP/Event `5447`/`5157` detection) rather than shipping or executing offensive binaries or attack playbooks. |
| **`Physical Security`** (`Locks`, `Lockpicking`, `Super secret zones`, hardware tampering) | Physical / Facility Security | Non-digital facility controls, physical locks, and physical-access assessments cannot be audited from host OS telemetry. |
| **`Hardware Radio`** (`RFID`, `Wireless keyboard/mouse` sniffing/replay) | Hardware RF / SDR | Requires dedicated RF transceivers/SDR hardware (`Proxmark`, `HackRF`, `Crazyradio`) and physical proximity; local OS Wi-Fi/Bluetooth hygiene is implemented in `v0.4.0`, while RF/RFID hardware probing remains permanently excluded. |
| **`Mobile Apps`** (`Android`, `iOS` app reversing & MDM mobile audits) | Mobile OS & AppSec | Requires mobile SDKs, APK/IPA decompilation pipelines, or MDM mobile APIs; Vision targets Linux, Windows, and macOS hosts. |
| **`MITRE ATT&CK for ICS / Mobile / IoT (EMB3D)`** | Specialized Non-Endpoint Matrices | OT/PLC/SCADA networks, mobile operating systems, and embedded firmware fall outside Vision's Linux/Windows/macOS server & workstation scope. |

---

## 6. Prioritized Gap Action Plan (Now vs. Later vs. Excluded)

### Priority 1 — Implemented (`v0.5.0`, `v0.4.0` & `v0.3.x`, 100% Local-First)

#### Implemented in `v0.5.0`
1. **Fileless Persistence, Trust Store, Container Bench, Plaintext `.env` & Opt-In Rootkits**:
   - **Windows WMI Subscriptions (`persistence.py`)**: queries `root\subscription` for custom `__EventConsumer` persistence (`HIGH`) + deterministic baseline (`--diff`).
   - **Windows Root CA Store (`crypto.py`)**: audits `Cert:\LocalMachine\Root` for MITM/dev CAs (`LOW`) + SHA-256 baseline (`--diff`).
   - **Container Inspect Hardening (`containers.py`)**: audits `docker.sock` mounts (`CRITICAL`), dangerous `CapAdd` (`HIGH`), unconfined `seccomp`/`apparmor` (`MEDIUM`), and `root` container users (`LOW`).
   - **Native Plaintext `.env` Hygiene (`appsec.py`, `hardening.py`)**: pure-stdlib `.env` audit (plaintext vs `SOPS`/`dotenvx`/Vault, POSIX `> 0600`, Git tracking, zero secret logging).
   - **Opt-In Linux Rootkit Scanners (`runtime.py`, `installer.py`)**: `runtime.run_rootkit_checks` (`false` by default) supporting `rkhunter` and `chkrootkit`.

#### Implemented in `v0.4.0`
1. **MITRE ATT&CK / ATLAS / D3FEND Tags (`vision_core/mitre.py`, `html.py`)**:
   - Automatic enrichment of findings with structured ATT&CK, ATLAS, and D3FEND tags exported in the JSON `mitre` field and rendered as badges in the static HTML dashboard.
2. **Hardening Gaps Closed (`hardening.py`)**:
   - **Windows**: `auditpol /get /category:*` subcategory readiness, `WDAC` (`Win32_DeviceGuard`), and Defender `Controlled Folder Access` (`EnableControlledFolderAccess`).
   - **Linux**: `/etc/ssh/sshd_config` (`PermitRootLogin`/`PasswordAuthentication`), `/proc/mounts` (`/tmp`, `/dev/shm` `noexec`/`nosuid`/`nodev`), and opt-in Linux FreeIPA/Samba AD parity (`hardening.run_linux_ad_audit`, `ipa-healthcheck` / `samba-tool dbcheck`).
3. **Crypto Complete Visibility (`crypto.py`)**:
   - Windows Schannel legacy SSL 3.0 / TLS 1.0 / TLS 1.1 & `FipsAlgorithmPolicy`, Linux `/etc/crypto-policies/state/current` & `openssl.cnf` `MinProtocol`, and local GPG secret key inventory (`gpg --list-secret-keys --with-colons`).
4. **Local Wi-Fi & Bluetooth Hygiene (`network.py`)**:
   - Windows `netsh wlan show profiles` (never `key=clear`) + `bthserv`, Linux `nmcli` + `bluetoothctl show`, and macOS Bluetooth power/discoverable state (`com.apple.Bluetooth`).
5. **BorgBackup, Offline Browser Threat-Intel, Opt-In CISA KEV & Offline JSON Sigma Rules**:
   - `backups.borg_repos` (`borg list --json --last 1`) + `borg` in `--install-missing` (`backups.py`, `installer.py`).
   - `browsers.threat_intel_file` offline malicious extension ID blocklist (`browsers.py`).
   - Opt-in CISA KEV enrichment (`cve.check_kev: false` default, `cve.kev_cache_path: "state/cisa_kev.json"` in `cve.py`).
   - **Offline JSON Sigma Rules (`vision_core/sigma.py`, `runtime.sigma_rules_path` in `runtime.py`)** + **Opt-In CISA KEV & CERT-FR** (`cve.py`).

#### Implemented in `v0.3.x` (100% Local)

1. **Windows / Linux / macOS Debloat & Telemetry Hygiene (`hardening`)**:
   - Read-only audits for Windows `DiagTrack`, `AllowTelemetry`, `AdvertisingId`/`AdvertisingInfo`, and `DisableWindowsConsumerFeatures`; Linux `apport`, `whoopsie`, and `popularity-contest`; macOS `DiagnosticMessagesHistory` `AutoSubmit` diagnostic/analytics flags.
   - Emits `LOW` advisory findings referencing vetted user-driven tools (`Win11Debloat`, `WinUtil`, `privacy.sexy`, `mSCP`) without auto-modifying OS settings.
2. **AV/EDR Evasion & `EDRSilencer` Defense (`hardening`, `runtime`, `network`)**:
   - Audits Windows Defender exclusions (`Get-MpPreference`), Tamper Protection (`IsTamperProtected`), and ASR rules.
   - Detects **`EDRSilencer` / WFP filter tampering** via Security Events `5447` / `5157` and read-only `netsh wfp show filters` inspection.
   - Audits PowerShell Script Block Logging (`Event 4104`) and `Event 4688` command-line audit policy readiness, plus Linux `AppArmor` / `SELinux` enforcing mode.
3. **Top SOC Windows Event IDs Expansion (`runtime`)**:
   - Extended 24h read-only `Get-WinEvent` triage alongside `4625`, `1102`, `104`, `41`, `1001`, `7045`, `1116`, `5001`, `4720`, `4732` to cover **`4697`**, **`4698`**, **`4722`**, **`4724`**, **`4728`**, **`5447`**, **`5157`**, and **`4104`**.
4. **Linux `GTFOBins` SUID/SGID & `AppArmor`/`SELinux` Enforcing (`hardening`, `persistence`)**:
   - Enumerates unexpected SUID/SGID binaries (`find ... -perm /6000`) cross-referenced against a curated static `GTFOBins` privilege-escalation list, audits `sudoers` `NOPASSWD` exposure, and verifies `AppArmor`/`SELinux` enforcing mode.
5. **Windows LAN/AD Lateral-Movement Hygiene (`hardening`, `network`)**:
   - Verifies SMB signing requirement (`RequireSecuritySignature`), LLMNR (`EnableMulticast`)/NetBIOS/WPAD disablement, and NTLM `LmCompatibilityLevel` posture.

### Priority 2 — Deferred (`v0.6.0+`)

> **Scope Decision**: **Fleet Mode** and **Native Notifications (Matrix, Telegram, SMTP, Webhooks)** were intentionally kept out of `v0.5.0` to keep single-host execution 100% local-first and daemonless, and remain deferred to `v0.6.0+`.

- **Fleet Mode (Hourly JSON Push/Pull & Central Dashboard)**: Central aggregation of `vision.py --format json` snapshots across Linux, Windows, and macOS hosts.
- **Native Notifications (Matrix, Telegram, SMTP, Webhooks)**: Outbound alert connectors (`smtplib`, Matrix client API, Telegram Bot API, webhooks).
- **External `nmap` Probe**: Bastion-based external Internet/NAT port verification.
- **Remote Registry Image Updates (`Diun`) & `apt` <-> CVE Correlation**: Upstream container digest tracking and OS package-to-CVE mapping.
- **Public DNS / RBL & HTTP Security Headers**: DNSBL, SPF/DMARC/DKIM, and HSTS validation for public endpoints.
- **Vendor-Specific WMI BIOS Checks & Remaining Minor Host Gaps**: Dell CCTK / Lenovo ThinkVantage / HP BIOS WMI providers, Windows `SeImpersonatePrivilege`/WDigest checks, and macOS `TCC` posture.

### Priority 3 — Permanently Out-of-Scope

- **Intelligence / OSINT / SOC Platforms**: `OSINT`/`CYBINT`/`SIGINT`/`IMINT`/`GEOINT`, `OpenCTI`, `MISP`, `TheHive`, `CyberChef`, `bgp.tools`.
- **Offensive Attack Execution**: Red Team pivoting, phishing, exploit frameworks, and offensive `EDRSilencer` / `ired.team` / `thehacker.recipes` exploitation execution.
- **Physical / Hardware RF / Mobile / ICS / IoT**: Physical locks, RFID/wireless-peripheral RF sniffing, Android/iOS mobile audits, and MITRE ATT&CK for `ICS`, `Mobile`, and `IoT (EMB3D)`.
