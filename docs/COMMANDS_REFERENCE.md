# Command & API Reference + Coverage Summary

This document catalogs **every CLI command, system file, and OS API** executed by **Vision** across all 15 modules, what each checks, required privileges, CLI flags, opt-in configuration keys, and an overall coverage assessment.

> **How Vision executes these checks:** **Vision itself is written 100% in Python 3 (standard library only)**. It acts as a local orchestrator: depending on the check and OS, a module either runs pure Python stdlib code, reads Windows Registry (`winreg`) or Win32 DLLs (`ctypes`) directly, parses OS/kernel files (`/proc`, `/sys`, `/etc`), or spawns native OS CLIs, PowerShell cmdlets, or optional 3rd-party CLI tools via `subprocess` (`vision_core/runner.py`).

### Execution Type / Language Legend

| Type / Language | How Vision Runs It |
| :--- | :--- |
| `Python stdlib` | Pure Python 3 standard library (`platform`, `shutil`, `os.stat`, `os.walk`, `ssl`, `socket`, `json`, `plistlib`, `re`, etc.), zero subprocesses. |
| `Python (winreg)` | Direct read-only Windows Registry queries via Python's built-in `winreg` module (no PowerShell/CMD spawned). |
| `Win32 API (ctypes)` | Direct Windows DLL calls (`kernel32`, `wintrust`, `crypt32`) via Python's built-in `ctypes`. |
| `OS File / Kernel Proc` | Direct read-only file parsing of `/proc/*`, `/sys/*`, `/etc/*`, `/run/*`, or local JSON/plist configs via Python `open()`/`pathlib` (no subprocess). |
| `OS CLI (Shell / CMD)` | Native OS command-line utilities invoked via `subprocess` (e.g., `ss`, `netstat`, `netsh`, `ufw`, `systemctl`, `journalctl`, `apt-get`, `dnf`, `pacman`, `fwupdmgr`, `bcdedit`, `auditpol`, `dsregcmd`, `schtasks`, `lsof`, `fdesetup`, `csrutil`, `spctl`, `defaults`, `codesign`). |
| `PowerShell` | Windows PowerShell cmdlets / CIM queries invoked via `powershell -NoProfile -Command ...` (e.g., `Get-HotFix`, `Get-PhysicalDisk`, `Get-NetFirewallRule`, `Get-MpPreference`, `Get-WinEvent`, `Get-CimInstance`, `Get-Tpm`, `Get-Partition`, `Get-LocalUser`). |
| `3rd-Party CLI` | Optional or opt-in external tools invoked via `subprocess` when installed (e.g., `docker`, `trivy`, `openssl`, `ssh-audit`, `smartctl`, `winget`, `brew`, `lynis`, `oscap`, `HardeningKitty`, `PingCastle`, `autorunsc`, `restic`, `borg`, `cscli`, `fail2ban-client`, `gitleaks`, `osv-scanner`, `hadolint`, `semgrep`, `skillspector`, `snyk-agent-scan`, `gpg`, DB/AI CLIs). |
| `HTTPS Feed (Opt-in)` | Opt-in read-only HTTPS JSON/RSS fetch via Python `urllib.request` (CISA KEV, ANSSI CERT-FR; disabled by default). |

*Combined entries use `+` (e.g., `OS CLI + OS File`, `Python (winreg) + PowerShell`) when a check combines multiple mechanisms.*

---

## CLI Flags & Opt-In Configuration Keys

### CLI Flags (`vision.py`)

```bash
python3 vision.py --launch
python3 vision.py --install-missing
python3 vision.py --install-missing --yes
python3 vision.py --format all --diff
python3 vision.py --check browsers --info
python3 vision.py --check hardening --no-state --no-color
python3 vision.py --check appsec --sast --format console
python3 vision.py --list-modules
python3 vision.py --tools
```

| Flag | Description |
| :--- | :--- |
| `--launch` | One-command launcher: offers `[a]ll / [y]es (one by one) / [N]o` installation of missing optional tools (and bootstraps `pipx` automatically if missing; on Windows `pipx` runs with `PIPX_HOME=~/.local/pipx`, created upfront, to avoid Microsoft Store Python's `AppData` redirection and uv's missing-project-directory error) on interactive TTYs before scanning, detects desktop UI vs SSH/headless, generates & opens the HTML report (or CLI console on SSH), and computes `--diff`. Modules run concurrently (up to 6) and an interactive terminal shows a `Scanning [done/N done] <running modules>... Ns` spinner on stderr (hidden when output is redirected). WinGet's `0x8A15002B` (already installed, no newer version) is reported as already installed, tools unpacked by WinGet outside `PATH` (`WinGet\Packages`, `Program Files\smartmontools\bin`) are detected, and HardeningKitty is installed from its latest GitHub release into the CurrentUser module path (it is not on the PowerShell Gallery). |
| `--install-missing` | Inspect `NOT INSTALLED` findings, print native install commands for the current OS, and prompt `[a]ll / [y]es (one by one) / [N]o` before installing any optional security tool (auto-bootstrapping `pipx` if required). |
| `-y`, `--yes` | Auto-confirm installing all missing optional tools without per-tool prompts (use with `--install-missing` or `--launch`). |
| `--config PATH` | Path to a custom `config.json`. |
| `--format console\|json\|html\|all` | Output format (default: `console`). |
| `--output-html PATH` | Output path for the static HTML report. |
| `--diff` | Compare against `state/last_report.json` and show `+new / -resolved`. |
| `--no-state` | Do not update `state/last_report.json` or `state/history.jsonl`. |
| `--no-color` | Disable ANSI colors in terminal output. |
| `--check MODULE` | Run a single check module (e.g. `--check browsers`, `--check hardening`, `--check runtime`). |
| `--sast` | Enable Semgrep SAST scan inside `appsec` (on-demand only, disabled in daily runs). |
| `--info` | Show module scope descriptions in console output (auto-enabled with `--check`). |
| `--list-modules` | Print all supervision modules with their scope descriptions and exit. |
| `--tools` | List all optional security tools supported by Vision with their installation status (`installed` / `missing`) and native install commands, then exit. |

### Zero-Prerequisite Bootstrap Scripts (`launch.sh` & `launch.ps1`)

| Script | Platform | Behavior |
| :--- | :--- | :--- |
| `./launch.sh` | Linux / macOS | Verifies `python3` (`3.10+`); if missing, prints the native install command (`apt-get`, `dnf`, `pacman`, `apk`, or `brew`), prompts `[y/N]` before installing, and executes `python3 vision.py --launch`. |
| `.\launch.ps1` | Windows (PowerShell 5.1+ / 7+) | Verifies `python` / `py -3`; if missing, prints the `winget install --id Python.Python.3.12 -e --source winget` command, prompts `[y/N]` before installing, and executes `vision.py --launch`. `Ctrl+C` exits cleanly with a single `Interrupted by user` line and exit code `130` (no traceback cascade). |

### Opt-In & Module Configuration Keys (`config.json`)

| Config Key | Default | Scope & Behavior |
| :--- | :--- | :--- |
| `browsers.enabled` | `true` | Enables/disables the `browsers` module (extensions baseline, high-risk permissions, forced policies, active proxies). |
| `browsers.threat_intel_file` | `""` | Optional path to an offline JSON/text blocklist of known-malicious browser extension IDs. |
| `cve.check_kev` | `false` | Opt-in CISA Known Exploited Vulnerabilities (KEV) correlation against Trivy CVE findings. |
| `cve.kev_cache_path` | `"state/cisa_kev.json"` | Local cache path for the CISA KEV catalog when `cve.check_kev` is enabled. |
| `cve.check_certfr` | `false` | Opt-in ANSSI CERT-FR security advisories & alerts correlation against Trivy CVE findings. |
| `cve.certfr_cache_path` | `"state/certfr_alerts.json"` | Local cache path for the CERT-FR alerts/advisories feed when `cve.check_certfr` is enabled. |
| `backups.restic_repos` | `[]` | List of local Restic repo targets (`name`, `repo`, optional `password_file`, `max_age_hours`); remote URIs are skipped by default unless `allow_remote: true`. |
| `backups.borg_repos` | `[]` | List of local BorgBackup repo targets (`name`, `repo`, optional `passphrase_file`, `max_age_hours`); remote URIs are skipped by default unless `allow_remote: true`. |
| `hardening.run_lynis` | `false` | Opt-in `lynis audit system --quick --no-colors` scan on Linux. |
| `hardening.run_openscap` | `false` | Opt-in `oscap xccdf eval` compliance scan using SCAP Security Guide (`*-ds.xml`) on Linux. |
| `hardening.run_hardeningkitty` | `false` | Opt-in `Invoke-HardeningKitty -Mode Audit -SkipMachineInformation` baseline check on Windows. |
| `hardening.run_pingcastle` | `false` | Opt-in `PingCastle.exe --healthcheck --no-enum-limit` on Windows (**strictly gated to AD domain-joined hosts**; skipped on standalone Workgroup PCs). |
| `hardening.run_linux_ad_audit` | `false` | Opt-in Linux domain/AD healthcheck (`ipa-healthcheck` for FreeIPA or `samba-tool dbcheck` for Samba AD). |
| `network.outbound_ports_whitelist` | `[53, 80, 123, 443]` | Whitelisted remote destination TCP ports for Zero-Trust Egress `ESTABLISHED` outbound connection monitoring in `network`; non-whitelisted ports emit `LOW` (`Non-Standard Port`) unless flagged higher (`C2 Port`, `Temp Binary`, `Reverse Shell`). |
| `persistence.run_autorunsc` | `false` | Opt-in Sysinternals `autorunsc`/`autorunsc64 -accepteula -a * -c -s -nobanner` extended autorun scan on Windows. |
| `runtime.sigma_rules_path` | `""` | Optional path to custom offline JSON Sigma rules evaluated alongside built-in rules in `vision_core/sigma.py`. |
| `runtime.run_rootkit_checks` | `false` | Opt-in Linux rootkit scan (`rkhunter --check --sk --rwo --nocolors` / `chkrootkit -q`); emits `NOT_INSTALLED` if neither is on `PATH`. |

---

## 1. `system` — OS Metadata, Disks, EOL & NTP

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows** | `Python stdlib` | `platform` + `shutil.disk_usage()` | Reads OS metadata and free/used capacity per mounted volume (`/` or `A-Z:\`). | Disk saturation (`85%` HIGH / `95%` CRITICAL), OS/Python version. | Standard user |
| **Linux** | `OS CLI (Shell)` | `timedatectl show -p NTPSynchronized --value` / `chronyc tracking` | Checks whether system clock is NTP-synchronized. | Clock drift (breaks TLS, TOTP, Kerberos, and log correlation). | Standard user |
| **Windows** | `OS CLI (CMD)` | `w32tm /query /status` | Reads Windows Time sync source (`Local CMOS Clock` vs NTP). | Unsynchronized local clock. | Standard user |
| **Linux / Windows** | `OS File + Python stdlib` | `/etc/os-release` / `sys.getwindowsversion().build` | Compares distro version or Windows build against built-in EOL table. | End-Of-Life OS releases no longer receiving security patches. | Standard user |
| **macOS** | `OS CLI (Shell)` | `sw_vers -productVersion` + `pgrep -x timed` | Checks macOS version against built-in EOL table and verifies the `timed` NTP daemon. | End-Of-Life macOS releases and stopped system clock sync. | Standard user |

---

## 2. `storage` — Memory, Inodes, CPU Load, OOM & Disks/RAID

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Windows** | `Win32 API (ctypes)` | `ctypes.windll.kernel32.GlobalMemoryStatusEx` | Queries global physical memory load via Win32 API (no CIM dependency). | RAM pressure (`90%` threshold). | Standard user |
| **Linux** | `OS File / Kernel Proc` | `/proc/meminfo` | Reads `MemTotal`, `MemAvailable`, `SwapTotal`, `SwapFree`. | RAM pressure and Swap usage. | Standard user |
| **Linux** | `Python stdlib` | `os.statvfs("/")` | Reads root filesystem inode counters. | Inode exhaustion (`85%` HIGH / `95%` CRITICAL). | Standard user |
| **Linux** | `OS CLI (Shell)` | `journalctl -k --since "24 hours ago" --no-pager` (fallback `dmesg`) | Searches kernel logs for `Out of memory: Killed process`. | Recent OOM Killer events terminating services/containers. | Standard user / `systemd-journal` |
| **Linux** | `OS File / Kernel Proc + 3rd-Party CLI` | `/proc/mdstat` & `zpool status -x` | Checks software RAID (`mdadm`) and ZFS pool health. | Degraded arrays or faulted ZFS pools (`CRITICAL`). | Standard user / `zpool` |
| **Linux** | `Python stdlib` | `os.getloadavg()` + `os.cpu_count()` | Compares 1m/5m/15m load averages against vCPU count. | CPU runaway or cryptomining (`15m load > 1.5 * vCPU`). | Standard user |
| **Linux** | `3rd-Party CLI` | `smartctl --scan-open` + `smartctl -H <dev>` | Runs S.M.A.R.T. health check on local physical disks. | Imminent disk hardware failure (`FAILED` -> `CRITICAL`). | `smartmontools` + `sudo` / `root` |
| **Windows** | `PowerShell` | `Get-PhysicalDisk \| Select-Object FriendlyName, HealthStatus, OperationalStatus \| ConvertTo-Json` | Queries Windows physical disk health via PowerShell. | Unhealthy physical drives (`CRITICAL`). | PowerShell / CIM |
| **macOS** | `OS CLI (Shell) + Python stdlib` | `sysctl -n hw.memsize`, `vm_stat`, `os.statvfs("/")`, `os.getloadavg()`, `diskutil info /` | Measures macOS memory pressure, root inodes, CPU load, and Apple SSD S.M.A.R.T. status. | High RAM usage, inode exhaustion, sustained CPU load, or failing S.M.A.R.T. status. | Standard user |

---

## 3. `updates` — OS Updates, App Upgrades & Pending Reboots

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux (Debian/Ubuntu)** | `OS CLI (Shell)` | `apt-get -s upgrade` | Simulates package upgrade without modifying the system. | Pending upgrades (`security` `HIGH`, general `LOW`), plus kept-back packages (`LOW`, often kernel/ABI updates needing `apt full-upgrade`). | Standard user |
| **Linux (RHEL/Fedora)** | `OS CLI (Shell)` | `dnf -q check-update` | Lists available DNF updates (`exit 100`). | Pending DNF updates. | Standard user |
| **Linux (Alpine)** | `OS CLI (Shell)` | `apk version -l <` | Compares installed packages against APK index. | Outdated APK packages. | Standard user |
| **Linux (Arch)** | `OS CLI (Shell)` | `pacman -Qu` | Lists locally known pending `pacman` upgrades (no `-Sy` network sync). | Pending Arch Linux package updates (`MEDIUM`). | Standard user |
| **Linux Firmware (LVFS)** | `OS CLI (Shell)` | `fwupdmgr get-updates --no-unreported-check --json` | Queries cached LVFS metadata for pending BIOS/UEFI, TPM, and NVMe firmware upgrades (zero network traffic). | Available hardware/UEFI firmware upgrades (`MEDIUM`). | Standard user |
| **Windows** | `PowerShell` | `Get-HotFix` (PowerShell) | Reads the 3 most recent Windows KB hotfixes and install dates. | Stale Windows patching (warns if latest hotfix > `45` days old). | Standard user |
| **Windows** | `OS CLI (CMD) / 3rd-Party CLI` | `winget upgrade --accept-source-agreements --disable-interactivity` | Lists third-party/user apps with pending `winget` upgrades. Only rows aligned on the table columns are counted, so localized messages (`3 upgrades available.`, explicit-targeting notice) are never counted as packages; packages that need explicit targeting are tagged `[explicit]` with a `winget upgrade --id` command. | Outdated applications on workstations/servers. | `winget` available |
| **Linux** | `OS File + Python stdlib + OS CLI` | `/run/reboot-required` & `/var/run/reboot-required`, `/boot/vmlinuz-*` vs `os.uname().release`, `needs-restarting -r` | Checks pending reboot flag files (`.pkgs`), detects newer installed kernels on `/boot` than the running kernel, and checks `needs-restarting -r` on RHEL/Fedora. | Pending system reboot (`MEDIUM`). | Standard user |
| **Windows** | `Python (winreg)` | `winreg` (`RebootRequired`, `RebootPending`, `PendingFileRenameOperations`) | Queries the 3 standard Windows Update / CBS pending reboot keys. `PendingFileRenameOperations` only counts when it holds file replacements (non-empty destination); delete-only entries, such as the `*.dll.0` cleanup Gaming Services re-queues at every boot, are ignored. | Pending system reboot (`MEDIUM`). | Standard user |
| **macOS** | `OS CLI (Shell) + 3rd-Party CLI` | `softwareupdate -l --no-scan` + `brew outdated --quiet` | Inspects cached macOS Software Updates (incl. restart flags) and outdated Homebrew formulae. | Pending macOS updates, required reboots, and outdated Homebrew packages (`LOW`). | Standard user |

---

## 4. `network` — Listening Sockets & Firewall Posture

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux** | `OS CLI (Shell)` | `ss -H -tulpn` (fallback `netstat -tulpn`) | Lists listening TCP/UDP sockets and owning processes. | Ports exposed on `0.0.0.0` / `::` outside whitelist. | Standard user (`sudo` shows all PIDs) |
| **Windows** | `OS CLI (CMD)` | `netstat -ano` + `tasklist /FO CSV /NH` | Lists listening sockets (EN/FR) and maps PIDs to executable names. | Unexpected exposed ports with binary names (`nginx.exe (pid:...)`). A process exposing several ports outside the whitelist yields one merged finding with a per-program block command (shared hosts such as `svchost.exe` are never merged). | Standard user |
| **Windows** | `Python (winreg) + OS CLI (CMD)` | `winreg` (`ProductOptions\ProductType`) + `sshd.exe` listener | Detects an OpenSSH server running on a Windows **workstation** (client edition), even though TCP/22 is in the default whitelist. | `sshd` on a workstation: `LOW` when the firewall limits it to Private/Domain, `MEDIUM` when it is open on Public. Not raised on Windows Server. | Standard user |
| **Linux** | `OS CLI (Shell)` | `ufw status` / `firewall-cmd --state` + `--list-ports` / `--list-services` / `nft list ruleset` | Checks host firewall state and parses inbound `ALLOW` ports/services (`ufw` / `firewalld`). | Disabled firewall, empty `nftables` ruleset, Zero-Trust inbound rule classification (`UDP/68` & `UDP/546` DHCP client `LOW` until whitelisted; discovery ports `5353, 5355, 1900` `LOW`; all other non-whitelisted ports `MEDIUM`), and rule drift (`--diff`). | `sudo` on some distros |
| **Windows** | `OS CLI (CMD)` | `netsh advfirewall show allprofiles state` | Checks `ON`/`OFF` state across Domain, Private, and Public profiles. | Disabled Windows Firewall profiles. | Standard user |
| **Windows** | `PowerShell` | `Get-NetFirewallRule` + `Get-NetFirewallPortFilter` | Counts enabled inbound `Allow` rules and inventories explicit numeric `LocalPort` rules alongside enabled inbound `Block` rules across `Public`, `Private`, `Domain`, and `Any` profiles. Store/MSIX rules whose names stay unresolved (`ms-resource:...`) are labeled with their executable and package name. | Rule sprawl (> `150` rules), explicit `Block` precedence over `Allow`, Zero-Trust inbound rule classification across all profiles (`UDP/68`/`546` DHCP client `LOW` until whitelisted; built-in discovery/P2P ports `LOW`; all other non-whitelisted ports `MEDIUM`), and rule drift (`--diff`). | PowerShell / CIM |
| **macOS** | `OS CLI (Shell)` | `lsof -nP -iTCP -sTCP:LISTEN` + `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | Lists listening TCP sockets and checks macOS Application Firewall global state. | Unexpected exposed ports (`0.0.0.0`/`::`/`*`) and disabled firewall. | Standard user |
| **Linux / Windows / macOS** | `OS CLI + 3rd-Party CLI` | `ip -o addr` + `wg` / `tailscale`, `ipconfig /all` + `rasdial`, `ifconfig` + `scutil --nc list` | Passively inventories active VPN tunnels (`WireGuard`, `OpenVPN`, `Tailscale`, `ZeroTier`, `IPsec`), assigned IPs, and DNS servers. | Deterministic SHA-256 baseline (`network:vpn:active:<hash>`, `INFO`) for `--diff` VPN/split-tunnel visibility. | Standard user |
| **Linux / Windows / macOS** | `OS CLI (Shell / CMD)` | `ss -H -tpn state established`, `netstat -ano` (+ `tasklist` / process path lookup), `lsof -nP -iTCP -sTCP:ESTABLISHED` | Zero-Trust Egress monitoring of `ESTABLISHED` non-loopback TCP outbound connections across expanded interactive shells/LOLBins (`bash`, `sh`, `cmd.exe`, `powershell.exe`, `nc`, `socat`, `mshta.exe`, `certutil.exe`, `ruby`, `perl`, `php`, `rundll32.exe`, `regsvr32.exe`), known C2 ports (`4444`, `4445`, `1337`, `31337`, `6667`, `9001`), temporary-path binaries, and `network.outbound_ports_whitelist`. | Active shell/LOLBin outbound connections (`CRITICAL`), known C2 ports (`HIGH`), temporary-path outbound binaries (`HIGH`), and non-standard outbound ports (`LOW`). | Standard user (`sudo` on Linux reveals all PIDs) |
| **Linux / Windows** | `OS CLI (Shell / CMD)` | `netsh advfirewall show allprofiles firewallpolicy` (Windows) / `ufw status verbose` (Linux) | Reads the default outbound firewall policy (`Allow` vs `Block`) across active host firewall profiles. | Default outbound firewall policy posture (`Outbound Policy` visibility for Zero-Trust Egress). | Standard user (`sudo` for `ufw`) |
| **Windows** | `OS CLI (CMD) + Python (winreg)` | `netsh wlan show profiles` + `netsh wlan show profile name=<name>` (never `key=clear`) + `winreg` (`bthserv`, `BTHPORT\Parameters`) | Audits saved Wi-Fi profiles for Open/WEP security and checks Bluetooth service & discoverability state without reading Wi-Fi keys. | Insecure Open/WEP saved Wi-Fi profiles (`MEDIUM`), discoverable Bluetooth (`LOW`), and wireless baseline (`INFO`). | Standard user |
| **Linux** | `OS CLI (Shell)` | `nmcli -t -f NAME,TYPE,SECURITY connection show` + `bluetoothctl show` | Inventories NetworkManager saved Wi-Fi security types and local Bluetooth controller power/discoverable state. | Open/WEP saved Wi-Fi connections (`MEDIUM`), discoverable Bluetooth controller (`LOW`), and wireless baseline (`INFO`). | Standard user |
| **macOS** | `OS CLI (Shell)` | `defaults read /Library/Preferences/com.apple.Bluetooth` (`ControllerPowerState`, `DiscoverableState`) | Checks local Bluetooth controller power and discoverable posture. | Discoverable Bluetooth (`LOW`) and powered/off Bluetooth visibility (`INFO`). | Standard user |

### Zero-Trust Firewall Rule Model (`network`)

- **OS-Required DHCP Client (`UDP/68` & `UDP/546`)**: Inbound `UDP/68` (DHCPv4 client) and `UDP/546` (DHCPv6 client) are classified as `OS Required (DHCP)` across Windows, Linux, and macOS. When **not** in `network.exposed_ports_whitelist`, they surface in `Action Required` as `LOW` with an explanation that they are nearly mandatory (stateful firewalls drop broadcast/multicast `DHCPOFFER`/`DHCPACK` replies against `0.0.0.0:68 -> 255.255.255.255:67`) and recommend adding `68`/`546` to `exposed_ports_whitelist` to explicitly acknowledge them (`Whitelisted`). By contrast, `UDP/67` (DHCP server) is **not** exempted on workstations.
- **Explicit `Block` Precedence**: Enabled inbound `Block` rules override `Allow` rules across matching profiles (`Public`, `Private`, `Domain`, `Any`). Overridden rules are marked `Blocked (overridden)` in Visibility with **zero** `Action Required` alert.
- **Discovery / P2P Hardening vs. Non-Whitelisted Ports**: Built-in Windows discovery & P2P rules (`67, 500, 547, 1900, 2869, 3540, 3702, 4500, 5353, 5355, 5357, 7680`) and Linux discovery ports (`5353, 5355, 1900`) emit `LOW` (`Open (Zero-Trust Optional)`). **All other** non-whitelisted, non-blocked inbound `Allow` ports emit `MEDIUM` regardless of profile (`Public`, `Private`, `Domain`, `Any`).

---

## 5. `crypto` — OpenSSH, PQC Posture & Certificates

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows** | `3rd-Party CLI` | `openssl version` + `openssl s_client -connect <h>:<p> -servername <h> -tls1_3 [-starttls ...]` + `-groups X25519` | Probes configured `tls_targets` (HTTPS, SMTP, IMAP, Postgres, MySQL, etc.) and tests a classical-only handshake. | Classifies PQC posture as `CLASSICAL`, `HYBRID` (fallback), or `HYBRID ENFORCED` (OpenSSL ≥ 3.5), plus TLS 1.3 and cert expiry. | `openssl` CLI (opt-in targets) |
| **Linux / Windows** | `Python stdlib` | Python `ssl` + `socket` | Fallback TLS handshake and `notAfter` parsing for `tls_targets`. | Certificate expiration (`15d` HIGH / `7d` CRIT), invalid chain, TLS < 1.2. | Opt-in targets |
| **Linux / Windows** | `OS CLI (Shell / CMD)` | `ssh -V` + `ssh -G localhost` / `sshd -T` | Reads OpenSSH version and effective client/server KEX algorithms. | Outdated OpenSSH (`< 9.8` `MEDIUM`), missing ML-KEM (`< 9.9`), and SSH PQC posture (`CLASSICAL` / `HYBRID` / `HYBRID ENFORCED`). | Standard user |
| **Linux** | `3rd-Party CLI / OS File` | `ssh-audit -j localhost` or `/etc/ssh/sshd_config` | Audits local SSH server configuration. | OpenSSH CVEs, `PermitRootLogin yes`, `PasswordAuthentication yes`. | `ssh-audit` optional |
| **Linux** | `3rd-Party CLI` | `openssl x509 -enddate -noout -in <file>` | Inspects local certificate files under `/etc/letsencrypt/live` (zero network). | Imminent local cert expiration / `certbot` timer failures. | Read access to `.pem` |
| **Windows** | `PowerShell` | `Get-ChildItem Cert:\LocalMachine\My` (PowerShell) | Inspects the local machine certificate store (zero network). | Local certificates expiring within `15d` / `7d`. | Standard user |
| **Windows** | `PowerShell` | `Get-ChildItem Cert:\LocalMachine\Root` (PowerShell) | Audits the Trusted Root CA store (zero network) and builds a SHA-256 baseline. | Local MITM/debugging proxy Root CAs (`LOW` — Fiddler, Burp, Charles, mitmproxy, ZAP, mkcert, Superfish) and root CA baseline drift (`--diff`). | Standard user |
| **Linux / Windows / macOS** | `Python stdlib + OS File` | Header & binary inspection on `~/.ssh/*`, `Downloads`/`Desktop` (`*.pem`/`*.key`), and `crypto.local_key_paths` | Parses PEM/PKCS#8 and OpenSSH key cipher headers (`openssh-key-v1`) + checks POSIX permissions (without logging key data). | Unencrypted SSH/PEM private keys (`MEDIUM`/`HIGH`) and loose key permissions (`> 0600` -> `HIGH`). | User read access |
| **Windows** | `Python (winreg)` | `winreg` (`SCHANNEL\Protocols\{SSL 3.0, TLS 1.0, TLS 1.1}\Server`, `Lsa\FipsAlgorithmPolicy`) | Audits OS-wide Schannel legacy SSL/TLS protocol enablement and FIPS policy state. | Explicitly enabled SSL 3.0 / TLS 1.0 / TLS 1.1 (`HIGH`/`MEDIUM`) and FIPS policy visibility (`INFO`). | Standard user |
| **Linux** | `OS File` | `/etc/crypto-policies/state/current` + `/etc/ssl/openssl.cnf` (`MinProtocol`) | Inspects system-wide crypto policy (`LEGACY` vs `DEFAULT`/`FUTURE`/`FIPS`) and OpenSSL `MinProtocol`. | Weak `LEGACY` system crypto policy or `MinProtocol` below `TLSv1.2` (`MEDIUM`/`HIGH`). | Standard user |
| **Linux / Windows / macOS** | `3rd-Party CLI` | `gpg --list-secret-keys --with-colons` | Counts local GPG secret keys in the user keyring (zero secret material read). | Local GPG secret key inventory integrated into OS crypto visibility (`INFO`). | Standard user |

---

## 6. `cve` — OS & Container Vulnerabilities

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows** | `3rd-Party CLI` | `docker ps --format {{.Image}}` | Lists images of currently running containers. | Active container image inventory. | Docker socket/daemon access |
| **Linux / Windows** | `3rd-Party CLI` | `trivy image --quiet --format json --severity HIGH,CRITICAL --ignore-unfixed <image>` | Scans each running image for fixable severe CVEs. | Actionable `HIGH`/`CRITICAL` container vulnerabilities. | `trivy` installed |
| **Linux** | `3rd-Party CLI` | `trivy rootfs --quiet --format json --severity HIGH,CRITICAL --ignore-unfixed /` | Optional (`scan_rootfs: true`) host OS & package CVE scan. | OS and language dependency CVEs on the host. | `trivy` installed |
| **Linux / Windows / macOS** | `HTTPS Feed (Opt-in) + Python stdlib` | Opt-in CISA KEV lookup (`cve.check_kev: true`, cached at `cve.kev_cache_path: "state/cisa_kev.json"`) | Cross-references discovered Trivy CVE IDs against the CISA Known Exploited Vulnerabilities catalog. | Elevates actively exploited CVEs (`CRITICAL` KEV flag) without modifying default offline behavior (`false` by default). | Optional cache or HTTPS to `cisa.gov` when opted in |
| **Linux / Windows / macOS** | `HTTPS Feed (Opt-in) + Python stdlib` | Opt-in ANSSI CERT-FR lookup (`cve.check_certfr: true`, cached at `cve.certfr_cache_path: "state/certfr_alerts.json"`) | Cross-references discovered Trivy CVE IDs against ANSSI CERT-FR advisories & alerts. | Flags CVEs referenced in CERT-FR alerts/advisories without modifying default offline behavior (`false` by default). | Optional cache or HTTPS to `cert.ssi.gouv.fr` when opted in |

---

## 7. `containers` — Docker Exposure & Hardening

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows** | `3rd-Party CLI` | `docker ps --format "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}"` | Lists active containers and host port bindings. | Ports published on `0.0.0.0` / `::` outside whitelist (classic UFW bypass). | Docker access |
| **Linux / Windows** | `3rd-Party CLI` | `docker inspect <ids...>` | Audits container hardening settings (`HostConfig.Privileged`, `Mounts`/`Binds`, `CapAdd`, `SecurityOpt`, `Config.User`). | `docker.sock` mount (`CRITICAL`), `--privileged` & dangerous `CapAdd` (`HIGH`), `seccomp=unconfined`/`apparmor=unconfined` (`MEDIUM`), and `root` container users (`LOW`). | Docker access |

---

## 8. `hardening` — OS, Boot/Firmware, Governance & Compliance Scanners

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux** | `Python stdlib + OS File` | `os.stat()` (`/etc/shadow`, `/etc/ssh/sshd_config`, `/etc/sudoers`, `/tmp`, `/boot`) + `/etc/shadow` | Checks POSIX permission bits (incl. `/tmp` sticky bit `1777` and `/boot` world-writable) and empty password hashes (when readable). | World-readable/writable security files, missing `/tmp` sticky bit, world-writable `/boot`, and empty password hashes (`CRITICAL`). | Standard user (`root` for `/etc/shadow`) |
| **Linux** | `OS File / Kernel Proc` | `/etc/ssh/sshd_config` (+ `/etc/ssh/sshd_config.d/*.conf`) & `/proc/mounts` | Parses SSH daemon settings (`PermitRootLogin`, `PasswordAuthentication`) with OpenSSH first-match semantics and verifies `/tmp` and `/dev/shm` mount flags (`noexec`, `nosuid`, `nodev`). | Root SSH login (`HIGH`), password auth enabled (`LOW`), and missing `noexec`/`nosuid`/`nodev` on `/tmp` or `/dev/shm` (`MEDIUM`/`LOW`). | File read access |
| **Linux** | `3rd-Party CLI (Opt-in)` | `ipa-healthcheck` / `samba-tool dbcheck` (opt-in `hardening.run_linux_ad_audit: true`) | Runs FreeIPA or Samba Active Directory health checks on domain-joined Linux servers. | Domain/directory replication & health errors (`MEDIUM`/`HIGH`, or `NOT INSTALLED`). | `ipa-healthcheck` or `samba-tool` + domain admin/read access |
| **Linux** | `OS CLI (Shell) + OS File` | `aa-status` / `getenforce` / `/sys/kernel/security/apparmor` / `/sys/fs/selinux/enforce` / `/proc/<pid>/attr/current` / `ps -eZ` / `semanage` / `getsebool`, `find ... -perm /6000`, `/etc/sudoers` + `/etc/sudoers.d/*` | Verifies `AppArmor`/`SELinux` enforcing mode and service-level confinement coverage (`unconfined` daemons, `complain` profiles, `unconfined_service_t`, permissive domains, risky booleans), scans SUID/SGID binaries against curated `GTFOBins` primitives, and audits dangerous `sudoers` `NOPASSWD` rules. | Disabled/permissive MAC (`MEDIUM`), unconfined AppArmor/SELinux network daemons & complain/permissive gaps (`LOW`), unexpected `GTFOBins` SUID/SGID binaries (`HIGH`), and broad `NOPASSWD` `sudo` rules (`HIGH`). | Standard user |
| **Linux** | `OS CLI (Shell) + OS File` | `systemctl is-active apport whoopsie` / `/etc/popularity-contest.conf` | Read-only telemetry and debloat hygiene audit (advisory guidance referencing `privacy.sexy`; alongside Windows `Win11Debloat`/`WinUtil` and macOS `mSCP` guidance). | Unhardened telemetry/crash-reporting services (`LOW` advisory; zero auto-modification). | Standard user |
| **Linux** | `OS File + OS CLI (Shell)` | `/etc/apt/apt.conf.d/20auto-upgrades` (`apt-get`) / `systemctl is-enabled dnf-automatic.timer` | Checks whether unattended security updates are enabled (or missing `20auto-upgrades` on `apt-get` hosts). | Auto-patching visibility and disabled automatic security updates alert (`LOW`, `hardening:linux:auto-updates-disabled`). | Standard user |
| **Linux** | `OS File / Kernel Proc` | `/proc/sys/kernel/randomize_va_space`, `fs/protected_symlinks`, `net/ipv4/conf/all/accept_redirects` | Reads active kernel sysctl parameters directly. | Disabled ASLR, missing symlink protection, ICMP redirect acceptance. | Standard user |
| **Linux** | `OS CLI (Shell)` | `lsblk -no FSTYPE` + `lsblk -J -o NAME,FSTYPE,PARTTYPE,SIZE,MOUNTPOINT` + `mokutil --sb-state` | Checks `crypto_luks` encrypted volumes, UEFI Secure Boot, and builds a deterministic SHA-256 partition layout baseline. | Disk encryption, boot integrity, and partition layout drift (`--diff`). | Standard user |
| **Linux** | `OS File / Kernel Proc + OS CLI` | `/sys/firmware/efi`, `/sys/class/tpm/tpm0`, `/sys/kernel/security/lockdown`, `/proc/sys/kernel/tainted`, `/boot/grub*/grub.cfg`, `systemctl get-default` | Audits UEFI vs Legacy BIOS, TPM presence, kernel lockdown mode, kernel taint bitmask, GRUB password protection, and default systemd target. | Legacy BIOS (`LOW`), kernel taint flags (`LOW`), missing GRUB password (`LOW`), and `rescue.target`/`emergency.target` boot defaults (`MEDIUM`). | Standard user |
| **Linux** | `OS CLI (Shell) + OS File` | `realm list`, `/etc/sssd/sssd.conf`, `which(ansible\|salt-minion\|puppet\|fleetd)`, `/etc/security/pwquality.conf`, `/etc/login.defs` | Detects domain join / SSSD / configuration agents and inspects PAM `minlen` and `PASS_MAX_DAYS`. | Domain/MDM governance visibility and weak PAM `minlen < 8` (`LOW`). | Standard user |
| **Linux** | `3rd-Party CLI (Opt-in)` | `lynis audit system --quick --no-colors` (opt-in `hardening.run_lynis: true`) | Runs a quick Lynis system audit. | Overall Lynis hardening index. | `lynis` + `sudo` |
| **Linux** | `3rd-Party CLI (Opt-in)` | `oscap info --profiles` + `oscap xccdf eval` on `/usr/share/xml/scap/ssg/content/*-ds.xml` (opt-in `hardening.run_openscap: true`) | Runs an OpenSCAP XCCDF compliance evaluation against local SCAP Security Guide datastreams. | Pass/fail rule counts and sample failed compliance rules (`MEDIUM` if any fail, or `NOT INSTALLED`). | `oscap` + `scap-security-guide` |
| **Linux / macOS** | `OS File + Python stdlib + OS CLI` | `/etc/exports`, `/etc/samba/smb.conf` (Linux), `os.scandir()`/`os.stat()` metadata on `Desktop`, `Downloads`, `/tmp`, `$HOME` dev credentials (`~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, `litellm_config.yaml`), shell history secret counts (`.bash_history`/`.zsh_history`), `systemctl is-active usbguard`, `/etc/modprobe.d/*.conf` (Linux) | Posture DLP: audits NFS/Samba shares, performs metadata-only scans for exposed sensitive files (`.kdbx`, `.pfx`, `.p12`, `.ovpn`, `.sql`, `.tfstate`, `.rdb`, `.bak`, `wp-config.php`, `laravel.log`, non-template `.env`), audits local cloud/dev credentials & shell history counts without logging secret values, and checks USB storage restrictions. | Insecure NFS exports (`HIGH`), active shares (`LOW`), exposed sensitive/staging files (`LOW`), plaintext dev credentials & shell history secrets (`MEDIUM`/`HIGH`), and Posture DLP summary (`INFO`). | Standard user |
| **Windows** | `Python (winreg)` | `winreg` (`EnableLUA`, `fDenyTSConnections`, `UserAuthentication`, `SMB1`, `RunAsPPL`, `UEFISecureBootEnabled`, `HypervisorEnforcedCodeIntegrity`, `DmaSecurity\AllowedBuses`) | Reads core Windows security, boot, and hardware integrity registry keys in `HKLM`. | UAC, RDP without NLA, SMBv1, LSA Protection (`RunAsPPL`), UEFI Secure Boot, HVCI (Memory Integrity), and Kernel DMA Protection. | Standard user |
| **Windows** | `OS CLI (CMD) + PowerShell` | `bcdedit /enum {current}` + `Get-Tpm` + `Win32_DeviceGuard` + `Win32_Processor` + `Get-Partition` | Audits Boot Configuration Data flags (`testsigning`, `nointegritychecks`, `debug`), TPM 2.0 readiness, VBS/Credential Guard, informative CPU clock speed, and partition baseline (incl. hidden/EFI/recovery counts). | `testsigning` (`HIGH`), `nointegritychecks` (`CRITICAL`), kernel `debug` (`MEDIUM`), unready TPM 2.0 (`LOW`), and partition layout drift (`--diff`). | Standard user (`bcdedit` may need Admin) |
| **Windows** | `OS CLI (CMD) + PowerShell` | `manage-bde -status C:` + `Get-LocalUser` | Queries BitLocker protection status and audits enabled local accounts (`Guest`, `PasswordRequired`, `PasswordNeverExpires`). | Drive encryption, enabled `Guest` (`HIGH`), `PasswordRequired=False` (`HIGH`), and `PasswordNeverExpires=True` (`LOW`). | Admin recommended (`manage-bde`) |
| **Windows** | `OS CLI (CMD) + Python (winreg)` | `dsregcmd /status` + `winreg` (`HKLM\SOFTWARE\Policies`, `WpcMonSvc`, `Parental Controls\Users`) + `net accounts` | Audits AD/Entra ID/Enterprise/Workplace join, MDM URL, GPO policy key count, Family Safety status, and password/lockout policy. | Governance/MDM/parental-control visibility and `min_password_len = 0` (`LOW`). | Standard user |
| **Windows** | `OS CLI (CMD) + Python stdlib + Python (winreg)` | `net share`, `os.scandir()`/`os.stat()` metadata on `Desktop`, `Downloads`, `C:\Users\Public`, `$HOME` dev credentials (`.aws\credentials`, `.docker\config.json`, `.kube\config`, `.npmrc`, `.pypirc`, `litellm_config.yaml`, `ConsoleHost_history.txt`), `winreg` (`USBSTOR\Start`, `RemovableStorageDevices\Deny_All`) | Posture DLP: inventories non-administrative SMB shares, performs metadata-only scans for exposed sensitive files (`.kdbx`, `.pfx`, `.p12`, `.ovpn`, `.sql`, `.tfstate`, `.rdb`, `.bak`, non-template `.env`), audits local cloud/dev credentials & PowerShell history counts without logging secrets, and checks USB removable storage policy. | Non-admin SMB shares (`MEDIUM`), exposed sensitive/staging files (`LOW`), plaintext dev credentials & shell history secrets (`MEDIUM`), USB restriction status, and Posture DLP summary (`INFO`). | Standard user |
| **Windows** | `PowerShell + 3rd-Party Module (Opt-in)` | `Import-Module HardeningKitty; Invoke-HardeningKitty -Mode Audit -SkipMachineInformation` (opt-in `hardening.run_hardeningkitty: true`) | Runs HardeningKitty Microsoft/CIS baseline audit via PowerShell. | Passed / Low / Medium / High compliance counts (`MEDIUM` if Medium/High > 0, or `NOT INSTALLED`). | PowerShell + HardeningKitty module |
| **Windows** | `3rd-Party CLI (Opt-in)` | `PingCastle.exe --healthcheck --no-enum-limit` (opt-in `hardening.run_pingcastle: true`) | Audits Active Directory domain health (**skipped automatically on standalone Workgroup PCs**). | Global Risk Score, Stale Objects, Privileged Accounts, and Trusts scores (`HIGH` ≥ 75, `MEDIUM` ≥ 30, or `NOT INSTALLED`). | AD domain-joined host + `PingCastle.exe` |
| **Windows** | `Python (winreg)` | `winreg` (`HKLM\SYSTEM\CurrentControlSet\Services\wuauserv\Start`, `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate`) | Checks whether Windows automatic updates are disabled (`wuauserv Start=4` or `NoAutoUpdate=1`). | Disabled Windows automatic updates (`LOW`, `hardening:win:auto-updates-disabled`). | Standard user |
| **Windows** | `Python (winreg)` | `winreg` (`DiagTrack`, `AllowTelemetry`, `AdvertisingInfo`, `DisableWindowsConsumerFeatures`) | Read-only audit of Windows telemetry and consumer-bloat posture, emitting `LOW` advisory guidance pointing to `Win11Debloat`, `WinUtil`, and `privacy.sexy`. | Unhardened telemetry/consumer features (`LOW`; zero auto-modification). | Standard user |
| **Windows** | `PowerShell + Python (winreg)` | `Get-MpPreference` + `Get-MpComputerStatus` + `Get-ProcessMitigation -System` + `winreg` (`EnableScriptBlockLogging`, `ProcessCreationIncludeCmdLine_Enabled`) | Audits Windows Defender exclusions, Tamper Protection, Attack Surface Reduction (ASR) rules per GUID (`Block` vs `Audit` vs missing critical rules), Controlled Folder Access (`Audit` vs `Block`), System Exploit Protection (`DEP`/`CFG`/`SEHOP`/`ASLR`), PowerShell Script Block Logging (`Event 4104`), and `Event 4688` cmdline audit readiness. | Defender exclusions (`MEDIUM`), disabled Tamper Protection (`HIGH`), missing/partial/audit ASR rules (`LOW`), CFA `Audit` (`LOW`), disabled Exploit Protection mitigations (`LOW`), and disabled Script Block Logging / `4688` cmdline auditing. | Standard user (Admin for full exclusions) |
| **Windows** | `PowerShell` | `Get-CimInstance Win32_DeviceGuard` (`CodeIntegrityPolicyEnforcementStatus`, `UsermodeCodeIntegrityPolicyEnforcementStatus`) | Queries Windows Defender Application Control (WDAC) kernel & user-mode code integrity enforcement state. | Unenforced or audit-only WDAC posture (`LOW`/`INFO`). | Standard user |
| **Windows** | `OS CLI (CMD)` | `auditpol /get /category:*` | Audits Windows Advanced Audit Policy subcategory readiness across key SOC categories (EN/FR output parsing). | Missing audit subcategories such as Process Creation or Filtering Platform Policy Change (`LOW`/`MEDIUM`). | Standard user / Admin |
| **Windows** | `Python (winreg)` | `winreg` (`LanmanServer` / `LanmanWorkstation` `RequireSecuritySignature`, `DNSClient` `EnableMulticast`, `NetBT`, `WPAD`, `Lsa\LmCompatibilityLevel`) | Audits LAN/AD lateral-movement hardening: SMB signing enforcement (`RequireSecuritySignature`), LLMNR (`EnableMulticast`) / NetBIOS / WPAD disablement, and NTLM `LmCompatibilityLevel`. | Missing SMB signing (`MEDIUM`), enabled LLMNR/NetBIOS/WPAD (`LOW`/`MEDIUM`), and weak NTLM (`LmCompatibilityLevel < 5`). | Standard user |
| **macOS** | `OS CLI (Shell) + Python stdlib` | `fdesetup status`, `csrutil status`, `spctl --status`, `os.stat()` (`/etc/sudoers`, `/etc/ssh/sshd_config`) | Checks FileVault disk encryption, System Integrity Protection (SIP), Gatekeeper, and sensitive permissions. | Disabled FileVault (`HIGH`), disabled SIP (`CRITICAL`), disabled Gatekeeper (`HIGH`), world-writable config files. | Standard user |
| **macOS** | `OS File + OS CLI (Shell)` | `DiagnosticMessagesHistory.plist` (`AutoSubmit`) / `defaults read` | Read-only check of macOS analytics/diagnostic auto-submission for debloat and telemetry hygiene (referencing `mSCP` and `privacy.sexy`). | Enabled analytics auto-submit telemetry (`LOW` advisory; zero auto-modification). | Standard user |
| **macOS** | `OS CLI (Shell)` | `defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled` | Checks whether macOS automatic software update checks are enabled (`1`) or disabled (`0`). | Disabled macOS automatic update checks (`LOW`, `hardening:macos:auto-updates-disabled`). | Standard user |

---

## 9. `persistence` — Startup Services, Privilege Drift & Opt-In `autorunsc`

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux** | `OS File + Python stdlib` | `/etc/passwd`, `/etc/group`, `authorized_keys`, `/etc/cron.d/*`, `/etc/crontab`, `/etc/ld.so.preload`, `/etc/environment`, `/etc/profile*`, `/var/spool/cron/*`, `/etc/systemd/system/*.timer` | Detects non-root UID `0`, system accounts (`uid < 1000`) with interactive login shells, `/etc/ld.so.preload` / `LD_PRELOAD` shared-library injection, world-writable or `/tmp`-referencing crons, and SHA-256 baselines. | UID `0`, interactive system shells (`MEDIUM`), `ld.so.preload` / `LD_PRELOAD` hijacks (`CRITICAL`), world-writable/temp crons, and baseline drift (`--diff`). | File read access (`root` for `/var/spool/cron` & other users' `.ssh`) |
| **Linux** | `OS CLI (Shell) + OS File` | `systemctl list-unit-files --type=service --state=enabled` + `/etc/systemd/system/*.service` (`dpkg-query -S` / `rpm -qf`) | Lists startup services, parses `ExecStart=` on custom local units, checks permissions (`0o002`), `/tmp`/`/dev/shm` paths, and package ownership. | World-writable service binaries (`CRITICAL`), temp execution (`HIGH`), unmanaged custom service binaries (`LOW`), and `--diff` drift. | Standard user |
| **Windows** | `Python (winreg) + OS CLI + PowerShell + Win32 API` | `winreg` (`Run`, `RunOnce`, `AppInit_DLLs`, `Winlogon`, `IFEO`), `net localgroup Administrators` / `Administrateurs`, `Get-LocalUser` / `net user`, `schtasks /Query /FO CSV /V /NH` | Sorted baselines (incl. enabled local users) + audits `AppInit_DLLs` DLL injection, `Winlogon` `Shell`/`Userinit`, `IFEO` `Debugger`, `WinVerifyTrust` Authenticode signatures, and task execution paths. | New autoruns, new local users, unsigned/tampered binaries, DLL/IFEO hijacks, or execution from `Temp`/`Downloads`/`Public`. | Standard user |
| **Windows** | `Python (winreg) + Win32 API (ctypes)` | `winreg` (`HKLM\SYSTEM\CurrentControlSet\Services`, `Start=2`, Win32 services) + `WinVerifyTrust` | Inventories auto-start Win32 services, verifies offline Authenticode signatures for 3rd-party binaries, and checks unquoted service paths. | Unsigned/tampered 3rd-party services, unquoted privilege-escalation service paths (`MEDIUM`), and startup drift (`--diff`). | Standard user |
| **Windows** | `3rd-Party CLI (Opt-in)` | `autorunsc` / `autorunsc64 -accepteula -a * -c -s -nobanner` (opt-in `persistence.run_autorunsc: true`) | Extended Sysinternals Autoruns CSV audit across drivers, WMI, LSA, and logon entries. | Unsigned or unverified enabled autorun entries (`MEDIUM`, or `NOT INSTALLED`). | `autorunsc` / `autorunsc64` on `PATH` |
| **Windows** | `PowerShell` | `Get-CimInstance -Namespace root\subscription` (`__EventFilter`, `__EventConsumer`, `__FilterToConsumerBinding`) | Audits WMI Permanent Event Subscriptions (excluding built-in SCM/BVT consumers) and computes a SHA-256 baseline. | Fileless WMI persistence (`CommandLineEventConsumer` / `ActiveScriptEventConsumer` -> `HIGH`) and WMI subscription drift (`--diff`). | Administrator |
| **macOS** | `OS File + OS CLI (Shell)` | `/Library/LaunchDaemons`, `/Library/LaunchAgents`, `~/Library/LaunchAgents`, `codesign -v`, `dscl . -read /Groups/admin`, `~/.ssh/authorized_keys`, `crontab -l` | Inventories launchd `.plist` items, detects `DYLD_INSERT_LIBRARIES` injection, verifies `codesign` signatures on 3rd-party binaries, plus admins/SSH/crons. | `DYLD_INSERT_LIBRARIES` injection (`CRITICAL`), tampered/unsigned LaunchItems, temp paths, and `--diff` drift. | Standard user |

---

## 10. `backups` & `runtime` — Backups, Services, 24h Critical Events & Passive Sysmon

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows / macOS** | `Python stdlib + 3rd-Party CLI` | `os.walk()` + `os.stat()` (`backups.targets`) + `restic -r <repo> snapshots --json --last` (`backups.restic_repos`) + `borg list --json --last 1` (`backups.borg_repos`) | Finds the newest non-empty file in configured backup directories and queries read-only snapshot freshness on local Restic and BorgBackup repositories (with optional `password_file`/`passphrase_file`; `restic` & `borg` supported in `--install-missing`). | Unconfigured (`LOW`), missing, empty, or stale backups/snapshots (`HIGH`), unreadable/locked repos (`MEDIUM`), missing `restic`/`borg` CLI (`NOT INSTALLED`), or skipped remote URIs (`INFO`). | Read access / `restic` / `borg` |
| **Linux** | `OS CLI (Shell)` | `systemctl --failed --no-legend --plain` | Lists failed systemd units. | Crashed or failed services. | Standard user |
| **Linux** | `3rd-Party CLI` | `cscli decisions list -o json` / `fail2ban-client` | Detects local IDS presence and active CrowdSec bans. | Missing brute-force protection. | `cscli` / `fail2ban-client` |
| **Linux** | `OS CLI (Shell) + OS File / Kernel Proc` | `journalctl -u ssh -u sshd --since "24 hours ago"` / `/var/log/auth.log` + `/proc/*/exe` (`dpkg-query -S` / `rpm -qf`) | Counts SSH auth failures and inspects `/proc/<pid>/exe` symlinks for transient/deleted binaries, world-writable executables, and non-package processes. | SSH brute-force spikes, transient/deleted execution (`HIGH`), world-writable running binaries (`CRITICAL`), and unmanaged binaries (`LOW`). | Log read access / Standard user |
| **Linux** | `OS CLI (Shell) + OS File` | `journalctl -p crit..emerg --since "24 hours ago"`, `dmesg`, `journalctl -t sudo` / `/var/log/auth.log` | Summarizes 24h critical/emergency journal entries, kernel panic/oops/MCE lines, and `sudo` authentication failure spikes (`≥ 5`). | Critical journal errors (`MEDIUM`), kernel panics/oops (`HIGH`), and repeated `sudo` failures (`MEDIUM`). | Log read access |
| **Linux** | `OS CLI (Shell) + 3rd-Party CLI` | `systemctl is-active auditd` + `clamd` / `clamscan` + passive `sysmon` (`systemctl is-active sysmon` + `journalctl -u sysmon --since "24 hours ago"`) | Checks `auditd`, ClamAV, and passively detects `sysmonforlinux` service state and suspicious 24h journal patterns (`/tmp/`, `/dev/shm/`, `memfd:`, `lsass`). | Security audit daemon & AV visibility, stopped `sysmon` (`MEDIUM`), or suspicious 24h Sysmon patterns (`HIGH`). | Standard user / Journal read access |
| **Windows** | `Win32 API (ctypes)` | `CreateToolhelp32Snapshot` + `WinVerifyTrust` + `CryptCATAdmin` (ctypes, offline) | Enumerates running processes, checks non-OS executables for offline Authenticode signatures (embedded, then system catalog, then MSIX package signature → `Package-Signed`) and `Temp`/`Downloads`/`Public` paths. | Tampered signatures (`CRITICAL`), transient execution (`HIGH`/`CRITICAL`), and unsigned running binaries (`LOW`). | Standard user |
| **Windows** | `PowerShell` | `Get-MpComputerStatus` (PowerShell) | Reads `RealTimeProtectionEnabled` and `AntivirusSignatureAge`. | Disabled Defender or stale signatures (> 7 days). | Standard user |
| **Windows** | `PowerShell` | `Get-WinEvent` (Security `1102`/`4625`/`4697`/`4698`/`4720`/`4722`/`4724`/`4728`/`4732`/`5157`/`5447`, System `104`/`41`/`1001`/`7045`, Defender `1116`/`5001`, PowerShell Operational `4104`, 24h) | Summarizes 24h critical events: log cleared (`1102`/`104`), crashes/BSOD (`41`/`1001`), service/task persistence (`7045`/`4697`/`4698`), Defender threat/tamper (`1116`/`5001`), account/group/password changes (`4720`/`4722`/`4724`/`4728`/`4732`), WFP changes/blocks (`5447`/`5157`), suspicious PowerShell script blocks (`4104`), and failed logons (`4625` ≥ `20`). | Log clearing (`HIGH`), Defender alerts/tamper (`HIGH`), crashes (`MEDIUM`), service/task persistence (`MEDIUM`/`LOW`), account/group changes (`MEDIUM`), WFP tampering/blocks (`HIGH`/`MEDIUM`), obfuscated PowerShell (`HIGH`/`MEDIUM`), and brute-force spikes (`MEDIUM`). | Administrator / `SYSTEM` (for Security log) |
| **Windows** | `OS CLI (CMD)` | `netsh wfp show filters` | Inspects active Windows Filtering Platform (WFP) filters read-only for anomalous block/callout filters targeting AV/EDR processes (`EDRSilencer` detection). | Suspicious WFP block filters silencing EDR/security agents (`HIGH`/`CRITICAL`). | Administrator (skipped gracefully if unprivileged) |
| **Windows** | `Python (winreg) + OS CLI + PowerShell` | `winreg` (`Sysmon64`/`Sysmon`) + `sc query` / `Get-Service` + passive `Get-WinEvent` (`Microsoft-Windows-Sysmon/Operational`, 24h Events `1`, `7`, `10`) | Passively detects Sysmon (zero driver installation) and summarizes 24h `lsass.exe` access (Event `10`), Temp executions (Event `1`), and unsigned DLL loads (Event `7`). | Missing Sysmon (`NOT INSTALLED`), stopped Sysmon (`MEDIUM`), `lsass.exe` access (`HIGH`), Temp execution (`LOW`), and unsigned DLL loads (`LOW`). | Standard user (Admin for Operational log) |
| **Windows** | `PowerShell` | `Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State!='Running'"` | Lists non-delayed Automatic services that are stopped with a non-zero `ExitCode` (excluding known transient ones). Services that ran and exited cleanly (`ExitCode 0`, e.g. updaters and installers) are not reported. | Automatic Windows services stopped with an error. | PowerShell / CIM |
| **macOS** | `Python stdlib + OS CLI (Shell)` | `plistlib` (`XProtect.bundle/Contents/Info.plist`), `launchctl list`, `ps -axo pid=,comm=`, `codesign -v` | Reads XProtect version, counts launchd jobs, and verifies `codesign` signatures & execution paths on non-Apple running processes. | Missing XProtect (`MEDIUM`), tampered/unsigned running processes, and execution from `/tmp` or `/Users/Shared`. | Standard user |
| **Linux / Windows / macOS** | `OS File / Kernel Proc + PowerShell + OS CLI` | `/proc/*/cmdline` (Linux), `Get-CimInstance Win32_Process` (Windows), `ps -axo pid=,comm=,args=` (macOS) | Active command-line triage (with secret/token redaction and self-PID exclusion) for reverse-shell idioms (`/dev/tcp`, `bash -i >&`, `nc -e`, `socat exec:`, `mkfifo`, `TCPClient`, `Invoke-PowerShellTcp`) and LOLBin/encoded downloads (`powershell -enc`, `mshta`, `certutil -urlcache`, `bitsadmin /transfer`, `curl\|wget \| sh`). | Active reverse-shell command lines (`CRITICAL`) and suspicious LOLBin/encoded download commands (`HIGH`). | Standard user |
| **Linux / Windows / macOS** | `Python stdlib` | `vision_core/sigma.py` (`DEFAULT_SIGMA_RULES` + `runtime.sigma_rules_path`) | Evaluates built-in and custom offline JSON Sigma rules against 24h process command lines and event logs (pure Python stdlib, secret redaction). | Volume shadow deletion (`win-shadow-delete`), event log clearing (`win-eventlog-clear`), log tampering (`linux-log-tamper`), `certutil -decode`, and custom JSON Sigma matches. | Standard user / Log read access |
| **Linux** | `3rd-Party CLI (Opt-in)` | `rkhunter --check --sk --rwo --nocolors` / `chkrootkit -q` (opt-in `runtime.run_rootkit_checks: true`) | Runs local Linux rootkit verification scanners read-only when explicitly opted in. | `rkhunter` warnings (`HIGH`), `chkrootkit` `INFECTED` indicators (`HIGH`), or missing scanner (`NOT INSTALLED`). | `sudo` / `root` recommended |

---

## 11. `databases` & `appsec` — Databases & Application Security

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows** | `3rd-Party CLI` | `postgres --version`, `psql --version`, `mariadbd --version`, `mysqld --version`, `redis-server --version`, `mongod --version` + `docker ps` | Detects local or containerized DB engines without credentials. | Installed versions and **End-Of-Life** status (PostgreSQL ≤ 13, MariaDB < 10.6, MySQL < 8.0, Redis ≤ 6, MongoDB < 6). | Standard user |
| **Linux / Windows** | `OS CLI + 3rd-Party CLI` | `ss -H -tulpn` / `netstat -ano` + `docker ps` | Inspects standard DB ports (`5432`, `3306`, `6379`, `27017`, `1433`). | `CRITICAL` alert if a database listens on `0.0.0.0` / `::`. | Standard user |
| **Linux** | `OS File` | Read-only `/etc/redis/redis.conf`, `pg_hba.conf`, `mysqld.cnf` / `50-server.cnf` | Checks bind address and authentication rules. | Redis missing `requirepass` or `bind 0.0.0.0`, PostgreSQL network `trust`, MySQL `bind-address = 0.0.0.0`. | Config read access |
| **Linux / Windows** | `3rd-Party CLI (Opt-in)` | `osv-scanner --format json -r <path>` / `trivy fs` (`appsec`, opt-in) | Scans dependency lockfiles in `appsec.paths`. | Vulnerable application dependencies (**SCA**) with fixes. | `osv-scanner` or `trivy` |
| **Linux / Windows** | `3rd-Party CLI (Opt-in)` | `gitleaks detect --no-git --source <path> --report-format json` (opt-in) | Scans local repos/configs for hardcoded tokens and API keys. | Secret leaks (`CRITICAL`). | `gitleaks` |
| **Linux / Windows / macOS** | `Python stdlib + OS CLI` | Native `.env`, `.git/config` & sensitive file scanner (`_audit_dotenv_files`, `_audit_repo_sensitive_files` + optional `git ls-files`) on `appsec.paths` | Detects plaintext vs encrypted (`SOPS`/`dotenvx`/`$ANSIBLE_VAULT;`) `.env` files, POSIX perms `> 0600`, Git tracking, `.git/config` embedded URL credentials, and exposed `terraform.tfstate`/`dump.rdb`/`config.bak`/`litellm_config.yaml` (zero secret values logged). | Git-tracked `.env` (`CRITICAL`), embedded `.git/config` URL tokens (`HIGH`), loose-perm `.env` (`HIGH`), plaintext `.env` / infra state / DB dumps (`MEDIUM`), recommending `SOPS + age`, `dotenvx`, OS Keychain/DPAPI, or Docker `secrets:`. | User read access |
| **Linux / Windows** | `3rd-Party CLI (Opt-in)` | `trivy config` + `hadolint --format json Dockerfile` (opt-in) | Audits local `Dockerfile` and `docker-compose.yml` files. | IaC / container misconfigurations. | `trivy` or `hadolint` |
| **Linux / Windows** | `3rd-Party CLI (On-demand)` | `semgrep --config auto --json --quiet <path>` (**on-demand via `--sast`**) | Static code analysis (**SAST**) excluded from daily automated runs. | Vulnerable code patterns when explicitly invoked with `--sast`. | `semgrep` + `--sast` |

---

## 12. `ai` — AI Runtimes, MCP Servers & Agent Skills

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows** | `3rd-Party CLI + Python stdlib` | `ollama`, `claude`, `codex`, `gemini`, `agy`, `lms`, `vllm` (`--version`) + `OLLAMA_HOST` | Inventories installed AI runtimes/agent CLIs and checks `OLLAMA_HOST` bind address. | Installed AI tooling and insecure `OLLAMA_HOST=0.0.0.0` binding (`HIGH`). | Standard user |
| **Linux / Windows** | `OS CLI (Shell / CMD)` | `ss -H -tulpn` / `netstat -ano` | Checks standard local AI inference ports (`11434`, `1234`, `8188`). | `CRITICAL` alert if Ollama, LM Studio, or ComfyUI listens on `0.0.0.0` / `::`. | Standard user |
| **Linux / Windows** | `Python stdlib + OS File` | JSON audit of Cursor, Claude Desktop/Code, Antigravity & Gemini MCP configs | Parses `mcpServers` (including `projects.*.mcpServers`) and hashes the inventory. | Hardcoded secrets in `env` (`HIGH`), plaintext remote HTTP (`HIGH`), shell wrappers (`MEDIUM`), and MCP config drift (`--diff`). | User read access |
| **Linux / Windows** | `Python stdlib + OS File` | Static scanner on `SKILL.md` and `.md`/`.mdc` agent rules | Scans skill/rule files across user & workspace agent directories. | Hidden Unicode tag smuggling (`CRITICAL`), prompt injection (`HIGH`), pipe-to-shell RCE (`HIGH`), credential exfiltration (`HIGH`), and skill tampering (`--diff`). | User read access |
| **Linux / Windows** | `3rd-Party CLI (Optional)` | `skillspector scan <dir> --no-llm --format json` (optional) | Runs NVIDIA SkillSpector offline when installed (`run_external_scanners: true`), once per distinct skill content (identical copies under `.claude`/`.cursor`/`.gemini` are scanned once), 4 in parallel. | Deep AST/YARA prompt injection, tool poisoning, and supply-chain skill findings. | `skillspector` on `PATH` |
| **Linux / Windows** | `3rd-Party CLI (Optional)` | `snyk-agent-scan scan --json --dangerously-run-mcp-servers` (opt-in) | Runs Snyk Agent Scan (legacy `mcp-scan`) only when `ai.agent_scan_allow_mcp_servers: true`: it must start every stdio MCP server and contact remote ones, and otherwise blocks on a per-server consent prompt. When installed but not allowed, an `INFO` finding explains how to enable it. | MCP tool poisoning, cross-origin shadowing, and toxic flows in local agent configs. | `snyk-agent-scan` on `PATH` |

---

## 13. `browsers` — Extensions, Forced Policies & System Proxies

| OS | Type / Language | Command / API Used | Purpose | What It Monitors | Privileges |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Linux / Windows / macOS** | `Python stdlib + OS File` | Profile file parsing (`manifest.json` for Chrome/Chromium/Edge/Brave, `extensions.json` for Firefox) + optional `browsers.threat_intel_file` | Inventories installed browser extensions, computes a deterministic SHA-256 baseline, inspects requested permissions, and matches extension IDs against an optional offline blocklist (`threat_intel_file`). | Known-malicious extension IDs (`HIGH`/`CRITICAL`), extension baseline drift (`--diff`), and high-risk permissions (`<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*`, `nativeMessaging`, `debugger`, `proxy`, `webRequestBlocking` -> `LOW`). | User read access |
| **Windows** | `Python (winreg)` | `winreg` (`HKLM`/`HKCU` `Software\Policies\{Google\Chrome,Microsoft\Edge,BraveSoftware\Brave,Mozilla\Firefox}`) | Reads managed browser policy registry keys and `ExtensionInstallForcelist`. | Forced policies (`ExtensionInstallForcelist`, `ProxyServer`, `ProxyPacUrl` -> `MEDIUM`, potential enterprise/adware persistence). | Standard user |
| **Linux** | `OS File + Python stdlib` | JSON files in `/etc/opt/chrome/policies/managed`, `/etc/chromium/policies/managed`, `/etc/opt/edge/policies/managed`, `/etc/firefox/policies/policies.json` | Reads system-wide managed Chromium/Firefox browser policies. | Forced `ExtensionInstallForcelist`, `ProxyServer`, or `ProxyPacUrl` policies (`MEDIUM`). | File read access |
| **macOS** | `Python stdlib + OS File` | `plistlib` (`/Library/Managed Preferences/com.google.Chrome.plist`, `com.microsoft.Edge.plist`) | Reads macOS managed browser preference `.plist` files. | Forced `ExtensionInstallForcelist`, `ProxyServer`, or `ProxyPacUrl` policies (`MEDIUM`). | Standard user |
| **Linux / Windows / macOS** | `Python (winreg) + Python stdlib` | `winreg` (`Internet Settings\ProxyEnable`, `ProxyServer`, `AutoConfigURL`) + `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` env vars | Detects active system or PAC proxy configurations (redacting `user:pass@` credentials). | Active system proxy or PAC URL (`LOW`). | Standard user |

---

## 14. Coverage Summary

With all 15 modules implemented, **Vision `v0.5.0`** covers the full **100% local-first** security posture, exposure, crypto/PQC/Schannel/`crypto-policies`/GPG/Windows Root CA, local Wi-Fi/Bluetooth hygiene, database, AI/MCP/skill, browser + offline threat-intel, boot/firmware/governance, Windows `auditpol`/WDAC/Controlled Folder Access, WMI persistence, Docker inspect hardening, native plaintext `.env` audit, Linux `sshd_config`/`/proc/mounts` & opt-in `rkhunter`/`chkrootkit`, 24h critical events, offline JSON Sigma rules (`sigma.py`), passive Sysmon, workstation hardening, Restic & BorgBackup freshness, MITRE ATT&CK / ATLAS / D3FEND enrichment (`vision_core/mitre.py` JSON `mitre` field + HTML badges), and opt-in CISA KEV / CERT-FR / AppSec / compliance (`OpenSCAP`, `Lynis`, `HardeningKitty`, `PingCastle`, `ipa-healthcheck`/`samba-tool dbcheck`) surface across **Linux**, **Windows**, and **macOS** without resident daemons or databases. Items intentionally deferred to `v0.6.0+` (Fleet Mode multi-host dashboard, native Matrix/Telegram/SMTP/webhook notifications, external `nmap` probes, `Diun` registry checks, `apt` <-> CVE correlation, public DNS/RBL/HSTS, and vendor WMI BIOS checks) are tracked in [ROADMAP.md](ROADMAP.md).
