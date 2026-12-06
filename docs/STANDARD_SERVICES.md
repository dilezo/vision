# Standard OS Services & How Admins Analyze Them

On most Linux and Windows machines, security and health signals **already exist locally**, scattered across log files and CLI tools. This reference maps where those signals live, how admins usually inspect them, and how **Vision** unifies them into one local view.

## 1. Linux: Standard Services & Analysis

| Service / Source | Where the Data Lives (Logs / Files) | Typical Terminal Inspection | Vision Integration |
| :--- | :--- | :--- | :--- |
| **Systemd & Kernel** | `journald` (`/var/log/journal`), `dmesg` | `systemctl --failed`, `journalctl -p 3 -xb`, `systemctl list-unit-files --state=enabled` | `runtime.py` (failed units), `storage.py` (OOM killer), `persistence.py` (startup services) |
| **SSH / Sudo Auth** | `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) | `journalctl -u ssh --since "24h ago"`, `grep "Failed password" /var/log/auth.log` | `runtime.py` (recent auth failure spike) + `crypto.py` (`ssh -V`, `ssh -G`, `sshd -T`, `ssh-audit`) |
| **OS Updates & Reboots** | `/var/log/apt/history.log`, `/var/run/reboot-required` | `apt list --upgradable`, `apt-get -s upgrade`, `cat /var/run/reboot-required` | `updates.py` (pending updates + reboot flag) |
| **Firewall & Sockets** | `/var/log/ufw.log`, `kern.log` | `ss -tulpn`, `ufw status verbose`, `nft list ruleset` | `network.py` (unexpected `0.0.0.0`/`::` listeners + firewall state) |
| **Reverse Proxies / TLS** | `/var/log/nginx/error.log`, `/etc/letsencrypt/live/` | `openssl s_client -connect ...`, `openssl x509 -enddate`, `certbot certificates` | `crypto.py` (local cert expiry, TLS 1.3, PQC `CLASSICAL`/`HYBRID`/`HYBRID ENFORCED`) |
| **Docker** | `journalctl -u docker`, `docker logs <id>` | `docker ps`, `docker inspect`, `trivy image ...` | `containers.py` + `cve.py` + `databases.py` |
| **IDS (CrowdSec / Fail2ban)** | `/var/log/crowdsec.log`, `/var/log/fail2ban.log` | `cscli metrics`, `cscli decisions list`, `fail2ban-client status sshd` | `runtime.py` (IDS presence + active decisions) |

## 2. Windows: Standard Services & Analysis

| Service / Source | Where the Data Lives (Logs / Registry) | Typical Terminal Inspection | Vision Integration |
| :--- | :--- | :--- | :--- |
| **Event Logs** | `Security.evtx` (Event 4625 failed logons), `System.evtx` | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625}` | `runtime.py` (gracefully degrades to `INFO` without Admin rights) |
| **Windows Update & Reboots** | `C:\Windows\Logs\CBS\CBS.log`, Registry (`RebootRequired` / `CBS`) | `Get-HotFix`, `winget upgrade` | `updates.py` (`Get-HotFix`, `winget`, pending reboot registry keys) |
| **Windows Firewall** | `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log` | `netsh advfirewall show allprofiles`, `Get-NetFirewallRule` | `network.py` (profile state + inbound Allow rule count, minus Public Block rules) |
| **Sockets & Services** | Registry (`CurrentControlSet\Services`), SCM | `netstat -ano`, `tasklist`, `Get-CimInstance Win32_Service` | `network.py` (sockets + binary names), `persistence.py` (auto-start services), `runtime.py` (Auto services stopped with an error) |
| **Windows Defender & Hardware** | `Windows Defender/Operational` log, Registry (`SecureBoot`, `DeviceGuard`) | `Get-MpComputerStatus`, `manage-bde -status C:`, `Get-PhysicalDisk` | `runtime.py` (Defender), `hardening.py` (UAC, RDP/NLA, SMBv1, LSA, Secure Boot, HVCI, BitLocker), `storage.py` (RAM, physical disks) |

## 3. Why a Local Console + Static HTML Aggregator?

- **Without Vision**, admins must run 8–12 separate commands across logs and CLIs and have no easy way to tell what **changed** since yesterday (an accidental `0.0.0.0` Docker port, a PQC regression after a proxy reload, a pending reboot, or a newly added startup service).
- **With Vision**, everything stays **100% local** (no extra web daemon or exposed admin port), readable directly in the terminal (`--format console`) or in the standalone Master-Detail HTML dashboard (`reports/vision-report.html`).
