# Vision — Zero-Dependency, Local-First Security Posture & Exposure Supervision (Linux, Windows & macOS)

**Vision** (`v0.5.0`) gives system administrators, developers, and security auditors instant, agentless visibility into a machine's security posture across **Linux**, **Windows**, and **macOS** servers and workstations.

Built purely on the **Python 3 standard library** (**zero pip dependencies**, **no resident daemon**, **zero exposed network ports**, **zero unsolicited outbound traffic**), Vision runs **15 read-only supervision modules**—covering Zero-Trust inbound/outbound network & firewall posture, OS/boot hardening, post-quantum crypto, persistence, 24h critical events & offline Sigma rules, backups, Docker, browsers, and local AI/MCP configs—and turns raw system signals into a **self-contained static HTML dashboard**, a concise **CLI summary**, and deterministic **`--diff` drift tracking** with copy-paste remediation commands in seconds.

### Demo & Static HTML Dashboard

![Vision Live Demo](docs/demo.gif)

![Vision Static HTML Dashboard](docs/dashboard.png)

## Quick Start (Cross-OS, Zero Python Packaging Deps)

- **Prerequisite**: **Python 3.10+** only (zero `pip install` needed).
- **Universal Python entry point**:

```bash
python vision.py --launch      # Windows (or python3 vision.py --launch on Linux/macOS)
```

`--launch` auto-detects the OS and whether a desktop GUI or headless/SSH session is active: on **Windows, macOS, and Linux desktops** it generates and opens the static HTML dashboard (`reports/vision-report.html`) alongside console output; in **SSH/headless sessions** it falls back cleanly to the CLI console. It always computes `--diff` against `state/last_report.json` and displays a tip if optional tools are missing.

- **Zero-prerequisite bootstrap scripts (repo root)**:
  - **Windows PowerShell**:
    ```powershell
    .\launch.ps1
    ```
  - **Linux / macOS**:
    ```bash
    chmod +x launch.sh
    ./launch.sh
    ```
  These scripts verify that Python 3 is available, offer a `[y/N]` installation via `winget` (Windows) or `apt-get` / `dnf` / `pacman` / `apk` / `brew` (Linux/macOS) if Python is missing, and then launch `vision.py --launch`.

- **Interactive missing-tool installer**:

```bash
python vision.py --install-missing
```

Reads `NOT INSTALLED` findings from the scan, prints the native package-manager commands for your OS, and prompts `[y/N]` before running anything.

## Philosophy: "Posture Snapshot + Diff"

- **What Vision does NOT reinvent**: vulnerability databases and scanning engines (`trivy`, `openssl`, `ssh-audit`, `ss`, `netstat`, `apt`/`dnf`, `CrowdSec`, `Windows Defender`), real-time per-second metrics (Beszel/Prometheus), or heavy SIEM/XDR stacks (Wazuh).
- **What Vision DOES**:
  1. Orchestrates 15 local supervision checks (`system`, `storage`, `updates`, `network`, `crypto`, `databases`, `cve`, `containers`, `appsec`, `ai`, `browsers`, `hardening`, `persistence`, `backups`, `runtime`) covering OS/boot/firmware & partition baselines, passive VPN tunnel posture (`WireGuard`, `OpenVPN`, `Tailscale`, `ZeroTier`, `IPsec`), Zero-Trust Egress visibility (`ESTABLISHED` outbound connections, C2 ports, temp-path binaries, and default outbound policy), local Wi-Fi & Bluetooth hygiene, OS crypto policies (Windows Schannel/FIPS, Linux `crypto-policies`/`openssl.cnf`, local GPG secret keys), Restic & BorgBackup snapshot freshness, instantaneous reverse-shell / LOLBin cmdline triage, offline JSON Sigma rules (`sigma.py`), Posture DLP (network shares, metadata-only exposed sensitive/staging files, USB restriction posture), Windows `auditpol`/WDAC/Controlled Folder Access, Linux `sshd_config`/`/proc/mounts` hardening, governance/GPO/MDM/parental controls, 24h critical event summaries, passive read-only Sysmon telemetry, browser extensions/policies/proxies (plus optional offline extension threat-intel), opt-in CISA KEV CVE enrichment, and opt-in compliance/AD scanners (`HardeningKitty`, `OpenSCAP`, `Lynis`, `PingCastle`, `ipa-healthcheck`/`samba-tool dbcheck`, Sysinternals `autorunsc`).
  2. Applies **strict anti-noise filtering**, enriches findings with **MITRE ATT&CK / ATLAS / D3FEND** tags (`vision_core/mitre.py` -> JSON `mitre` field + HTML badge rendering), and tracks **configuration/exposure drift** across runs (`--diff` + rotating local history `state/history.jsonl`).
  3. Outputs a clean **local terminal dashboard**, structured **JSON** (ready for automation or future central aggregation), or a **self-contained static HTML dashboard** (`reports/vision-report.html`) separating **Action Required** from **Server Visibility**.

## Per-OS Usage & Scheduled Deployment

### Linux

```bash
python3 vision.py --format all --diff
```

Deploy as a daily `systemd` timer:

```bash
chmod +x deploy/linux/install.sh
./deploy/linux/install.sh
```

### Windows

```powershell
python vision.py --format all --diff
```

Or via the PowerShell wrapper (opens the local HTML report):

```powershell
.\deploy\windows\run-vision.ps1 -OpenReport
```

Register a daily Windows Scheduled Task:

```powershell
.\deploy\windows\register-task.ps1
```

### macOS

```bash
python3 vision.py --format all --diff
open reports/vision-report.html
```

Install as a daily `launchd` LaunchAgent (`~/Library/LaunchAgents/com.vision.audit.plist`):

```bash
chmod +x deploy/macos/install.sh
./deploy/macos/install.sh
```

## CLI Options

| Option | Description |
| :--- | :--- |
| `--launch` | Auto-detect OS & desktop GUI vs headless/SSH: generates & opens HTML on desktop, falls back to console in SSH/headless, enables `--diff`, and tips on missing optional tools. |
| `--install-missing` | Inspect `NOT INSTALLED` findings, print native OS install commands, and prompt `[y/N]` before installing optional security tools. |
| `--config PATH` | Path to a custom `config.json`. |
| `--format console\|json\|html\|all` | Output format (default: `console`). |
| `--output-html PATH` | Output path for the static HTML report. |
| `--diff` | Compare against `state/last_report.json` and show `+new / -resolved`. |
| `--no-state` | Do not update `state/last_report.json` or `state/history.jsonl`. |
| `--no-color` | Disable ANSI colors in terminal output. |
| `--check MODULE` | Run a single module (`system`, `storage`, `updates`, `network`, `crypto`, `databases`, `cve`, `containers`, `appsec`, `ai`, `browsers`, `hardening`, `persistence`, `backups`, `runtime`). |
| `--info` | Show module scope descriptions under `[MODULES]` in console output (auto-enabled with `--check`). |
| `--list-modules` | Print all 15 supervision modules with their scope descriptions and exit. |
| `--tools` | List all optional security tools supported by Vision with their installation status and native install commands, then exit. |
| `--sast` | Enable Semgrep SAST scan inside `appsec` (on-demand only, disabled during daily runs). |

## Configuration (`config.json`)

Copy `config.example.json` to `config.json` and customize for your host:

- `network.exposed_ports_whitelist` / `network.outbound_ports_whitelist`: ports allowed on `0.0.0.0` / `::` (e.g., `[22, 80, 443]`), and whitelisted remote destination ports for Zero-Trust Egress `ESTABLISHED` outbound connection monitoring (default `[53, 80, 123, 443]`).
- `crypto.local_cert_paths`: local certificate directories on Linux (default `["/etc/letsencrypt/live"]`); on Windows `Cert:\LocalMachine\My` is inspected locally.
- `crypto.tls_targets`: explicit TLS endpoints `{"host": "example.com", "port": 443, "expect_pqc": true, "starttls": ""}` (empty by default so runs stay 100% offline).
- `cve.check_kev` / `cve.kev_cache_path`: opt-in CISA Known Exploited Vulnerabilities (KEV) correlation against Trivy CVE findings (`false` by default; caches locally at `"state/cisa_kev.json"`).
- `cve.check_certfr` / `cve.certfr_cache_path`: opt-in ANSSI CERT-FR advisories and alerts correlation against Trivy CVE findings (`false` by default; caches locally at `"state/certfr_alerts.json"`).
- `backups.targets` / `backups.restic_repos` / `backups.borg_repos`: local directory paths `{"name": "db", "path": "/var/backups/db", "max_age_hours": 48}`, local Restic repositories `{"name": "restic-local", "repo": "/var/backups/restic", "password_file": "/etc/vision/restic.pass", "max_age_hours": 48}`, and local BorgBackup repositories `{"name": "borg-local", "repo": "/var/backups/borg", "passphrase_file": "/etc/vision/borg.pass", "max_age_hours": 48}` (`borg list --json --last 1`; `borg` is also supported by `--install-missing`).
- `appsec.paths`: local repository directories for opt-in SCA (`osv-scanner`/`trivy fs`), Secrets (`gitleaks` + native zero-dependency plaintext `.env` audit for `SOPS`/`dotenvx`/Git-tracked/`.env` hygiene), IaC (`trivy config`/`hadolint`), and on-demand SAST (`semgrep` via `--sast`).
- `ai.enabled` / `run_external_scanners` / `extra_mcp_configs` / `extra_skill_paths`: audit installed AI runtimes (`ollama`, `claude`, `codex`, `gemini`, `agy`, `lms`, `vllm`), exposed inference ports (`11434`, `1234`, `8188`), MCP configs, and agent skills (`SKILL.md`). Optionally wraps NVIDIA [`skillspector`](https://github.com/NVIDIA/skillspector) (`skillspector scan <dir> --no-llm --format json`, 100% offline) and `snyk-agent-scan` / `mcp-scan` (`pip install snyk-agent-scan`) when installed on `PATH`.
- `browsers.enabled` / `browsers.threat_intel_file`: audit Chrome/Chromium/Edge/Brave/Firefox extensions (SHA-256 baseline + high-risk permissions), forced enterprise/adware policies, and active system/PAC proxies (`true` by default), plus optional offline malicious extension ID blocklist lookup (`threat_intel_file`).
- `hardening.run_lynis` / `run_openscap` / `run_hardeningkitty` / `run_pingcastle` / `run_linux_ad_audit`: opt-in CLI compliance and directory scanners (`false` by default) — `lynis`, `OpenSCAP` (`oscap`), and Linux FreeIPA/Samba AD parity (`ipa-healthcheck` / `samba-tool dbcheck` via `run_linux_ad_audit`) on Linux; `HardeningKitty` and `PingCastle` (AD domain-joined hosts only) on Windows.
- `persistence.run_autorunsc`: opt-in Sysinternals `autorunsc`/`autorunsc64` extended autorun coverage on Windows (`false` by default), alongside native WMI `root\subscription` persistence auditing.
- `runtime.unsigned_allowlist` / `runtime.sigma_rules_path` / `runtime.run_rootkit_checks`: optional list of trusted executable names or path substrings (e.g., `["pet.exe", "pyrefly.exe"]`) to mark `Allowlisted` in Visibility instead of raising `LOW` unsigned process findings, an optional path to custom offline JSON Sigma rules extending built-in rules in `vision_core/sigma.py`, and opt-in Linux `rkhunter`/`chkrootkit` verification (`false` by default).
- `history.enabled` / `history.max_entries`: local rotating scan history `state/history.jsonl` (default `true`, `90` entries).

## Documentation

- [Command & API Reference + Coverage Summary](docs/COMMANDS_REFERENCE.md)
- [Market Positioning & Existing Tool Analysis](docs/POSITIONING.md)
- [Architecture & Module Contract](docs/ARCHITECTURE.md)
- [Standard OS Services & Inspection Methods](docs/STANDARD_SERVICES.md)
- [Roadmap: Implemented in v0.5.0 & Future Releases](docs/ROADMAP.md)
- [Security Landscape, Frameworks (MITRE / Kill Chain) & Coverage Gap Analysis](docs/SECURITY_LANDSCAPE.md)
- [SME / SMB Security Audit Guide (Complementary Visibility Checklist)](docs/SMB_AUDIT_GUIDE.md)
