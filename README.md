# Vision — Lightweight Security & Exposure Supervision (Linux, Windows & macOS)

**Vision** (`v0.2.0`) is a **100% local-first** security posture and exposure aggregator for **Linux**, **Windows**, and **macOS** servers and workstations — built purely on the Python 3 standard library (**zero pip dependencies**, **zero exposed network ports**, **zero unsolicited outbound traffic**).

## Philosophy: "Posture Snapshot + Diff"

- **What Vision does NOT reinvent**: vulnerability databases and scanning engines (`trivy`, `openssl`, `ssh-audit`, `ss`, `netstat`, `apt`/`dnf`, `CrowdSec`, `Windows Defender`), real-time per-second metrics (Beszel/Prometheus), or heavy SIEM/XDR stacks (Wazuh).
- **What Vision DOES**:
  1. Orchestrates 14 local supervision checks (`system`, `storage`, `updates`, `network`, `crypto`, `databases`, `cve`, `containers`, `appsec`, `ai`, `hardening`, `persistence`, `backups`, `runtime`).
  2. Applies **strict anti-noise filtering** and tracks **configuration/exposure drift** across runs (`--diff` + rotating local history `state/history.jsonl`).
  3. Outputs a clean **local terminal dashboard**, structured **JSON** (ready for automation or future central aggregation), or a **self-contained static HTML dashboard** (`reports/vision-report.html`) separating **Action Required** from **Server Visibility**.

## Quickstart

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
| `--config PATH` | Path to a custom `config.json`. |
| `--format console\|json\|html\|all` | Output format (default: `console`). |
| `--output-html PATH` | Output path for the static HTML report. |
| `--diff` | Compare against `state/last_report.json` and show `+new / -resolved`. |
| `--no-state` | Do not update `state/last_report.json` or `state/history.jsonl`. |
| `--no-color` | Disable ANSI colors in terminal output. |
| `--check MODULE` | Run a single module (`system`, `storage`, `updates`, `network`, `crypto`, `databases`, `cve`, `containers`, `appsec`, `ai`, `hardening`, `persistence`, `backups`, `runtime`). |
| `--info` | Show module scope descriptions under `[MODULES]` in console output (auto-enabled with `--check`). |
| `--list-modules` | Print all 14 supervision modules with their scope descriptions and exit. |
| `--sast` | Enable Semgrep SAST scan inside `appsec` (on-demand only, disabled during daily runs). |

## Configuration (`config.json`)

Copy `config.example.json` to `config.json` and customize for your host:

- `network.exposed_ports_whitelist`: ports allowed on `0.0.0.0` / `::` (e.g., `[22, 80, 443]`).
- `crypto.local_cert_paths`: local certificate directories on Linux (default `["/etc/letsencrypt/live"]`); on Windows `Cert:\LocalMachine\My` is inspected locally.
- `crypto.tls_targets`: explicit TLS endpoints `{"host": "example.com", "port": 443, "expect_pqc": true, "starttls": ""}` (empty by default so runs stay 100% offline).
- `backups.targets`: local paths to monitor `{"name": "db", "path": "/var/backups/db", "max_age_hours": 48}`.
- `appsec.paths`: local repository directories for opt-in SCA (`osv-scanner`/`trivy fs`), Secrets (`gitleaks`), IaC (`trivy config`/`hadolint`), and on-demand SAST (`semgrep` via `--sast`).
- `ai.enabled` / `run_external_scanners` / `extra_mcp_configs` / `extra_skill_paths`: audit installed AI runtimes (`ollama`, `claude`, `codex`, `gemini`, `agy`, `lms`, `vllm`), exposed inference ports (`11434`, `1234`, `8188`), MCP configs, and agent skills (`SKILL.md`). Optionally wraps NVIDIA [`skillspector`](https://github.com/NVIDIA/skillspector) (`skillspector scan <dir> --no-llm --format json`, 100% offline) and `snyk-agent-scan` / `mcp-scan` (`pip install snyk-agent-scan`) when installed on `PATH`.
- `hardening.run_lynis`: enable `lynis audit system --quick` if installed (`false` by default).
- `runtime.unsigned_allowlist`: optional list of trusted executable names or path substrings (e.g., `["pet.exe", "pyrefly.exe"]`) to mark `Allowlisted` in Visibility instead of raising `LOW` unsigned process findings.
- `history.enabled` / `history.max_entries`: local rotating scan history `state/history.jsonl` (default `true`, `90` entries).

## Documentation

- [Command & API Reference + Coverage Summary](docs/COMMANDS_REFERENCE.md)
- [Market Positioning & Existing Tool Analysis](docs/POSITIONING.md)
- [Architecture & Module Contract](docs/ARCHITECTURE.md)
- [Standard OS Services & Inspection Methods](docs/STANDARD_SERVICES.md)
- [Roadmap: Implemented in v0.2 & v0.3+ Fleet Mode](docs/ROADMAP.md)
