# Vision — Lightweight Security & Exposure Supervision (Linux & Windows)

**Vision** (`v0.2.0`) is a **100% local-first** security posture and exposure aggregator for **Linux** and **Windows** servers and workstations — built purely on the Python 3 standard library (**zero pip dependencies**, **zero exposed network ports**, **zero unsolicited outbound traffic**).

## Philosophy: "Posture Snapshot + Diff"

- **What Vision does NOT reinvent**: vulnerability databases and scanning engines (`trivy`, `openssl`, `ssh-audit`, `ss`, `netstat`, `apt`/`dnf`, `CrowdSec`, `Windows Defender`), real-time per-second metrics (Beszel/Prometheus), or heavy SIEM/XDR stacks (Wazuh).
- **What Vision DOES**:
  1. Orchestrates 13 local supervision checks (`system`, `storage`, `updates`, `network`, `crypto`, `databases`, `cve`, `containers`, `appsec`, `hardening`, `persistence`, `backups`, `runtime`).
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

## CLI Options

| Option | Description |
| :--- | :--- |
| `--config PATH` | Path to a custom `config.json`. |
| `--format console\|json\|html\|all` | Output format (default: `console`). |
| `--output-html PATH` | Output path for the static HTML report. |
| `--diff` | Compare against `state/last_report.json` and show `+new / -resolved`. |
| `--no-state` | Do not update `state/last_report.json` or `state/history.jsonl`. |
| `--no-color` | Disable ANSI colors in terminal output. |
| `--notify` | Send a webhook alert if `alerts.webhook_url` is set and new/HIGH/CRITICAL findings exist. |
| `--check MODULE` | Run a single module (`system`, `storage`, `updates`, `network`, `crypto`, `databases`, `cve`, `containers`, `appsec`, `hardening`, `persistence`, `backups`, `runtime`). |
| `--sast` | Enable Semgrep SAST scan inside `appsec` (on-demand only, disabled during daily runs). |

## Configuration (`config.json`)

Copy `config.example.json` to `config.json` and customize for your host:

- `network.exposed_ports_whitelist`: ports allowed on `0.0.0.0` / `::` (e.g., `[22, 80, 443]`).
- `crypto.local_cert_paths`: local certificate directories on Linux (default `["/etc/letsencrypt/live"]`); on Windows `Cert:\LocalMachine\My` is inspected locally.
- `crypto.tls_targets`: explicit TLS endpoints `{"host": "example.com", "port": 443, "expect_pqc": true, "starttls": ""}` (empty by default so runs stay 100% offline).
- `backups.targets`: local paths to monitor `{"name": "db", "path": "/var/backups/db", "max_age_hours": 48}`.
- `appsec.paths`: local repository directories for opt-in SCA (`osv-scanner`/`trivy fs`), Secrets (`gitleaks`), IaC (`trivy config`/`hadolint`), and on-demand SAST (`semgrep` via `--sast`).
- `hardening.run_lynis`: enable `lynis audit system --quick` if installed (`false` by default).
- `history.enabled` / `history.max_entries`: local rotating scan history `state/history.jsonl` (default `true`, `90` entries).

## Documentation

- [Command & API Reference + Coverage Summary](docs/COMMANDS_REFERENCE.md)
- [Market Positioning & Existing Tool Analysis](docs/POSITIONING.md)
- [Architecture & Module Contract](docs/ARCHITECTURE.md)
- [Standard OS Services & Inspection Methods](docs/STANDARD_SERVICES.md)
- [Roadmap: Implemented in v0.2 & v0.3+ Fleet Mode](docs/ROADMAP.md)
