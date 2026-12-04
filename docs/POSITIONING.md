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
