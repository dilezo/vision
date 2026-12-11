# SME / SMB Security Audit Guide — What Vision Covers & What Else You Must Audit

This guide defines how **Vision (`v0.4.0`)** fits into a real-world **Small & Medium Business (SME / SMB / PME)** security audit, what **Vision covers natively**, where its **architectural boundaries** lie (such as zero-days and edge appliance bootkits), and the **complete checklist of complementary controls** an auditor or IT team must inspect alongside this script.

---

## 1. Where Vision Fits in an SME / SMB Audit

**Vision** is a **100% local-first, zero-dependency, agentless host posture scanner ("Flash Audit")** designed for individual **Windows, Linux, and macOS** endpoints and servers.

- **Ready for:** Rapid baseline pre-audits of representative workstations and servers, hardening verification, local exposure triage, startup persistence reviews, backup freshness verification, and client-ready HTML posture reporting without installing an agent or exposing a port.
- **Not a replacement for:** Continuous EDR/XDR monitoring, centralized SIEM log retention, full Active Directory / M365 cloud audits, external attack surface testing, network appliance integrity inspection, or organizational/GDPR/NIS2 governance.

### Case Study: Pre-Patch Zero-Days & Edge Bootkits (e.g., SharePoint 0-Day + Citrix NetScaler Bootkit)

When sophisticated threat actors exploit an enterprise application **two months before a vendor patch exists** (e.g., an exposed Microsoft SharePoint Server 0-day) and implant a **firmware/bootloader bootkit on an edge appliance** (e.g., Citrix NetScaler) that survives firmware upgrades, **no single local endpoint script sees the whole chain**. Here is the exact boundary:

| Threat Stage | What Vision Can Detect (Host Layer) | What Vision Cannot Detect (Out of Scope) | Required Complementary Control |
| :--- | :--- | :--- | :--- |
| **1. Pre-patch 0-Day Exploitation** | Post-patch visibility once KEV / CERT-FR / Trivy or OS/app advisories exist (`cve.check_kev`, `cve.check_certfr`, `updates`). Suspicious reverse shells, LOLBins, or unsigned temp binaries spawned during/after exploitation (`runtime`). | An **undisclosed 0-day** in SharePoint/Exchange/ERP **before** any CVE, signature, or vendor advisory exists; HTTP/IIS/worker memory exploits inside business applications. | **WAF / reverse proxy**, network isolation of admin portals, behavioral **EDR**, **SOC/SIEM correlation**, and minimizing internet-facing app surface. |
| **2. Edge Appliance Firmware Bootkit** | Indirect post-compromise signals *if* attackers pivot onto Windows/Linux hosts (new scheduled tasks/services, `sshd`/firewall changes, rogue local admins, outbound C2 connections, `4625`/`4720`/`7045` events, or Windows `bcdedit` `testsigning` / `nointegritychecks` / Secure Boot disabled). | **Appliance-internal firmware or bootloader persistence** inside closed/proprietary network appliances (Citrix NetScaler, Fortinet, Ivanti, Cisco, Palo Alto), where Vision cannot run and where malware hooks boot partitions across upgrades. | Vendor **IOC / integrity verification scripts**, **hardware/VM clean rebuild** (patching alone does *not* evict a bootkit), out-of-band management network, and **immutable configuration baselines**. |
| **3. Lateral Movement & Persistence** | `persistence` (services, Run keys, `schtasks`, crons, LaunchAgents, `ld.so.preload`, `autorunsc`), `hardening` (SMB signing, LLMNR/NetBIOS/NTLM, AD checks via `PingCastle` / `ipa-healthcheck`), `network` (outbound shells/C2, firewall drift). | Real-time blocking of in-memory token theft (LSASS/Kerberoasting/DCSync in real time between scans) or 90-day historical forensics once local 24h logs rotate or get cleared. | **EDR/XDR** on every host, **centralized off-host SIEM** (30–90+ days), **AD Tiering**, and phishing-resistant **MFA**. |

> **Key Operational Takeaway:** When a firmware-level bootkit or hypervisor-level implant is confirmed on an appliance or host, **applying a security patch is insufficient**. Incident response policy must enforce **clean wipe & rebuild from trusted golden images** plus credential/certificate/key rotation across AD and connected services.

---

## 2. Complementary Visibility Checklist Beyond Vision (SME / SMB Audit)

To perform a complete SME/SMB security audit alongside Vision, cover the **9 domains below**.

### Domain 1 — Edge Appliances, Firmware & External Attack Surface

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P0` | **Internet-facing perimeter inventory** (public IPs, domains, open ports, VPN portals, RDP/SSH gateways, SharePoint/Exchange/ERP) | Vision inspects the *local* host (`ss`/`netstat`), not external NAT/router exposure from the Internet. | External `nmap` scan, Shodan / Censys query, ISP/firewall NAT table review. |
| `P0` | **Firewall / VPN / Load Balancer firmware & EoL** (Fortinet, Citrix NetScaler, Ivanti, SonicWall, Cisco, pfSense/OPNsense) | Network appliances run separate OS/firmware not audited by local Python endpoint modules. | Manual admin console audit, vendor EoL & CVE advisories (CERT-FR / CISA KEV), dedicated vendor IOC scanners. |
| `P0` | **No exposed management interfaces** (Firewall/NAS/iDRAC/iLO/ESXi/Proxmox admin UIs reachable from WAN or untrusted LANs) | Requires perimeter + VLAN testing outside local host posture. | External/internal `nmap`, firewall WAN rules audit, out-of-band management check. |
| `P1` | **Email & Domain DNS security** (`SPF`, `DKIM`, `DMARC` `p=reject`, `MTA-STS`, TLS certs, HSTS, CAA) | Vision only inspects explicit `crypto.tls_targets` and stays offline by default. | `dig`/DNS audit, SSL Labs / `testssl.sh`, Hardenize / MXToolbox. |

### Domain 2 — Identity, Active Directory & Cloud / SaaS Tenants

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P0` | **Phishing-resistant MFA everywhere** (VPN, M365/Google Workspace, all Admin accounts, RMM/MSP remote tools, SaaS apps) | Vision has no cloud API credentials and does not query Entra ID / Okta / Google Workspace MFA policies. | Microsoft Entra ID / M365 Admin (`Conditional Access`, legacy auth block), Google Workspace Admin, `Maester`. |
| `P0` | **Full Active Directory attack paths** (ADCS/ESC1-ESC13, Kerberoasting, AS-REP Roasting, unconstrained delegation, Tier-0 ACLs, GPOs) | Vision checks workstation GPO keys and opt-in `PingCastle`, but cannot replace full AD graph & PKI analysis. | `PingCastle`, `Purple Knight`, `BloodHound` (SharpHound), `Locksmith` (ADCS). |
| `P1` | **M365 / Google Workspace / AWS / Azure / GCP posture** (mailbox auto-forwarding to external domains, over-privileged OAuth apps, public S3/Blob buckets, root MFA) | Vision is 100% local-first and deliberately excludes SaaS/Cloud API integrations. | `ScubaGear` (CISA), `ScoutSuite`, `Prowler`, `Maester`, cloud audit logs. |
| `P1` | **Account lifecycle & offboarding** (departed employees still active, shared generic accounts, dormant service accounts, contractor access) | Requires HR roster reconciliation against AD, M365, VPN, and SaaS tools. | HR vs AD/M365/VPN cross-check, AD inactive accounts export. |

### Domain 3 — Real-Time Detection, Telemetry & Centralized Logging (EDR / SIEM)

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P0` | **Managed EDR / XDR on all workstations & servers** (active process blocking, memory/injection protection, ransomware rollback) | Vision is a periodic snapshot audit; it **never** blocks malware in real time or monitors kernel callbacks continuously. | Verify EDR agent deployment coverage (`100%` of endpoints/servers) and tamper-protection policy. |
| `P0` | **Centralized, tamper-proof off-host log retention (SIEM)** (Windows Security/Sysmon, Linux auth/auditd, Firewall, VPN, M365 logs retained 30–90+ days) | Vision reads only the last **24h** of local logs; if an attacker clears local logs (`1102`/`104`) or wipes a host, local evidence is lost. | Wazuh, Graylog, Elastic Security, Sentinel, or managed SOC; verify firewall & AD logs actually arrive. |
| `P1` | **Alerting & triage SLA** (who receives high-severity alerts nights/weekends and what happens next) | Logging without an on-call/SOC workflow creates shelfware. | Review alert routing, test trigger, and escalation matrix. |

### Domain 4 — Business Applications, Web Apps & On-Premises Servers

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P0` | **Business application patching & exposure** (SharePoint, Exchange, Nextcloud, GitLab, GLPI, ERP, CRM, custom web portals) | OS package managers (`apt`/`Get-HotFix`) do not always track standalone third-party server apps or SharePoint/IIS builds. | Authenticated **OpenVAS / Greenbone**, `Nuclei`, vendor patch level inventory, `CVE` / `CISA KEV` / `CERT-FR` tracking. |
| `P1` | **Authenticated network vulnerability scan across subnets** | Vision runs locally on hosts where executed; printers, NAS, cameras, and unmanaged VMs do not run Python scripts. | `OpenVAS` / Greenbone, `Nessus`, or `Nmap` + `vulners`. |
| `P1` | **Web / API security & secret hygiene** (OWASP Top 10, authentication, WAF, `.env` / secrets encryption) | Vision `appsec` checks explicit local repo paths (`gitleaks`, `osv-scanner`, `--sast`), not live black-box web/API fuzzing or pentesting. | `OWASP ZAP`, `Burp Suite`, manual pentest for internet-facing apps; `SOPS + age` / `dotenvx` / vault for `.env`. |

### Domain 5 — Backup Resilience & Disaster Recovery (PRA / PCA)

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P0` | **3-2-1-1-0 backup rule (Offline / Immutable copy)** (at least 1 copy off-site AND immutable / WORM / air-gapped so ransomware + domain admin compromise cannot delete it) | Vision checks local folder freshness (`backups.targets`) and local `restic`/`borg` repos, not whether a domain admin or ransomware can delete your NAS/cloud backups. | Inspect Veeam Hardened Repo, immutable S3 Object Lock, offline cold tapes/drives, separate backup credentials (not AD-joined!). |
| `P0` | **Proven Restore Drills (RTO / RPO)** (actually restoring a VM, AD DC, database, and critical ERP data cleanly) | File existence/age in `backups` does **not** prove the backup is uncorrupted, unencrypted by malware, or bootable. | Review dated restore test logs; perform a live test restore during audit if none exist. |
| `P1` | **Scope completeness** (AD System State, Hypervisors ESXi/Proxmox config, Firewall configs, M365/Google Workspace SaaS backups) | Many SMEs back up file shares while forgetting AD, switch/firewall configs, or SaaS mailboxes. | Compare critical asset list against actual backup jobs. |

### Domain 6 — Network Segmentation, East-West Isolation & Remote Access

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P1` | **VLAN segmentation** (Separate Servers, Admin/Mgmt, Workstations, Guest Wi-Fi, VoIP, Printers/IoT/Cameras) | Vision checks host firewall rules (`ufw`/Windows Firewall), not L2/L3 switch VLANs or core firewall inter-VLAN ACLs. | Switch/firewall config review + internal lateral reachability test between Guest/Workstation/Server/Mgmt VLANs. |
| `P1` | **Workstation-to-workstation isolation & SMB/RDP blocking** | One infected laptop should not reach `TCP/445` (SMB) or `TCP/3389` (RDP) on every other workstation. | Host firewall baseline verification + core/switch ACL inspection. |
| `P1` | **Remote Support / RMM / MSP security** (AnyDesk, TeamViewer, RustDesk, ScreenConnect, Splashtop) | Vision flags listening ports like `7070`, but cannot verify unattended-access passwords, IP allowlists, or vendor MFA policies. | Audit RMM tenant MFA, conditional access, session logging, and remove unauthorized remote tools. |
| `P2` | **Internal DNS filtering & Egress controls** (blocking direct outbound SMB `445`, raw DNS `53` bypass, or known malicious C2 domains at the gateway) | Vision audits *current* outbound sockets on the host, not gateway DNS sinkholing (Pi-hole/NextDNS/Firewall DNS filter) or gateway egress ACLs. | Core firewall outbound rule review + DNS resolver configuration check. |

### Domain 7 — Multi-Host / Fleet Rollout & Exhaustive Asset Inventory (CMDB)

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P1` | **Complete Asset & Shadow IT Inventory** (servers, laptops, hypervisors ESXi/Proxmox/Hyper-V, NAS, printers, mobile devices, AI tools) | Vision runs per-host; hosts missing from the inventory won't be scanned unless discovered on the network. | Active subnet discovery (`nmap -sn`), DHCP/AD/MDM/Intune reconciliation, hypervisor cluster list. |
| `P1` | **Consistent Multi-Host Execution & Aggregation** | Vision `v0.4.0` writes per-host JSON/HTML reports (`Fleet Mode` centralization is targeted for `v0.5.0+`). | Deploy/run Vision via GPO, Intune, or Ansible across a representative sample (1 DC, 2–3 key app/file servers, 3–5 workstations across profiles) and aggregate JSON outputs. |

### Domain 8 — Governance, People, Vendors & Compliance (ANSSI / CIS v8 / NIS2 / GDPR)

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P0` | **Incident Response Plan (IRP) & Offline Playbook** (who calls whom, CSIRT/cyber-insurance/ANSSI-CERT contacts, network isolation steps, printed offline copy) | Technical posture scripts cannot verify organizational readiness when AD and email are down during a ransomware attack. | Document review + 30-minute tabletop scenario interview with IT & management. |
| `P1` | **Password Management & Secrets Sharing** (Bitwarden / KeePassXC / 1Password instead of shared Excel sheets or browser plaintext storage) | Vision flags `.kdbx`/`.env` in Downloads/Desktop and weak OS policies, not how teams share SaaS/admin credentials. | Team interviews, shared-drive spot check, enterprise password manager policy review. |
| `P1` | **Phishing & Security Awareness** | Human factor is the #1 SME initial access vector alongside exposed edge services. | Review onboarding/annual awareness training and phishing simulation metrics. |
| `P2` | **Third-Party / MSP / Supplier Risk & GDPR/NIS2** (data processing agreements, MSP access controls, NIS2/ANSSI 40-measure hygiene mapping) | Legal, contractual, and regulatory controls sit outside endpoint inspection. | Review supplier access contracts, MFA requirements for MSPs, GDPR registry, and CIS v8 / ANSSI Hygiene checklist. |

### Domain 9 — Physical Security, Hardware Lifecycle & Endpoint Encryption

| Priority | What Must Be Audited | Why Vision Doesn't Cover It | Recommended Tools / Method |
| :--- | :--- | :--- | :--- |
| `P1` | **Server Room, Rack & Physical Port Security** (locked server room, badge/key log, UPS health, disabled unused wall Ethernet jacks in public reception) | Physical locks, camera retention, and unlocked reception RJ45 ports are purely physical checks. | On-site physical walkthrough. |
| `P1` | **Mobile / Laptop Physical Theft Controls** (auto-lock timeout, BitLocker/FileVault recovery key escrow in AD/Intune/MDM, BIOS/UEFI supervisor password) | Vision checks BitLocker/FileVault and TPM readiness, but cannot confirm whether BitLocker recovery keys are backed up off the laptop or whether a physical BIOS supervisor password is set across all vendors. | Spot-check BIOS/UEFI password on laptops + verify recovery key escrow in AD/Intune/MDM. |

---

## 3. Practical 4-Phase SME Audit Workflow Using Vision

1. **Phase 1 — Scope & Discovery (Day 1 Morning):**
   - Gather asset inventory (AD, MDM, hypervisors, network diagram, cloud tenants, edge appliances).
   - Run external perimeter scan (`nmap` + DNS/SPF/DMARC + exposed portals check).
2. **Phase 2 — Vision Host Flash Audit (Day 1):**
   - Run Vision (`python3 vision.py --format all --diff` or `.\launch.ps1` / `./launch.sh`) on **key servers** (DC/File/App/DB/Backup servers) and **3–5 representative workstations** (Admin, Dev, Finance, Standard User).
   - Enable opt-in flags where relevant: `cve.check_kev: true`, `cve.check_certfr: true`, `hardening.run_pingcastle: true` (on AD), `hardening.run_linux_ad_audit: true`, `appsec.paths` (if in-house dev exists).
   - Inspect generated static HTML dashboards for immediate `CRITICAL`/`HIGH` host issues (exposed ports, outbound shells/C2, missing BitLocker/Firewall/Defender Tamper, weak SMB/LLMNR, unencrypted keys, pending reboots/security updates).
3. **Phase 3 — Complementary Deep Checks (Day 1–2):**
   - Edge appliances & VPN firmware/IOC verification (`Domain 1`).
   - AD (`PingCastle` / `Purple Knight` / `BloodHound`) + M365/Entra MFA & Conditional Access (`Domain 2`).
   - EDR coverage, centralized SIEM log flow, and **immutable backup + live restore test** (`Domains 3 & 5`).
   - VLAN segmentation test, OpenVAS internal scan, and Governance/IRP tabletop interview (`Domains 4, 6, 8, 9`).
4. **Phase 4 — Client Deliverable (Day 3):**
   - Combine **Vision HTML host posture snapshots** (concrete, developer/sysadmin-ready fixes) with an **Executive & Technical Roadmap** prioritized into:
     - **P0 (0–7 days):** Exposed perimeter services, missing admin MFA, unpatched KEV/edge vulnerabilities, offline/immutable backup gaps, active compromise/bootkit rebuilds.
     - **P1 (1–4 weeks):** AD tiering & hardening, EDR/SIEM rollout, VLAN isolation, host remediation from Vision findings.
     - **P2 (1–3 months):** Governance/IRP drills, SaaS posture, Zero-Trust egress hardening, continuous quarterly Vision `--diff` posture checks.
