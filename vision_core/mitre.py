"""MITRE ATT&CK, ATLAS, and D3FEND enrichment for Vision findings."""

from __future__ import annotations

from vision_core.models import Finding, Report, Severity

_ACTIONABLE_SEVERITIES = frozenset(
    {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}
)

# Ordered longest-prefix-first at lookup time so specific rules always win.
_PREFIX_RULES: tuple[tuple[str, tuple[str, ...]], ...] = tuple(
    sorted(
        (
            ("network:reverse-shell", ("T1059", "T1071", "D3-NTF")),
            ("network:egress:c2-port", ("T1071", "T1571", "D3-NTF")),
            ("network:egress:temp-binary", ("T1071", "T1204", "D3-NTF")),
            ("network:egress:", ("T1071", "T1048", "D3-NTF")),
            ("network:wifi:", ("T1557", "D3-NTF")),
            ("network:bluetooth:", ("T1011", "D3-NI")),
            ("network:firewall:", ("T1190", "D3-NI")),
            ("network:port:", ("T1190", "D3-NI")),
            ("network:ufw", ("T1190", "D3-NI")),
            ("network:macos", ("T1190", "D3-NI")),
            ("network:vpn:", ("T1572", "D3-NTF")),
            ("runtime:cmdline:reverse-shell", ("T1059", "D3-PSA")),
            ("runtime:cmdline:lolbin", ("T1218", "T1059", "D3-PSA")),
            ("runtime:win:edrsilencer", ("T1562.004", "D3-NI")),
            ("runtime:win:wfp-edrsilencer", ("T1562.004", "D3-NI")),
            ("runtime:win:ps-4104", ("T1059.001", "D3-PSA")),
            ("runtime:win:log-cleared", ("T1070.001", "D3-FEV")),
            ("runtime:win:defender", ("T1562.001", "D3-HBPI")),
            ("runtime:win:sysmon-lsass", ("T1003.001", "D3-PSA")),
            ("runtime:win:sec-persistence", ("T1543.003", "T1053.005", "D3-SCF")),
            ("runtime:win:new-service", ("T1543.003", "T1053.005", "D3-SCF")),
            ("runtime:ssh:bruteforce", ("T1110", "D3-UAC")),
            ("runtime:win:event4625", ("T1110", "D3-UAC")),
            ("runtime:linux:sudo-failures", ("T1110", "D3-UAC")),
            ("hardening:win:defender", ("T1562.001", "D3-HBPI")),
            ("hardening:win:exploit-protection", ("T1203", "D3-HBPI")),
            ("hardening:win:auditpol", ("T1562.002", "D3-FEV")),
            ("hardening:win:ps-scriptblock", ("T1059.001", "D3-PSA")),
            ("hardening:win:smb-signing", ("T1557.001", "D3-NTF")),
            ("hardening:win:llmnr", ("T1557.001", "D3-NTF")),
            ("hardening:win:ntlm", ("T1557.001", "D3-NTF")),
            ("hardening:win:debloat", ("T1082", "D3-HBPI")),
            ("hardening:linux:debloat", ("T1082", "D3-HBPI")),
            ("hardening:macos:debloat", ("T1082", "D3-HBPI")),
            ("hardening:linux:gtfobins-suid", ("T1548.001", "D3-LFP")),
            ("hardening:linux:sudoers-nopasswd", ("T1548.003", "D3-LFP")),
            ("hardening:linux:no-mac-enforcing", ("T1562.001", "D3-HBPI")),
            ("hardening:linux:apparmor-", ("T1562.001", "D3-HBPI")),
            ("hardening:linux:selinux-", ("T1562.001", "D3-HBPI")),
            ("hardening:linux:sshd-", ("T1021.004", "T1110", "D3-UAC")),
            ("hardening:linux:mount-opts", ("T1204", "D3-LFP")),
            ("hardening:dlp:dev-credentials", ("T1552.001", "D3-KMC")),
            ("hardening:dlp:shell-history-secrets", ("T1552.003", "D3-KMC")),
            ("hardening:dlp:", ("T1005", "T1039", "D3-DA")),
            ("hardening:win:bcd-", ("T1542", "D3-SBV")),
            ("hardening:linux:kernel-tainted", ("T1542", "D3-SBV")),
            ("persistence:win:wmi-subscriptions", ("T1546.003", "D3-SCF")),
            ("persistence:", ("T1547", "D3-SCF")),
            ("crypto:win:root-ca-mitm", ("T1553.004", "D3-KMC")),
            ("crypto:key:", ("T1552.004", "D3-KMC")),
            ("crypto:tls", ("T1573", "D3-NI")),
            ("crypto:win:legacy-tls", ("T1573", "D3-NI")),
            ("crypto:linux:legacy-crypto", ("T1573", "D3-NI")),
            ("ai:", ("AML.T0051", "D3-PSA")),
            ("browsers:malicious", ("T1176", "D3-HBPI")),
            ("browsers:high-risk", ("T1176", "D3-HBPI")),
            ("browsers:forced-policy", ("T1176", "D3-HBPI")),
            ("cve:", ("T1190", "D3-VI")),
            ("containers:privileged", ("T1611", "D3-HBPI")),
            ("containers:docker-sock", ("T1611", "D3-HBPI")),
            ("containers:cap-add", ("T1611", "D3-HBPI")),
            ("containers:security-opt", ("T1611", "D3-HBPI")),
            ("containers:root-user", ("T1611", "D3-LFP")),
            ("appsec:dotenv:", ("T1552.001", "D3-KMC")),
            ("appsec:git-config-creds:", ("T1552.001", "D3-KMC")),
            ("appsec:sensitive-files:", ("T1552.001", "D3-KMC")),
            ("runtime:linux:rkhunter", ("T1014", "D3-HBPI")),
            ("runtime:linux:chkrootkit", ("T1014", "D3-HBPI")),
            ("updates:linux:needrestart", ("T1190", "D3-VI")),
            ("containers:docker:unused-images", ("T1610", "D3-HBPI")),
            ("hardening:linux:aide", ("T1565.001", "D3-FA")),
            ("backups:", ("T1490", "D3-BA")),
        ),
        key=lambda item: len(item[0]),
        reverse=True,
    )
)

_CATEGORY_FALLBACK: dict[str, tuple[str, ...]] = {
    "network": ("T1071",),
    "runtime": ("T1059",),
    "hardening": ("D3-HBPI",),
    "persistence": ("T1547",),
    "crypto": ("T1573",),
    "ai": ("AML.T0051",),
    "browsers": ("T1176",),
    "cve": ("T1190",),
    "containers": ("T1611",),
    "backups": ("T1490",),
    "databases": ("T1005",),
    "appsec": ("T1190",),
    "updates": ("T1190",),
    "system": ("T1082",),
    "storage": ("T1499",),
}


def _dedupe_preserve_order(tags: list[str]) -> list[str]:
    """Deduplicate non-empty tags while preserving first-seen order."""
    seen: set[str] = set()
    result: list[str] = []
    for tag in tags:
        clean = tag.strip() if isinstance(tag, str) else ""
        if clean and clean not in seen:
            seen.add(clean)
            result.append(clean)
    return result


def tag_finding(finding: Finding) -> list[str]:
    """Compute, apply, and return MITRE ATT&CK/ATLAS/D3FEND tags for a finding."""
    matched: tuple[str, ...] = ()
    finding_id = finding.id or ""
    for prefix, tags in _PREFIX_RULES:
        if finding_id.startswith(prefix):
            matched = tags
            break

    if not matched and finding.severity in _ACTIONABLE_SEVERITIES:
        matched = _CATEGORY_FALLBACK.get((finding.category or "").lower(), ())

    combined = _dedupe_preserve_order([*(finding.mitre or []), *matched])
    finding.mitre = combined
    return combined


def enrich_report_mitre(report: Report) -> None:
    """Populate MITRE tags across all findings in a report."""
    for check in report.checks:
        for finding in check.findings:
            tag_finding(finding)
