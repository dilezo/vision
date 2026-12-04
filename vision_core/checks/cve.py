"""CVE vulnerability scanning wrapper around Trivy with strict anti-noise filtering."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _parse_trivy_results(raw_json: str, target_label: str) -> list[Finding]:
    findings: list[Finding] = []
    if not raw_json.strip():
        return findings
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return findings

    results = data.get("Results", []) if isinstance(data, dict) else []
    for res in results:
        target = res.get("Target", target_label)
        vulns = res.get("Vulnerabilities") or []
        if not vulns:
            continue
        counts = Counter(v.get("Severity", "UNKNOWN") for v in vulns)
        crit = counts.get("CRITICAL", 0)
        high = counts.get("HIGH", 0)
        if crit == 0 and high == 0:
            continue
        sev = Severity.CRITICAL if crit > 0 else Severity.HIGH
        top_cves = ", ".join(
            f"{v.get('VulnerabilityID')} ({v.get('PkgName')} -> {v.get('FixedVersion', '?')})"
            for v in vulns[:4]
        )
        safe_target = target.replace("/", "_").replace(":", "_").replace(" ", "_")
        findings.append(
            Finding(
                id=f"cve:trivy:{safe_target}",
                category="cve",
                severity=sev,
                title=f"{target}: {crit} CRITICAL, {high} HIGH fixable CVE(s)",
                detail=f"Examples: {top_cves}",
                remediation="Update affected packages/images and rebuild/restart containers.",
                source="trivy",
            )
        )
    return findings


def _list_docker_images() -> list[str]:
    if not which("docker"):
        return []
    res = run_cmd(["docker", "ps", "--format", "{{.Image}}"], timeout=10)
    if res.returncode != 0:
        return []
    return sorted({line.strip() for line in res.stdout.splitlines() if line.strip()})


def run_check(config: dict) -> CheckResult:
    """Run Trivy on running Docker images and/or rootfs when installed."""
    if not which("trivy"):
        if os.name == "nt":
            install_hint = "winget install AquaSecurity.Trivy"
        elif sys.platform == "darwin":
            install_hint = "brew install trivy"
        else:
            install_hint = "Install trivy from https://trivy.dev"
        return CheckResult(
            name="cve",
            category="cve",
            status=Severity.NOT_INSTALLED,
            summary="Trivy is not installed (CVE scan skipped)",
            tool_used="trivy (missing)",
            available=False,
            findings=[
                Finding(
                    id="cve:trivy:not-installed",
                    category="cve",
                    severity=Severity.NOT_INSTALLED,
                    title="Trivy is not installed (CVE scanning disabled)",
                    detail="trivy binary was not found on PATH.",
                    remediation=f"Install Trivy ({install_hint}) to enable OS and container CVE scanning.",
                    source="cve",
                )
            ],
            metadata={"install_hint": install_hint},
        )

    cve_cfg = config.get("cve", {})
    severities = ",".join(cve_cfg.get("severities", ["HIGH", "CRITICAL"]))
    ignore_unfixed = bool(cve_cfg.get("ignore_unfixed", True))
    scan_images = bool(cve_cfg.get("scan_docker_images", True))
    scan_rootfs = bool(cve_cfg.get("scan_rootfs", False))

    findings: list[Finding] = []
    scanned_targets: list[str] = []

    if scan_images:
        for image in _list_docker_images():
            args = ["trivy", "image", "--quiet", "--format", "json", "--severity", severities]
            if ignore_unfixed:
                args.append("--ignore-unfixed")
            args.append(image)
            res = run_cmd(args, timeout=120)
            scanned_targets.append(image)
            if res.returncode == 0:
                findings.extend(_parse_trivy_results(res.stdout, image))

    if scan_rootfs and sys.platform.startswith("linux"):
        args = ["trivy", "rootfs", "--quiet", "--format", "json", "--severity", severities]
        if ignore_unfixed:
            args.append("--ignore-unfixed")
        args.append("/")
        res = run_cmd(args, timeout=180)
        scanned_targets.append("rootfs:/")
        if res.returncode == 0:
            findings.extend(_parse_trivy_results(res.stdout, "rootfs:/"))

    if not scanned_targets:
        return CheckResult(
            name="cve",
            category="cve",
            status=Severity.OK,
            summary="Trivy installed, no running Docker images to scan (scan_rootfs=false)",
            tool_used="trivy",
            available=True,
            findings=[],
            metadata={"scanned_targets": []},
        )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = (
        f"{len(scanned_targets)} target(s) scanned, {len(findings)} target(s) with fixable {severities} CVEs"
    )
    return CheckResult(
        name="cve",
        category="cve",
        status=status,
        summary=summary,
        tool_used="trivy",
        available=True,
        findings=findings,
        metadata={"scanned_targets": scanned_targets},
    )
