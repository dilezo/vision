"""Application & repository security check (opt-in paths): SCA, Secrets, IaC/Docker, and on-demand --sast."""

from __future__ import annotations

import json
import re
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _safe_id(path_str: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", path_str).strip("_")[:48] or "repo"


def _run_sca(path: Path, safe_p: str) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    if which("osv-scanner"):
        res = run_cmd(["osv-scanner", "--format", "json", "-r", str(path)], timeout=60)
        if res.stdout.strip():
            try:
                data = json.loads(res.stdout)
                results = data.get("results", []) if isinstance(data, dict) else []
                vuln_ids: list[str] = []
                for r in results:
                    for pkg in r.get("packages", []):
                        for v in pkg.get("vulnerabilities", []):
                            vuln_ids.append(str(v.get("id", "?")))
                if vuln_ids:
                    findings.append(
                        Finding(
                            id=f"appsec:sca:{safe_p}",
                            category="appsec",
                            severity=Severity.HIGH,
                            title=f"SCA ({path.name}): {len(vuln_ids)} vulnerable dependency issue(s)",
                            detail=f"Examples: {', '.join(vuln_ids[:6])}",
                            remediation="Update vulnerable dependencies in your lockfile using osv-scanner output.",
                            source="osv-scanner",
                        )
                    )
            except json.JSONDecodeError:
                pass
        return findings, "osv-scanner"

    if which("trivy"):
        res = run_cmd(
            ["trivy", "fs", "--quiet", "--format", "json", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", str(path)],
            timeout=90,
        )
        if res.returncode == 0 and res.stdout.strip():
            try:
                data = json.loads(res.stdout)
                vulns = [
                    v
                    for r in (data.get("Results", []) if isinstance(data, dict) else [])
                    for v in (r.get("Vulnerabilities") or [])
                ]
                if vulns:
                    sev = Severity.CRITICAL if any(v.get("Severity") == "CRITICAL" for v in vulns) else Severity.HIGH
                    preview = ", ".join(f"{v.get('VulnerabilityID')} ({v.get('PkgName')})" for v in vulns[:5])
                    findings.append(
                        Finding(
                            id=f"appsec:sca:{safe_p}",
                            category="appsec",
                            severity=sev,
                            title=f"SCA ({path.name}): {len(vulns)} fixable HIGH/CRITICAL dependency CVE(s)",
                            detail=f"Examples: {preview}",
                            remediation="Upgrade affected packages to their fixed versions and regenerate lockfiles.",
                            source="trivy fs",
                        )
                    )
            except json.JSONDecodeError:
                pass
        return findings, "trivy fs"

    return [
        Finding(
            id="appsec:sca:not-installed",
            category="appsec",
            severity=Severity.NOT_INSTALLED,
            title="No SCA scanner installed (osv-scanner / trivy)",
            detail="Neither osv-scanner nor trivy was found on PATH.",
            remediation="Install osv-scanner or trivy to scan repository dependencies for known CVEs.",
            source="appsec",
        )
    ], "not installed"


def _run_secrets(path: Path, safe_p: str) -> tuple[list[Finding], str]:
    if not which("gitleaks"):
        return [
            Finding(
                id="appsec:secrets:not-installed",
                category="appsec",
                severity=Severity.NOT_INSTALLED,
                title="Gitleaks is not installed (secret scanning skipped)",
                detail="gitleaks binary was not found on PATH.",
                remediation="Install gitleaks to detect hardcoded tokens, passwords, and API keys in local repos.",
                source="appsec",
            )
        ], "not installed"

    res = run_cmd(
        ["gitleaks", "detect", "--no-git", "--source", str(path), "--report-format", "json", "--report-path", "-"],
        timeout=45,
    )
    findings: list[Finding] = []
    if res.stdout.strip():
        try:
            leaks = json.loads(res.stdout)
            if isinstance(leaks, list) and leaks:
                rules = ", ".join(sorted({str(x.get("RuleID", "?")) for x in leaks[:6]}))
                findings.append(
                    Finding(
                        id=f"appsec:secrets:{safe_p}",
                        category="appsec",
                        severity=Severity.CRITICAL,
                        title=f"Secrets ({path.name}): {len(leaks)} potential secret leak(s) detected",
                        detail=f"Rules matched: {rules}",
                        remediation="Rotate exposed credentials immediately and remove them from local files/git history.",
                        source="gitleaks",
                    )
                )
        except json.JSONDecodeError:
            pass
    return findings, "gitleaks"


def _run_iac(path: Path, safe_p: str) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    used: list[str] = []

    if which("trivy"):
        used.append("trivy config")
        res = run_cmd(
            ["trivy", "config", "--quiet", "--format", "json", "--severity", "HIGH,CRITICAL", str(path)],
            timeout=60,
        )
        if res.returncode == 0 and res.stdout.strip():
            try:
                data = json.loads(res.stdout)
                misconfs = [
                    m
                    for r in (data.get("Results", []) if isinstance(data, dict) else [])
                    for m in (r.get("Misconfigurations") or [])
                ]
                if misconfs:
                    preview = ", ".join(str(m.get("ID", m.get("Title", "?"))) for m in misconfs[:5])
                    findings.append(
                        Finding(
                            id=f"appsec:iac:{safe_p}",
                            category="appsec",
                            severity=Severity.HIGH,
                            title=f"IaC ({path.name}): {len(misconfs)} HIGH/CRITICAL misconfiguration(s)",
                            detail=f"Examples: {preview}",
                            remediation="Fix Dockerfile/Compose security settings flagged by trivy config.",
                            source="trivy config",
                        )
                    )
            except json.JSONDecodeError:
                pass

    if which("hadolint"):
        used.append("hadolint")
        dockerfiles = [p for p in (path / "Dockerfile",) if p.is_file()]
        total_issues = 0
        for df in dockerfiles:
            hres = run_cmd(["hadolint", "--format", "json", str(df)], timeout=20)
            if hres.stdout.strip():
                try:
                    items = json.loads(hres.stdout)
                    if isinstance(items, list):
                        total_issues += len(items)
                except json.JSONDecodeError:
                    pass
        if total_issues > 0:
            findings.append(
                Finding(
                    id=f"appsec:hadolint:{safe_p}",
                    category="appsec",
                    severity=Severity.MEDIUM,
                    title=f"Hadolint ({path.name}): {total_issues} Dockerfile issue(s)",
                    detail="Run hadolint Dockerfile to inspect rule details.",
                    remediation="Follow Dockerfile best practices (non-root USER, pinned versions).",
                    source="hadolint",
                )
            )

    if not used:
        return [
            Finding(
                id="appsec:iac:not-installed",
                category="appsec",
                severity=Severity.NOT_INSTALLED,
                title="No IaC scanner installed (trivy / hadolint)",
                detail="Neither trivy nor hadolint was found on PATH.",
                remediation="Install trivy or hadolint to audit Dockerfiles and Compose configs.",
                source="appsec",
            )
        ], "not installed"

    return findings, " + ".join(used)


def _run_sast(path: Path, safe_p: str) -> tuple[list[Finding], str]:
    if not which("semgrep"):
        return [
            Finding(
                id="appsec:sast:not-installed",
                category="appsec",
                severity=Severity.NOT_INSTALLED,
                title="Semgrep is not installed (SAST scan skipped)",
                detail="semgrep binary was not found on PATH.",
                remediation="Install Semgrep (pip install semgrep) to run on-demand SAST scans with --sast.",
                source="appsec",
            )
        ], "not installed"

    res = run_cmd(["semgrep", "--config", "auto", "--json", "--quiet", str(path)], timeout=120)
    findings: list[Finding] = []
    if res.stdout.strip():
        try:
            data = json.loads(res.stdout)
            results = data.get("results", []) if isinstance(data, dict) else []
            if results:
                has_err = any((r.get("extra", {}) or {}).get("severity") == "ERROR" for r in results)
                sev = Severity.HIGH if has_err else Severity.MEDIUM
                rules = ", ".join(sorted({str(r.get("check_id", "?")) for r in results[:5]}))
                findings.append(
                    Finding(
                        id=f"appsec:sast:{safe_p}",
                        category="appsec",
                        severity=sev,
                        title=f"SAST ({path.name}): {len(results)} Semgrep finding(s)",
                        detail=f"Rules: {rules}",
                        remediation="Review Semgrep SAST findings in the repository and patch vulnerable code patterns.",
                        source="semgrep",
                    )
                )
        except json.JSONDecodeError:
            pass
    return findings, "semgrep"


def run_check(config: dict) -> CheckResult:
    """Run opt-in local AppSec checks (SCA, Secrets, IaC, and on-demand --sast) on configured paths."""
    appsec_cfg = config.get("appsec", {})
    raw_paths = appsec_cfg.get("paths", []) or []
    enable_sca = bool(appsec_cfg.get("enable_sca", True))
    enable_secrets = bool(appsec_cfg.get("enable_secrets", True))
    enable_iac = bool(appsec_cfg.get("enable_iac", True))
    enable_sast = bool(appsec_cfg.get("enable_sast", False))

    tools_status = {
        "sca": "osv-scanner" if which("osv-scanner") else ("trivy fs" if which("trivy") else "not installed"),
        "secrets": "gitleaks" if which("gitleaks") else "not installed",
        "iac": " + ".join(t for t, cmd in [("trivy config", "trivy"), ("hadolint", "hadolint")] if which(cmd)) or "not installed",
        "sast": ("semgrep (enabled)" if which("semgrep") else "not installed") if enable_sast else "on-demand (--sast)",
    }

    if not raw_paths:
        return CheckResult(
            name="appsec",
            category="appsec",
            status=Severity.OK,
            summary="No repository paths configured in config.json (appsec.paths is empty)",
            tool_used="opt-in (unconfigured)",
            available=True,
            findings=[],
            metadata={
                "paths_count": 0,
                "sast_enabled": enable_sast,
                "tools_status": tools_status,
            },
        )

    valid_paths = [Path(p) for p in raw_paths if Path(p).is_dir()]
    findings_by_id: dict[str, Finding] = {}
    tools_used: set[str] = set()

    for p in valid_paths:
        sp = _safe_id(str(p))
        if enable_sca:
            f_list, t = _run_sca(p, sp)
            tools_used.add(t)
            for f in f_list:
                findings_by_id[f.id] = f
        if enable_secrets:
            f_list, t = _run_secrets(p, sp)
            tools_used.add(t)
            for f in f_list:
                findings_by_id[f.id] = f
        if enable_iac:
            f_list, t = _run_iac(p, sp)
            tools_used.add(t)
            for f in f_list:
                findings_by_id[f.id] = f
        if enable_sast:
            f_list, t = _run_sast(p, sp)
            tools_used.add(t)
            for f in f_list:
                findings_by_id[f.id] = f

    findings = list(findings_by_id.values())
    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = f"{len(valid_paths)} path(s) audited, {len(findings)} finding(s)"
    return CheckResult(
        name="appsec",
        category="appsec",
        status=status,
        summary=summary,
        tool_used=" + ".join(sorted(tools_used)) or "opt-in",
        available=True,
        findings=findings,
        metadata={
            "paths_count": len(valid_paths),
            "sast_enabled": enable_sast,
            "tools_status": tools_status,
        },
    )
