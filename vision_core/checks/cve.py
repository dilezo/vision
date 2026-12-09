"""CVE vulnerability scanning wrapper around Trivy with strict anti-noise filtering."""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_KEV_CACHE_MAX_AGE_SECONDS = 7 * 86400


def _correlate_cisa_kev(cve_ids: list[str], kev_payload: dict) -> list[str]:
    """Return sorted uppercase CVE IDs present in CISA's KEV catalog payload."""
    if not cve_ids or not isinstance(kev_payload, dict):
        return []
    vulns = kev_payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []

    kev_set: set[str] = set()
    for item in vulns:
        if isinstance(item, dict):
            cid = str(item.get("cveID") or "").strip().upper()
            if cid:
                kev_set.add(cid)

    if not kev_set:
        return []

    matched = {
        str(cid).strip().upper()
        for cid in cve_ids
        if isinstance(cid, str) and str(cid).strip().upper() in kev_set
    }
    return sorted(matched)


def _extract_trivy_cves(raw_json: str) -> list[str]:
    """Extract unique uppercase CVE/vulnerability IDs from Trivy JSON output."""
    if not raw_json or not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []

    cves: set[str] = set()
    for res in data.get("Results") or []:
        if not isinstance(res, dict):
            continue
        for vuln in res.get("Vulnerabilities") or []:
            if isinstance(vuln, dict):
                vid = str(vuln.get("VulnerabilityID") or "").strip().upper()
                if vid:
                    cves.add(vid)
    return sorted(cves)


def _load_or_fetch_cisa_kev(cache_path: Path) -> tuple[dict | None, str | None]:
    """Load CISA KEV JSON from fresh local cache (< 7 days) or fetch from CISA when opt-in enabled."""
    try:
        if cache_path.is_file():
            age_sec = time.time() - cache_path.stat().st_mtime
            if age_sec < _KEV_CACHE_MAX_AGE_SECONDS:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(cached, dict):
                    return cached, None
    except (OSError, json.JSONDecodeError, ValueError):
        pass

    try:
        with urllib.request.urlopen(CISA_KEV_URL, timeout=8) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return None, "Unexpected non-object CISA KEV JSON payload"
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass
        return payload, None
    except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
        return None, str(exc)


def _parse_trivy_results(
    raw_json: str,
    target_label: str,
    containers: list[str] | None = None,
    compose_dirs: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    if not raw_json.strip():
        return findings
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return findings

    results = data.get("Results", []) if isinstance(data, dict) else []
    for res in results:
        target = str(res.get("Target") or target_label)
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
        full_key = f"{target_label}::{target}" if target != target_label else target
        safe_target = (
            full_key.replace("/", "_")
            .replace("\\", "_")
            .replace(":", "_")
            .replace(" ", "_")
        )
        title_target = f"{target_label} ({target})" if target != target_label else target
        if target_label.startswith("rootfs:"):
            loc_line = f"Target: {target_label} | Component: {target}"
            remed = (
                "Update affected OS packages via your package manager "
                "(e.g. sudo apt update && sudo apt upgrade) and reboot if kernel/core libraries were updated."
            )
        else:
            cont_txt = ", ".join(containers) if containers else "none"
            loc_line = f"Image: {target_label} | Container(s): {cont_txt} | Component: {target}"
            if compose_dirs:
                loc_line += f" | Compose: {compose_dirs[0]}"
                remed = (
                    f"Check for newer upstream versions/tags of '{target_label}', then in '{compose_dirs[0]}' "
                    "run: docker compose pull && docker compose up -d "
                    "(or 'docker compose build --pull --no-cache && docker compose up -d' for custom images)."
                )
            else:
                remed = (
                    f"Check for newer upstream versions/tags of '{target_label}', then run: "
                    f"docker pull {target_label} (or 'docker compose pull && docker compose up -d' if managed by Compose) "
                    "and recreate container(s)."
                )
        findings.append(
            Finding(
                id=f"cve:trivy:{safe_target}",
                category="cve",
                severity=sev,
                title=f"{title_target}: {crit} CRITICAL, {high} HIGH fixable CVE(s)",
                detail=f"{loc_line}\nExamples: {top_cves}",
                remediation=remed,
                source="trivy",
            )
        )
    return findings


def _list_docker_image_info() -> dict[str, dict[str, list[str]]]:
    if not which("docker"):
        return {}
    res = run_cmd(
        ["docker", "ps", "--format", '{{.Image}}\t{{.Names}}\t{{.Label "com.docker.compose.project.working_dir"}}'],
        timeout=10,
    )
    if res.returncode != 0:
        return {}
    mapping: dict[str, dict[str, list[str]]] = {}
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        if "\t" in line:
            parts = line.split("\t")
            image = parts[0].strip()
            name = parts[1].strip() if len(parts) > 1 else ""
            cdir = parts[2].strip() if len(parts) > 2 else ""
        else:
            parts = line.split(None, 1)
            image, name, cdir = parts[0].strip(), (parts[1].strip() if len(parts) > 1 else ""), ""
        if not image:
            continue
        entry = mapping.setdefault(image, {"containers": [], "compose_dirs": []})
        if name and name not in entry["containers"]:
            entry["containers"].append(name)
        if cdir and cdir not in entry["compose_dirs"]:
            entry["compose_dirs"].append(cdir)
    for info in mapping.values():
        info["containers"].sort()
        info["compose_dirs"].sort()
    return dict(sorted(mapping.items()))


def _list_docker_image_containers() -> dict[str, list[str]]:
    return {img: info["containers"] for img, info in _list_docker_image_info().items()}


def _list_docker_images() -> list[str]:
    return sorted(_list_docker_image_info().keys())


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

    cve_cfg = config.get("cve", {}) or {}
    severities = ",".join(cve_cfg.get("severities", ["HIGH", "CRITICAL"]))
    ignore_unfixed = bool(cve_cfg.get("ignore_unfixed", True))
    scan_images = bool(cve_cfg.get("scan_docker_images", True))
    scan_rootfs = bool(cve_cfg.get("scan_rootfs", False))
    check_kev = bool(cve_cfg.get("check_kev", False))

    findings: list[Finding] = []
    scanned_targets: list[str] = []
    detected_cves: set[str] = set()
    cve_sources: dict[str, set[str]] = {}

    if scan_images:
        for image, info in _list_docker_image_info().items():
            containers = info["containers"]
            compose_dirs = info["compose_dirs"]
            args = ["trivy", "image", "--quiet", "--format", "json", "--severity", severities]
            if ignore_unfixed:
                args.append("--ignore-unfixed")
            args.append(image)
            res = run_cmd(args, timeout=120)
            scanned_targets.append(image)
            if res.returncode == 0:
                findings.extend(
                    _parse_trivy_results(res.stdout, image, containers=containers, compose_dirs=compose_dirs)
                )
                img_cves = _extract_trivy_cves(res.stdout)
                detected_cves.update(img_cves)
                src_label = f"{image} ({', '.join(containers)})" if containers else image
                for cid in img_cves:
                    cve_sources.setdefault(cid, set()).add(src_label)

    if scan_rootfs and sys.platform.startswith("linux"):
        args = ["trivy", "rootfs", "--quiet", "--format", "json", "--severity", severities]
        if ignore_unfixed:
            args.append("--ignore-unfixed")
        args.append("/")
        res = run_cmd(args, timeout=180)
        scanned_targets.append("rootfs:/")
        if res.returncode == 0:
            findings.extend(_parse_trivy_results(res.stdout, "rootfs:/"))
            root_cves = _extract_trivy_cves(res.stdout)
            detected_cves.update(root_cves)
            for cid in root_cves:
                cve_sources.setdefault(cid, set()).add("rootfs:/")

    if not scanned_targets:
        return CheckResult(
            name="cve",
            category="cve",
            status=Severity.OK,
            summary="Trivy installed, no running Docker images to scan (scan_rootfs=false)",
            tool_used="trivy",
            available=True,
            findings=[],
            metadata={"scanned_targets": [], "kev_hits": []},
        )

    vuln_finding_count = len(findings)
    kev_hits: list[str] = []

    if check_kev:
        raw_cache = str(cve_cfg.get("kev_cache_path") or "state/cisa_kev.json").strip()
        cache_path = Path(raw_cache)
        if not cache_path.is_absolute():
            cache_path = Path.cwd() / cache_path

        kev_payload, kev_err = _load_or_fetch_cisa_kev(cache_path)
        if kev_payload is None:
            findings.append(
                Finding(
                    id="cve:cisa-kev-offline",
                    category="cve",
                    severity=Severity.INFO,
                    title="CISA KEV catalog unavailable (offline or unreachable)",
                    detail=f"Could not load or fetch CISA KEV catalog: {kev_err or 'unknown error'}",
                    remediation="Verify outbound HTTPS connectivity to cisa.gov or pre-populate cve.kev_cache_path.",
                    source="cisa-kev",
                )
            )
        else:
            kev_hits = _correlate_cisa_kev(sorted(detected_cves), kev_payload)
            if kev_hits:
                kev_desc = []
                for cid in kev_hits:
                    srcs = sorted(cve_sources.get(cid, set()))
                    kev_desc.append(f"{cid} [{'; '.join(srcs[:3])}]" if srcs else cid)
                findings.append(
                    Finding(
                        id="cve:cisa-kev-exploited",
                        category="cve",
                        severity=Severity.CRITICAL,
                        title=f"{len(kev_hits)} actively exploited CVE(s) found in CISA KEV catalog",
                        detail=f"Matched CISA KEV CVEs: {', '.join(kev_desc)}",
                        remediation="Prioritize immediate patching or mitigation for CISA Known Exploited Vulnerabilities.",
                        source="cisa-kev",
                    )
                )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = (
        f"{len(scanned_targets)} target(s) scanned, {vuln_finding_count} target(s) with fixable {severities} CVEs"
    )
    if kev_hits:
        summary += f", {len(kev_hits)} CISA KEV hit(s)"

    return CheckResult(
        name="cve",
        category="cve",
        status=status,
        summary=summary,
        tool_used="trivy",
        available=True,
        findings=findings,
        metadata={"scanned_targets": scanned_targets, "kev_hits": kev_hits},
    )
