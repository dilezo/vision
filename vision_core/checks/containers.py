"""Docker container exposure check: 0.0.0.0 port bindings bypassing UFW and privileged mode."""

from __future__ import annotations

import json
import re

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _extract_exposed_host_ports(ports_str: str) -> list[int]:
    exposed: list[int] = []
    for match in re.finditer(r"(0\.0\.0\.0|::|:::):(\d+)->", ports_str):
        exposed.append(int(match.group(2)))
    return sorted(set(exposed))


def run_check(config: dict) -> CheckResult:
    """Audit running Docker containers for unexpected 0.0.0.0 bindings and privileged flags."""
    if not which("docker"):
        return CheckResult(
            name="containers",
            category="containers",
            status=Severity.NOT_INSTALLED,
            summary="Docker is not installed on this host",
            tool_used="docker (missing)",
            available=False,
            findings=[
                Finding(
                    id="containers:docker:not-installed",
                    category="containers",
                    severity=Severity.NOT_INSTALLED,
                    title="Docker is not installed on this host",
                    detail="docker CLI was not found on PATH.",
                    remediation="Install Docker if you run containers on this host, or ignore this check on non-Docker machines.",
                    source="containers",
                )
            ],
            metadata={},
        )

    res = run_cmd(["docker", "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}"], timeout=15)
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip().splitlines()[0] if (res.stderr or res.stdout).strip() else "daemon unreachable"
        return CheckResult(
            name="containers",
            category="containers",
            status=Severity.INFO,
            summary=f"Docker unavailable: {err[:120]}",
            tool_used="docker",
            available=False,
            findings=[],
            metadata={"error": err},
        )

    whitelist = set(int(p) for p in config.get("network", {}).get("exposed_ports_whitelist", [22, 80, 443]))
    containers: list[dict] = []
    findings: list[Finding] = []

    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        cid = parts[0].strip()
        name = parts[1].strip()
        image = parts[2].strip()
        ports = parts[3].strip() if len(parts) > 3 else ""
        containers.append({"id": cid, "name": name, "image": image, "ports": ports})

        for port in _extract_exposed_host_ports(ports):
            if port not in whitelist:
                findings.append(
                    Finding(
                        id=f"containers:port:{name}:{port}",
                        category="containers",
                        severity=Severity.HIGH,
                        title=f"Container '{name}' exposes port {port} on 0.0.0.0",
                        detail=f"Image: {image} | Ports: {ports} (may bypass UFW).",
                        remediation=f"Bind to 127.0.0.1:{port}:... in compose or add {port} to whitelist.",
                        source="docker ps",
                    )
                )

    # Check privileged flag in a single docker inspect call
    if containers:
        ins = run_cmd(["docker", "inspect"] + [c["id"] for c in containers], timeout=15)
        if ins.returncode == 0 and ins.stdout.strip():
            try:
                items = json.loads(ins.stdout)
                for item in items:
                    cname = str(item.get("Name", "")).lstrip("/")
                    host_cfg = item.get("HostConfig", {}) or {}
                    if host_cfg.get("Privileged"):
                        findings.append(
                            Finding(
                                id=f"containers:privileged:{cname}",
                                category="containers",
                                severity=Severity.HIGH,
                                title=f"Container '{cname}' running in --privileged mode",
                                detail="The container has broad access to the host kernel.",
                                remediation="Remove privileged: true and use minimal cap_add capabilities instead.",
                                source="docker inspect",
                            )
                        )
            except json.JSONDecodeError:
                pass

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = f"{len(containers)} running container(s), {len(findings)} exposure/hardening finding(s)"
    return CheckResult(
        name="containers",
        category="containers",
        status=status,
        summary=summary,
        tool_used="docker ps + docker inspect",
        available=True,
        findings=findings,
        metadata={"running_count": len(containers)},
    )
