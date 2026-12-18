"""Docker container exposure check: 0.0.0.0 port bindings bypassing UFW and privileged mode."""

from __future__ import annotations

import json
import re

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


_DANGEROUS_CAPS = frozenset({"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "NET_ADMIN", "ALL"})
_UNCONFINED_SEC_OPTS = ("seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined", "apparmor:unconfined")


def _extract_exposed_host_ports(ports_str: str) -> list[int]:
    exposed: list[int] = []
    for match in re.finditer(r"(0\.0\.0\.0|::|:::):(\d+)->", ports_str):
        exposed.append(int(match.group(2)))
    return sorted(set(exposed))


def _audit_container_inspect(items: list[dict]) -> list[Finding]:
    """Audit docker inspect payloads for privileged mode, docker.sock, dangerous caps, seccomp/apparmor, and root user."""
    findings: list[Finding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cname = str(item.get("Name", "")).lstrip("/") or str(item.get("Id", "?"))[:12]
        host_cfg = item.get("HostConfig") if isinstance(item.get("HostConfig"), dict) else {}
        cfg_obj = item.get("Config") if isinstance(item.get("Config"), dict) else {}
        labels = cfg_obj.get("Labels") if isinstance(cfg_obj.get("Labels"), dict) else {}
        cdir = str(labels.get("com.docker.compose.project.working_dir") or "").strip()
        compose_suffix = f" | Compose: {cdir}" if cdir else ""

        if host_cfg.get("Privileged"):
            findings.append(
                Finding(
                    id=f"containers:privileged:{cname}",
                    category="containers",
                    severity=Severity.HIGH,
                    title=f"Container '{cname}' running in --privileged mode",
                    detail=f"The container has broad access to the host kernel.{compose_suffix}",
                    remediation="Remove privileged: true and use minimal cap_add capabilities instead.",
                    source="docker inspect",
                )
            )

        # Docker socket mount exposure
        sock_mounted = False
        for m in (item.get("Mounts") or []):
            if isinstance(m, dict) and "docker.sock" in str(m.get("Source") or "").lower():
                sock_mounted = True
                break
        if not sock_mounted:
            for b in (host_cfg.get("Binds") or []):
                if "docker.sock" in str(b).lower():
                    sock_mounted = True
                    break
        if sock_mounted:
            findings.append(
                Finding(
                    id=f"containers:docker-sock:{cname}",
                    category="containers",
                    severity=Severity.CRITICAL,
                    title=f"Container '{cname}' mounts the Docker socket (docker.sock)",
                    detail=f"Mounting /var/run/docker.sock gives this container effective root access on the host.{compose_suffix}",
                    remediation="Remove the docker.sock bind mount or place a read-only Docker socket proxy in front of it.",
                    source="docker inspect",
                )
            )

        # Dangerous CapAdd
        raw_caps = host_cfg.get("CapAdd") or []
        bad_caps: list[str] = []
        for cap in raw_caps:
            norm = str(cap).strip().upper()
            if norm.startswith("CAP_"):
                norm = norm[4:]
            if norm in _DANGEROUS_CAPS and norm not in bad_caps:
                bad_caps.append(norm)
        if bad_caps:
            findings.append(
                Finding(
                    id=f"containers:cap-add:{cname}",
                    category="containers",
                    severity=Severity.HIGH,
                    title=f"Container '{cname}' grants dangerous capabilities: {', '.join(bad_caps)}",
                    detail=f"HostConfig.CapAdd includes elevated Linux capabilities ({', '.join(bad_caps)}).{compose_suffix}",
                    remediation="Drop unnecessary capabilities (cap_drop: [ALL]) and add only the minimum required.",
                    source="docker inspect",
                )
            )

        # Disabled seccomp / AppArmor confinement
        sec_opts = host_cfg.get("SecurityOpt") or []
        unconfined = [str(opt) for opt in sec_opts if any(tok in str(opt).lower() for tok in _UNCONFINED_SEC_OPTS)]
        if unconfined:
            findings.append(
                Finding(
                    id=f"containers:security-opt:{cname}",
                    category="containers",
                    severity=Severity.MEDIUM,
                    title=f"Container '{cname}' disables seccomp/AppArmor confinement",
                    detail=f"SecurityOpt: {', '.join(unconfined)}{compose_suffix}",
                    remediation="Remove seccomp=unconfined / apparmor=unconfined and restore the default container profile.",
                    source="docker inspect",
                )
            )

        # Running as root user
        user_val = str(cfg_obj.get("User") or "").strip().lower()
        is_root_user = (
            user_val in ("", "0", "root")
            or user_val.startswith("0:")
            or user_val.startswith("root:")
        )
        if is_root_user:
            findings.append(
                Finding(
                    id=f"containers:root-user:{cname}",
                    category="containers",
                    severity=Severity.LOW,
                    title=f"Container '{cname}' runs as root user",
                    detail=f"Config.User is '{cfg_obj.get('User') or '(default root)'}'.{compose_suffix}",
                    remediation="Define a non-root USER in the Dockerfile or set 'user:' in docker-compose.yml.",
                    source="docker inspect",
                )
            )

    return findings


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

    res = run_cmd(
        ["docker", "ps", "--format", '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Label "com.docker.compose.project.working_dir"}}'],
        timeout=15,
    )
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

    whitelist = set(int(p) for p in config.get("network", {}).get("exposed_ports_whitelist", [80, 443]))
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
        cdir = parts[4].strip() if len(parts) > 4 else ""
        compose_suffix = f" | Compose: {cdir}" if cdir else ""
        containers.append({"id": cid, "name": name, "image": image, "ports": ports})

        for port in _extract_exposed_host_ports(ports):
            if port not in whitelist:
                findings.append(
                    Finding(
                        id=f"containers:port:{name}:{port}",
                        category="containers",
                        severity=Severity.HIGH,
                        title=f"Container '{name}' exposes port {port} on 0.0.0.0",
                        detail=f"Image: {image} | Ports: {ports} (may bypass UFW){compose_suffix}.",
                        remediation=f"Bind to 127.0.0.1:{port}:... in compose or add {port} to whitelist.",
                        source="docker ps",
                    )
                )

    # Check privileged flag, docker.sock, CapAdd, SecurityOpt, and root user in one docker inspect call
    if containers:
        ins = run_cmd(["docker", "inspect"] + [c["id"] for c in containers], timeout=15)
        if ins.returncode == 0 and ins.stdout.strip():
            try:
                items = json.loads(ins.stdout)
                if isinstance(items, list):
                    findings.extend(_audit_container_inspect(items))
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
