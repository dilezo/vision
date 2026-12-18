"""Local database supervision check (zero credentials): versions/EOL, 0.0.0.0 exposure, and config hardening."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which

_DB_PORTS: dict[int, str] = {
    5432: "PostgreSQL",
    3306: "MySQL/MariaDB",
    6379: "Redis",
    27017: "MongoDB",
    1433: "MSSQL",
}


def _parse_ver_tuple(text: str) -> tuple[int, int] | None:
    m = re.search(r"(\d+)\.(\d+)", text)
    if m:
        return int(m.group(1)), int(m.group(2))
    m_maj = re.search(r"\b(\d+)\b", text)
    if m_maj:
        return int(m_maj.group(1)), 0
    return None


def _is_db_eol(engine: str, ver_text: str) -> tuple[bool, str]:
    vt = _parse_ver_tuple(ver_text)
    if not vt:
        return False, ""
    maj, min_v = vt
    eng = engine.lower()
    if "postgres" in eng and maj <= 13:
        return True, "PostgreSQL <= 13 is End-Of-Life (upgrade to 14+ / 16+)."
    if "mariadb" in eng and (maj, min_v) < (10, 6):
        return True, "MariaDB < 10.6 is End-Of-Life (upgrade to 10.11+ / 11.4 LTS)."
    if "mysql" in eng and (maj, min_v) < (8, 0):
        return True, "MySQL < 8.0 is End-Of-Life (upgrade to 8.0+ / 8.4 LTS)."
    if "redis" in eng and maj <= 6:
        return True, "Redis <= 6 is End-Of-Life (upgrade to Redis 7.x or Valkey)."
    if "mongo" in eng and maj < 6:
        return True, "MongoDB < 6.0 is End-Of-Life (upgrade to 7.0+ / 8.0)."
    return False, ""


def _detect_local_binaries() -> list[dict]:
    detected: list[dict] = []
    probes = [
        ("PostgreSQL", ["postgres", "--version"]),
        ("PostgreSQL (psql)", ["psql", "--version"]),
        ("MariaDB", ["mariadbd", "--version"]),
        ("MySQL", ["mysqld", "--version"]),
        ("MySQL/MariaDB", ["mysql", "--version"]),
        ("Redis", ["redis-server", "--version"]),
        ("MongoDB", ["mongod", "--version"]),
    ]
    seen_engines: set[str] = set()
    for label, cmd in probes:
        if not which(cmd[0]):
            continue
        res = run_cmd(cmd, timeout=5)
        out = (res.stdout or res.stderr or "").strip().splitlines()[0] if (res.stdout or res.stderr or "").strip() else ""
        if not out:
            continue
        engine = label.split(" (")[0]
        if "mariadb" in out.lower():
            engine = "MariaDB"
        elif "mysql" in out.lower() and engine == "MySQL/MariaDB":
            engine = "MySQL"
        if engine in seen_engines:
            continue
        seen_engines.add(engine)
        ver_match = re.search(r"(\d+\.\d+(?:\.\d+)?)", out)
        ver_str = ver_match.group(1) if ver_match else out[:40]
        eol, eol_msg = _is_db_eol(engine, ver_str)
        detected.append({"engine": engine, "version": ver_str, "source": cmd[0], "eol": eol, "eol_msg": eol_msg})
    return detected


def _detect_docker_dbs() -> tuple[list[dict], list[tuple[int, str]]]:
    detected: list[dict] = []
    exposed_docker_ports: list[tuple[int, str]] = []
    if not which("docker"):
        return detected, exposed_docker_ports
    res = run_cmd(
        ["docker", "ps", "--format", '{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Label "com.docker.compose.project.working_dir"}}'],
        timeout=10,
    )
    if res.returncode != 0:
        return detected, exposed_docker_ports

    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        cname = parts[0].strip()
        image = parts[1].strip()
        ports = parts[2].strip() if len(parts) > 2 else ""
        cdir = parts[3].strip() if len(parts) > 3 else ""
        compose_suffix = f" | Compose: {cdir}" if cdir else ""
        img_low = image.lower()
        engine = None
        for kw, label in [
            ("postgres", "PostgreSQL"),
            ("mariadb", "MariaDB"),
            ("mysql", "MySQL"),
            ("redis", "Redis"),
            ("mongo", "MongoDB"),
            ("mssql", "MSSQL"),
        ]:
            if kw in img_low:
                engine = label
                break
        if engine:
            tag = image.rsplit(":", 1)[1] if ":" in image else "latest"
            eol, eol_msg = _is_db_eol(engine, tag)
            detected.append(
                {
                    "engine": engine,
                    "version": tag,
                    "source": f"docker:{cname}",
                    "eol": eol,
                    "eol_msg": eol_msg,
                    "compose_dir": cdir,
                }
            )
        for m in re.finditer(r"(0\.0\.0\.0|::|:::):(\d+)->", ports):
            p = int(m.group(2))
            if p in _DB_PORTS:
                exposed_docker_ports.append((p, f"docker:{cname}{compose_suffix}"))
    return detected, exposed_docker_ports


def _scan_exposed_db_ports() -> list[tuple[int, str]]:
    exposed: dict[int, str] = {}
    if os.name == "nt":
        res = run_cmd(["netstat", "-ano"], timeout=12)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0].upper() == "TCP":
                    state_txt = " ".join(parts[3:-1]).upper()
                    if any(k in state_txt for k in ("LISTEN", "ATTENTE", "ECOUTE", "ABH")) or parts[2] in {"0.0.0.0:0", "[::]:0", "*:*"}:
                        ep = parts[1]
                        if ":" in ep:
                            addr, pstr = ep.rsplit(":", 1)
                            addr_clean = addr.strip("[]")
                            if pstr.isdigit() and int(pstr) in _DB_PORTS and addr_clean in {"0.0.0.0", "::", "*"}:
                                exposed[int(pstr)] = f"pid:{parts[-1]}"
    elif sys.platform == "darwin" and which("lsof"):
        res = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=12)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                m = re.search(r"\bTCP\s+(\S+)\s+\(LISTEN\)$", line.strip(), re.IGNORECASE)
                if m and ":" in m.group(1):
                    addr, pstr = m.group(1).rsplit(":", 1)
                    addr_clean = addr.strip("[]")
                    if pstr.isdigit() and int(pstr) in _DB_PORTS and addr_clean in {"0.0.0.0", "::", "*"}:
                        parts = line.split()
                        proc = f"{parts[0]} (pid:{parts[1]})" if len(parts) >= 2 else "local"
                        exposed[int(pstr)] = proc
    else:
        if which("ss"):
            res = run_cmd(["ss", "-H", "-tulpn"], timeout=12)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 5 and parts[0].lower().startswith("tcp") and parts[1] == "LISTEN":
                        ep = parts[4]
                        if ":" in ep:
                            addr, pstr = ep.rsplit(":", 1)
                            addr_clean = addr.strip("[]")
                            if pstr.isdigit() and int(pstr) in _DB_PORTS and addr_clean in {"0.0.0.0", "::", "*"}:
                                proc = " ".join(parts[6:]) if len(parts) > 6 else "local"
                                exposed[int(pstr)] = proc
    return sorted(exposed.items())


def _check_linux_db_configs() -> list[Finding]:
    findings: list[Finding] = []
    if not sys.platform.startswith("linux"):
        return findings

    # 1. Redis config (read-only)
    redis_conf = Path("/etc/redis/redis.conf")
    if redis_conf.is_file():
        try:
            txt = redis_conf.read_text(encoding="utf-8", errors="replace")
            if re.search(r"^\s*bind\s+.*0\.0\.0\.0", txt, re.MULTILINE):
                findings.append(
                    Finding(
                        id="databases:config:redis-bind-all",
                        category="databases",
                        severity=Severity.HIGH,
                        title="Redis configured to bind on 0.0.0.0",
                        detail="/etc/redis/redis.conf binds all interfaces.",
                        remediation="Set 'bind 127.0.0.1 ::1' in /etc/redis/redis.conf and restart Redis.",
                        source="redis.conf",
                    )
                )
            if not re.search(r"^\s*requirepass\s+\S+", txt, re.MULTILINE):
                findings.append(
                    Finding(
                        id="databases:config:redis-no-password",
                        category="databases",
                        severity=Severity.MEDIUM,
                        title="Redis has no requirepass configured",
                        detail="No active requirepass directive found in /etc/redis/redis.conf.",
                        remediation="Configure a strong requirepass or ACL in /etc/redis/redis.conf.",
                        source="redis.conf",
                    )
                )
        except OSError:
            pass

    # 2. PostgreSQL pg_hba.conf (read-only)
    hba_candidates = list(Path("/etc/postgresql").glob("*/main/pg_hba.conf")) if Path("/etc/postgresql").is_dir() else []
    rhel_hba = Path("/var/lib/pgsql/data/pg_hba.conf")
    if rhel_hba.is_file():
        hba_candidates.append(rhel_hba)
    for hba in hba_candidates:
        try:
            for ln in hba.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                if re.match(r"^host\s+.*\btrust\b", s) and "127.0.0.1" not in s and "::1" not in s:
                    findings.append(
                        Finding(
                            id=f"databases:config:pg-trust:{hba.parent.parent.name}",
                            category="databases",
                            severity=Severity.HIGH,
                            title="PostgreSQL pg_hba.conf allows unauthenticated 'trust' over network",
                            detail=f"{hba}: {s}",
                            remediation="Replace 'trust' with 'scram-sha-256' in pg_hba.conf and reload PostgreSQL.",
                            source="pg_hba.conf",
                        )
                    )
                    break
        except OSError:
            pass

    # 3. MySQL / MariaDB bind-address (read-only)
    for cnf in (Path("/etc/mysql/mysql.conf.d/mysqld.cnf"), Path("/etc/mysql/mariadb.conf.d/50-server.cnf")):
        if cnf.is_file():
            try:
                txt = cnf.read_text(encoding="utf-8", errors="replace")
                if re.search(r"^\s*bind-address\s*=\s*0\.0\.0\.0\b", txt, re.MULTILINE):
                    findings.append(
                        Finding(
                            id=f"databases:config:mysql-bind-all:{cnf.name}",
                            category="databases",
                            severity=Severity.HIGH,
                            title="MySQL/MariaDB configured with bind-address = 0.0.0.0",
                            detail=str(cnf),
                            remediation="Set bind-address = 127.0.0.1 unless remote DB connections are strictly firewalled.",
                            source=cnf.name,
                        )
                    )
            except OSError:
                pass

    return findings


def run_check(config: dict) -> CheckResult:
    """Inspect local/Docker databases for EOL versions, 0.0.0.0 exposure, and config hardening."""
    _ = config
    local_dbs = _detect_local_binaries()
    docker_dbs, docker_exposed = _detect_docker_dbs()
    all_dbs = local_dbs + docker_dbs

    findings: list[Finding] = []
    tools: list[str] = ["sockets"]
    if local_dbs:
        tools.append("local-db-cli")
    if docker_dbs:
        tools.append("docker")

    # 1. EOL check
    eol_seen: set[str] = set()
    for db in all_dbs:
        if db["eol"]:
            safe_key = re.sub(r"[^a-zA-Z0-9_-]+", "_", f"{db['engine']}_{db['source']}")
            if safe_key in eol_seen:
                continue
            eol_seen.add(safe_key)
            eol_detail = db["eol_msg"] + (f" | Compose: {db['compose_dir']}" if db.get("compose_dir") else "")
            findings.append(
                Finding(
                    id=f"databases:eol:{safe_key}",
                    category="databases",
                    severity=Severity.HIGH,
                    title=f"{db['engine']} {db['version']} ({db['source']}) is End-Of-Life",
                    detail=eol_detail,
                    remediation=db["eol_msg"],
                    source=db["source"],
                )
            )

    # 2. Critical DB port exposure (0.0.0.0 / ::)
    exposed_map: dict[int, str] = {}
    for port, proc in _scan_exposed_db_ports():
        exposed_map[port] = proc
    for port, proc in docker_exposed:
        exposed_map[port] = proc

    for port, proc in sorted(exposed_map.items()):
        engine_name = _DB_PORTS.get(port, "Database")
        findings.append(
            Finding(
                id=f"databases:exposed:{port}",
                category="databases",
                severity=Severity.CRITICAL,
                title=f"{engine_name} port {port} is exposed on 0.0.0.0 / ::",
                detail=f"Listener: {proc}",
                remediation="Bind the database to 127.0.0.1 or a private VPN interface and block public access in the firewall.",
                source="sockets",
            )
        )

    # 3. Read-only config hardening
    findings.extend(_check_linux_db_configs())

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    if not all_dbs and not exposed_map and not findings:
        summary = "No local or Docker database engines detected"
    else:
        summary = f"{len(all_dbs)} engine(s) detected, {len(exposed_map)} exposed DB port(s), {len(eol_seen)} EOL"

    return CheckResult(
        name="databases",
        category="databases",
        status=status,
        summary=summary,
        tool_used=" + ".join(tools),
        available=True,
        findings=findings,
        metadata={
            "detected_databases": [{"engine": d["engine"], "version": d["version"], "source": d["source"], "eol": d["eol"]} for d in all_dbs],
            "exposed_db_ports": sorted(exposed_map.keys()),
            "eol_count": len(eol_seen),
        },
    )
