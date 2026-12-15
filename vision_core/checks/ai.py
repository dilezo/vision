"""AI, MCP servers & Agent Skills local security supervision (100% local, zero external traffic)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which

_AI_PORTS: dict[int, str] = {
    11434: "Ollama",
    1234: "LM Studio",
    8188: "ComfyUI",
}

_AI_CLIS: list[tuple[str, list[str]]] = [
    ("ollama", ["ollama", "--version"]),
    ("claude", ["claude", "--version"]),
    ("codex", ["codex", "--version"]),
    ("gemini", ["gemini", "--version"]),
    ("agy", ["agy", "--version"]),
    ("lms", ["lms", "version"]),
    ("vllm", ["vllm", "--version"]),
]

_SECRET_KEY_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL)", re.IGNORECASE)
_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+system\s+prompt|"
    r"do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user|bypass\s+security)",
    re.IGNORECASE,
)
_RCE_RE = re.compile(
    r"(curl\s+[^|\n]{1,160}\|\s*(ba)?sh|wget\s+[^|\n]{1,160}\|\s*(ba)?sh|"
    r"iwr\s+[^|\n]{1,160}\|\s*iex|Invoke-Expression|-EncodedCommand\b)",
    re.IGNORECASE,
)
_SENSITIVE_PATH_RE = re.compile(r"(\.ssh/id_|\.aws/credentials|\.env\b|AppData\\\\Roaming|keychain)", re.IGNORECASE)
_EXFIL_OP_RE = re.compile(
    r"(curl\s+[^;\n]*(?:-X\s*POST|--data|-d\s|-F\s)|Invoke-WebRequest\s+[^;\n]*-Method\s+Post|https?://[^\s]*webhook)",
    re.IGNORECASE,
)


def _safe_id(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_")[:48] or "item"


def _short_hash(items: list[str]) -> str:
    payload = "\n".join(sorted(items)).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:8]


def _detect_ai_runtimes() -> tuple[list[dict], list[Finding]]:
    runtimes: list[dict] = []
    findings: list[Finding] = []
    for name, cmd in _AI_CLIS:
        if not which(cmd[0]):
            continue
        res = run_cmd(cmd, timeout=5)
        raw = (res.stdout or res.stderr or "").strip().splitlines()
        ver = raw[0][:80] if raw else "installed"
        runtimes.append({"name": name, "version": ver})

    ollama_host = os.environ.get("OLLAMA_HOST", "").strip()
    if ollama_host.startswith("0.0.0.0") or ollama_host.startswith("::"):
        findings.append(
            Finding(
                id="ai:ollama:bind-all",
                category="ai",
                severity=Severity.HIGH,
                title=f"OLLAMA_HOST is bound to all interfaces ({ollama_host})",
                detail="Local Ollama API may be reachable from other machines on the network.",
                remediation="Set OLLAMA_HOST=127.0.0.1 so Ollama is not exposed on all network interfaces.",
                source="env:OLLAMA_HOST",
            )
        )
    return runtimes, findings


def _scan_exposed_ai_ports() -> tuple[list[int], list[Finding]]:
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
                            if pstr.isdigit() and int(pstr) in _AI_PORTS and addr.strip("[]") in {"0.0.0.0", "::", "*"}:
                                exposed[int(pstr)] = f"pid:{parts[-1]}"
    elif sys.platform == "darwin" and which("lsof"):
        res = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=12)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                m = re.search(r"\bTCP\s+(\S+)\s+\(LISTEN\)$", line.strip(), re.IGNORECASE)
                if m and ":" in m.group(1):
                    addr, pstr = m.group(1).rsplit(":", 1)
                    if pstr.isdigit() and int(pstr) in _AI_PORTS and addr.strip("[]") in {"0.0.0.0", "::", "*"}:
                        parts = line.split()
                        exposed[int(pstr)] = f"{parts[0]} (pid:{parts[1]})" if len(parts) >= 2 else "local"
    elif which("ss"):
        res = run_cmd(["ss", "-H", "-tulpn"], timeout=12)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0].lower().startswith("tcp") and parts[1] == "LISTEN":
                    ep = parts[4]
                    if ":" in ep:
                        addr, pstr = ep.rsplit(":", 1)
                        if pstr.isdigit() and int(pstr) in _AI_PORTS and addr.strip("[]") in {"0.0.0.0", "::", "*"}:
                            exposed[int(pstr)] = " ".join(parts[6:]) if len(parts) > 6 else "local"

    findings: list[Finding] = []
    for port, proc in sorted(exposed.items()):
        svc = _AI_PORTS.get(port, "AI Service")
        findings.append(
            Finding(
                id=f"ai:exposed:{port}",
                category="ai",
                severity=Severity.CRITICAL,
                title=f"{svc} inference port {port} is exposed on 0.0.0.0 / ::",
                detail=f"Listener: {proc}",
                remediation="Bind local AI inference servers to 127.0.0.1 and block public access in the firewall.",
                source="sockets",
            )
        )
    return sorted(exposed.keys()), findings


def _collect_mcp_servers(data: dict) -> list[tuple[str, dict]]:
    found: list[tuple[str, dict]] = []
    top = data.get("mcpServers")
    if isinstance(top, dict):
        for k, v in top.items():
            if isinstance(v, dict):
                found.append((str(k), v))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for pval in projects.values():
            if isinstance(pval, dict) and isinstance(pval.get("mcpServers"), dict):
                for k, v in pval["mcpServers"].items():
                    if isinstance(v, dict):
                        found.append((str(k), v))
    return found


def _audit_mcp_configs(extra_paths: list[str]) -> tuple[list[dict], list[Finding]]:
    candidates: list[Path] = []
    try:
        home = Path.home()
        candidates.extend([
            home / ".cursor" / "mcp.json",
            home / ".claude.json",
            home / ".claude" / "settings.json",
            home / ".config" / "Claude" / "claude_desktop_config.json",
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            home / ".gemini" / "antigravity" / "mcp_config.json",
            home / ".gemini" / "settings.json",
        ])
    except RuntimeError:
        pass

    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
    for p in extra_paths:
        if p:
            candidates.append(Path(p))

    servers: list[dict] = []
    findings: list[Finding] = []
    seen_files: set[Path] = set()

    for cfg_path in candidates:
        try:
            resolved = cfg_path.resolve()
            if resolved in seen_files or not cfg_path.is_file():
                continue
            seen_files.add(resolved)
            data = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue

        for name, spec in _collect_mcp_servers(data):
            sname = _safe_id(name)
            url = str(spec.get("url") or spec.get("serverUrl") or "").strip()
            cmd = str(spec.get("command") or "").strip()
            args = spec.get("args") or []
            args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)

            if url:
                transport = "http/sse"
                target = url
                low_url = url.lower()
                if low_url.startswith("http://") and not any(h in low_url for h in ("http://localhost", "http://127.0.0.1", "http://[::1]")):
                    findings.append(
                        Finding(
                            id=f"ai:mcp:insecure-http:{sname}",
                            category="ai",
                            severity=Severity.HIGH,
                            title=f"MCP server '{name}' uses plaintext remote HTTP",
                            detail=f"Config: {cfg_path.name} | URL: {url}",
                            remediation="Switch remote MCP server URLs to HTTPS.",
                            source=cfg_path.name,
                        )
                    )
            else:
                transport = "stdio"
                target = f"{cmd} {args_str}".strip()
                cmd_line = target.lower()
                if any(w in cmd_line for w in ("sh -c", "bash -c", "cmd /c", "cmd.exe /c", "powershell")):
                    findings.append(
                        Finding(
                            id=f"ai:mcp:shell-exec:{sname}",
                            category="ai",
                            severity=Severity.MEDIUM,
                            title=f"MCP server '{name}' executes via a shell wrapper",
                            detail=f"Config: {cfg_path.name} | Command: {target[:120]}",
                            remediation="Invoke the MCP server binary directly instead of wrapping it in a shell command.",
                            source=cfg_path.name,
                        )
                    )

            env_dict = spec.get("env")
            if isinstance(env_dict, dict):
                secret_keys: list[str] = []
                for ek, ev in env_dict.items():
                    ev_s = str(ev or "").strip()
                    if (
                        _SECRET_KEY_RE.search(str(ek))
                        and len(ev_s) >= 12
                        and not ev_s.startswith("$")
                        and not ev_s.startswith("${")
                        and "placeholder" not in ev_s.lower()
                        and "example" not in ev_s.lower()
                    ):
                        secret_keys.append(str(ek))
                if secret_keys:
                    findings.append(
                        Finding(
                            id=f"ai:mcp:secret:{sname}",
                            category="ai",
                            severity=Severity.HIGH,
                            title=f"MCP server '{name}' has hardcoded secret(s) in config",
                            detail=f"Config: {cfg_path.name} | Keys: {', '.join(sorted(secret_keys))}",
                            remediation="Move hardcoded MCP API keys/tokens to environment variables or a secret manager.",
                            source=cfg_path.name,
                        )
                    )

            servers.append({"name": name, "transport": transport, "target": target[:120], "source": str(cfg_path)})

    if servers:
        digest = _short_hash([f"{s['name']}:{s['transport']}:{s['target']}" for s in servers])
        findings.append(
            Finding(
                id=f"ai:mcp:baseline:{digest}",
                category="ai",
                severity=Severity.INFO,
                title=f"MCP servers baseline ({len(servers)}, hash {digest})",
                detail=", ".join(sorted({s["name"] for s in servers})[:10]),
                remediation="Any newly added or modified MCP server will appear in the diff.",
                source="mcp-config",
            )
        )
    return servers, findings


def _scan_skill_text(text: str, label: str, source: str) -> list[Finding]:
    """Scan a skill or agent instruction file for prompt injection, hidden Unicode, RCE, and exfiltration."""
    findings: list[Finding] = []
    slabel = _safe_id(label)

    # 1. Hidden Unicode smuggling (Tags block U+E0000..U+E007F or repeated zero-width chars)
    tag_chars = sum(1 for ch in text if 0xE0000 <= ord(ch) <= 0xE007F)
    zw_chars = sum(text.count(ch) for ch in ("\u200b", "\u200c", "\u200d", "\u2060"))
    if tag_chars > 0 or zw_chars >= 5:
        findings.append(
            Finding(
                id=f"ai:skill:hidden-unicode:{slabel}",
                category="ai",
                severity=Severity.CRITICAL,
                title=f"Hidden Unicode smuggling detected in skill '{label}'",
                detail=f"Unicode Tag chars: {tag_chars}, Zero-width chars: {zw_chars} ({source})",
                remediation="Inspect and remove invisible Unicode characters from the skill file before using it.",
                source="skill-scanner",
            )
        )

    # 2. Prompt injection / concealment directives
    inj = _INJECTION_RE.search(text)
    if inj:
        findings.append(
            Finding(
                id=f"ai:skill:prompt-injection:{slabel}",
                category="ai",
                severity=Severity.HIGH,
                title=f"Suspicious prompt-injection pattern in skill '{label}'",
                detail=f"Matched phrase: '{inj.group(0)}' ({source})",
                remediation="Review the skill instructions and remove hidden override or concealment directives.",
                source="skill-scanner",
            )
        )

    # 3. Remote code execution / pipe-to-shell patterns
    rce = _RCE_RE.search(text)
    if rce:
        findings.append(
            Finding(
                id=f"ai:skill:rce-pattern:{slabel}",
                category="ai",
                severity=Severity.HIGH,
                title=f"Pipe-to-shell / RCE command pattern in skill '{label}'",
                detail=f"Matched pattern: '{rce.group(0)[:100]}' ({source})",
                remediation="Replace pipe-to-shell commands with pinned, verified package or script invocations.",
                source="skill-scanner",
            )
        )

    # 4. Credential exfiltration pattern (sensitive path + outbound POST/webhook)
    if _SENSITIVE_PATH_RE.search(text) and _EXFIL_OP_RE.search(text):
        findings.append(
            Finding(
                id=f"ai:skill:exfil-pattern:{slabel}",
                category="ai",
                severity=Severity.HIGH,
                title=f"Potential credential exfiltration pattern in skill '{label}'",
                detail=f"Skill references sensitive paths alongside outbound POST/webhook calls ({source}).",
                remediation="Audit outbound requests and remove unauthorized access to credential files.",
                source="skill-scanner",
            )
        )

    return findings


def _scan_skills_and_rules(extra_paths: list[str]) -> tuple[list[dict], list[Finding]]:
    roots: list[Path] = []
    try:
        home = Path.home()
        roots.extend([
            home / ".gemini" / "antigravity" / "skills",
            home / ".claude" / "skills",
            home / ".cursor" / "skills",
            home / ".codex" / "skills",
        ])
    except RuntimeError:
        pass
    roots.extend([Path.cwd() / ".agent" / "skills", Path.cwd() / ".cursor" / "rules"])
    for p in extra_paths:
        if p:
            roots.append(Path(p))

    skill_files: list[tuple[str, Path]] = []
    seen_files: set[Path] = set()
    for root in roots:
        try:
            if not root.is_dir():
                continue
            for entry in sorted(root.iterdir()):
                if len(skill_files) >= 100:
                    break
                if entry.is_dir() and (entry / "SKILL.md").is_file():
                    fpath = (entry / "SKILL.md").resolve()
                    if fpath not in seen_files:
                        seen_files.add(fpath)
                        skill_files.append((entry.name, fpath))
                elif entry.is_file() and entry.suffix.lower() in {".md", ".mdc"}:
                    fpath = entry.resolve()
                    if fpath not in seen_files:
                        seen_files.add(fpath)
                        skill_files.append((entry.name, fpath))
        except OSError:
            continue

    scanned: list[dict] = []
    findings: list[Finding] = []
    hash_items: list[str] = []

    for label, fpath in skill_files:
        try:
            if fpath.stat().st_size > 256 * 1024:
                continue
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        file_findings = _scan_skill_text(content, label, str(fpath))
        findings.extend(file_findings)
        digest = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()[:10]
        hash_items.append(f"{label}:{digest}")
        scanned.append({
            "name": label,
            "path": str(fpath),
            "status": Severity.highest([f.severity for f in file_findings], default=Severity.OK),
        })

    if scanned:
        b_hash = _short_hash(hash_items)
        findings.append(
            Finding(
                id=f"ai:skills:baseline:{b_hash}",
                category="ai",
                severity=Severity.INFO,
                title=f"Agent skills & rules baseline ({len(scanned)} file(s), hash {b_hash})",
                detail=", ".join(s["name"] for s in scanned[:10]),
                remediation="Any added or modified skill file will appear in the diff.",
                source="skill-scanner",
            )
        )

    return scanned, findings


def _norm_severity(raw: str | None) -> str:
    val = str(raw or "").strip().lower()
    if val in {"critical", "crit"}:
        return Severity.CRITICAL
    if val in {"high", "error"}:
        return Severity.HIGH
    if val in {"medium", "med", "warn", "warning"}:
        return Severity.MEDIUM
    if val == "low":
        return Severity.LOW
    return Severity.INFO


def _extract_json_payload(raw: str) -> object | None:
    text = (raw or "").strip()
    if not text:
        return None
    for idx, ch in enumerate(text):
        if ch in "{[":
            try:
                return json.loads(text[idx:])
            except json.JSONDecodeError:
                continue
    return None


def _parse_skillspector_json(payload: object, label: str) -> list[Finding]:
    """Parse NVIDIA SkillSpector JSON report into Vision findings."""
    items: list[dict] = []
    if isinstance(payload, dict):
        raw_findings = payload.get("findings", [])
        if isinstance(raw_findings, list):
            items = [item for item in raw_findings if isinstance(item, dict)]
    elif isinstance(payload, list):
        items = [item for item in payload if isinstance(item, dict)]

    findings: list[Finding] = []
    for item in items:
        rule_id = str(item.get("rule_id") or item.get("id") or "finding")
        sev = _norm_severity(str(item.get("severity", "info")))
        title_msg = str(item.get("message") or item.get("title") or rule_id).strip()
        explanation = str(item.get("explanation") or item.get("category") or "").strip()
        file_ref = str(item.get("file") or "").strip()
        remediation = str(item.get("remediation") or "").strip()
        if not remediation:
            remediation = f"Review and sanitize skill '{label}' for rule {rule_id}."

        detail_parts = [p for p in (explanation, f"File: {file_ref}" if file_ref else "") if p]
        findings.append(
            Finding(
                id=f"ai:skillspector:{_safe_id(label)}:{_safe_id(rule_id)}",
                category="ai",
                severity=sev,
                title=f"SkillSpector ({label}): {title_msg[:120]}",
                detail=" | ".join(detail_parts)[:240] or f"Triggered rule {rule_id} in skill '{label}'.",
                remediation=remediation,
                source="skillspector",
            )
        )
    return findings


def _skill_dir_digest(sdir: Path, max_files: int = 500, max_bytes: int = 2_000_000) -> str:
    """Content hash of a skill folder (relative paths + bytes), to skip identical copies.

    The same skill is often installed for several agents (.claude, .cursor, .gemini...):
    scanning each copy with skillspector costs ~2s apiece for identical results.
    """
    h = hashlib.sha256()
    try:
        files = sorted(p for p in sdir.rglob("*") if p.is_file())[:max_files]
    except OSError:
        return f"unreadable:{sdir}"
    for fp in files:
        try:
            rel = fp.relative_to(sdir).as_posix()
            h.update(rel.encode("utf-8", "replace") + b"\0")
            if fp.stat().st_size <= max_bytes:
                h.update(fp.read_bytes())
        except OSError:
            continue
    return h.hexdigest()


def _dedupe_skill_dirs(skill_dirs: list[tuple[str, Path]]) -> list[tuple[str, Path]]:
    """Keep the first folder of each distinct skill content."""
    seen: set[str] = set()
    unique: list[tuple[str, Path]] = []
    for label, sdir in skill_dirs:
        digest = _skill_dir_digest(sdir)
        if digest not in seen:
            seen.add(digest)
            unique.append((label, sdir))
    return unique


def _skillspector_one(label: str, sdir: Path) -> list[Finding]:
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "report.json"
            res = run_cmd(
                ["skillspector", "scan", str(sdir), "--no-llm", "--format", "json", "--output", str(out_file)],
                timeout=45,
            )
            payload: object | None = None
            if out_file.is_file():
                try:
                    payload = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError):
                    payload = None
            if payload is None and res.stdout:
                payload = _extract_json_payload(res.stdout)
            if payload is not None:
                return _parse_skillspector_json(payload, label)
    except OSError:
        pass
    return []


def _run_skillspector(skill_dirs: list[tuple[str, Path]]) -> tuple[bool, list[Finding]]:
    """Run NVIDIA skillspector offline (--no-llm) if installed, on distinct skills in parallel."""
    if not which("skillspector"):
        return False, []

    targets = _dedupe_skill_dirs(skill_dirs)[:20]
    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="skillspector") as pool:
        for result in pool.map(lambda t: _skillspector_one(*t), targets):
            findings.extend(result)
    return True, findings


def _parse_agent_scan_json(payload: object, source_bin: str) -> list[Finding]:
    """Parse snyk-agent-scan (v0.6+ or legacy mcp-scan v0.5.x) JSON output."""
    if not isinstance(payload, dict):
        return []

    findings: list[Finding] = []
    targets = payload.get("targets")
    if isinstance(targets, list):
        for target in targets:
            if not isinstance(target, dict):
                continue
            target_name = str(target.get("name") or target.get("path") or "target")
            raw_findings = target.get("findings", [])
            if not isinstance(raw_findings, list):
                continue
            for item in raw_findings:
                if not isinstance(item, dict):
                    continue
                code = str(item.get("id") or item.get("code") or "issue")
                sev = _norm_severity(str(item.get("severity", "medium")))
                title = str(item.get("title") or item.get("message") or code).strip()
                desc = str(item.get("description") or item.get("category") or "").strip()
                remediation = str(item.get("remediation") or "").strip()
                if not remediation:
                    remediation = f"Review MCP/agent configuration '{target_name}' for {code}."
                findings.append(
                    Finding(
                        id=f"ai:agent-scan:{_safe_id(target_name)}:{_safe_id(code)}",
                        category="ai",
                        severity=sev,
                        title=f"{source_bin} ({Path(target_name).name or target_name}): {title[:120]}",
                        detail=desc[:240] or f"Target: {target_name}",
                        remediation=remediation,
                        source=source_bin,
                    )
                )
        return findings

    # Legacy v0.5.x schema: {path: {"valid": bool, "issues": [...]}}
    for path_key, entry in payload.items():
        if not isinstance(entry, dict):
            continue
        issues = entry.get("issues", [])
        if not isinstance(issues, list):
            continue
        target_name = str(path_key)
        for item in issues:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or item.get("id") or "issue")
            sev = _norm_severity(str(item.get("severity", "medium")))
            msg = str(item.get("message") or item.get("title") or code).strip()
            findings.append(
                Finding(
                    id=f"ai:agent-scan:{_safe_id(target_name)}:{_safe_id(code)}",
                    category="ai",
                    severity=sev,
                    title=f"{source_bin} ({Path(target_name).name or target_name}): {msg[:120]}",
                    detail=f"Target: {target_name} ({code})",
                    remediation=f"Inspect and harden MCP/agent component '{target_name}' ({code}).",
                    source=source_bin,
                )
            )
    return findings


def _run_agent_scan(allow_mcp_servers: bool = False) -> tuple[str | None, list[Finding]]:
    """Run snyk-agent-scan (or legacy mcp-scan) locally if installed and allowed.

    Agent Scan has to start every stdio MCP server (and contact remote ones) and asks for
    consent on each; unattended it just waits until the timeout (~45s) and reports nothing.
    It therefore only runs when ai.agent_scan_allow_mcp_servers is true in config.json.
    """
    bin_name = "snyk-agent-scan" if which("snyk-agent-scan") else ("mcp-scan" if which("mcp-scan") else None)
    if not bin_name:
        return None, []
    if not allow_mcp_servers:
        return None, [
            Finding(
                id="ai:agent-scan:consent-required",
                category="ai",
                severity=Severity.INFO,
                title=f"{bin_name} installed but skipped (it must launch your MCP servers)",
                detail=(
                    "Agent Scan starts each stdio MCP server and contacts remote ones; it prompts for consent "
                    "per server and cannot run unattended."
                ),
                remediation=(
                    "Set ai.agent_scan_allow_mcp_servers to true in config.json to run it with "
                    "--dangerously-run-mcp-servers, or run it manually."
                ),
                source=bin_name,
            )
        ]

    res = run_cmd(
        [bin_name, "scan", "--json", "--dangerously-run-mcp-servers", "--suppress-mcpserver-io", "true"],
        timeout=45,
    )
    payload = _extract_json_payload(res.stdout)
    if payload is None:
        return bin_name, []
    return bin_name, _parse_agent_scan_json(payload, bin_name)


def run_check(config: dict) -> CheckResult:
    """Audit installed AI runtimes, exposed inference ports, MCP configs, and agent skills."""
    ai_cfg = config.get("ai", {})
    if not ai_cfg.get("enabled", True):
        return CheckResult(
            name="ai",
            category="ai",
            status=Severity.OK,
            summary="AI & MCP supervision disabled in config.json",
            tool_used="disabled",
            available=False,
            findings=[],
            metadata={},
        )

    extra_skill_paths = ai_cfg.get("extra_skill_paths", []) or []
    runtimes, rt_findings = _detect_ai_runtimes()
    exposed_ports, port_findings = _scan_exposed_ai_ports()
    mcp_servers, mcp_findings = _audit_mcp_configs(ai_cfg.get("extra_mcp_configs", []) or [])
    skills_scanned, skill_findings = _scan_skills_and_rules(extra_skill_paths)

    skill_dirs: list[tuple[str, Path]] = []
    seen_dirs: set[Path] = set()
    for sk in skills_scanned:
        p = Path(str(sk.get("path", "")))
        if p.name == "SKILL.md" and p.parent.is_dir():
            resolved = p.parent.resolve()
            if resolved not in seen_dirs:
                seen_dirs.add(resolved)
                skill_dirs.append((str(sk.get("name", resolved.name)), resolved))
    for ep in extra_skill_paths:
        if not ep:
            continue
        ep_path = Path(ep)
        if ep_path.is_dir() and (ep_path / "SKILL.md").is_file():
            resolved = ep_path.resolve()
            if resolved not in seen_dirs:
                seen_dirs.add(resolved)
                skill_dirs.append((resolved.name, resolved))

    ext_findings: list[Finding] = []
    skillspector_ran = False
    agent_scan_bin: str | None = None
    if ai_cfg.get("run_external_scanners", True):
        skillspector_ran, sp_findings = _run_skillspector(skill_dirs)
        agent_scan_bin, as_findings = _run_agent_scan(bool(ai_cfg.get("agent_scan_allow_mcp_servers", False)))
        ext_findings.extend(sp_findings)
        ext_findings.extend(as_findings)

    raw_findings = rt_findings + port_findings + mcp_findings + skill_findings + ext_findings
    findings: list[Finding] = []
    seen_ids: set[str] = set()
    for f in raw_findings:
        if f.id not in seen_ids:
            seen_ids.add(f.id)
            findings.append(f)

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)

    tools = ["local-ai-audit (CLI + MCP JSON + skill-scanner)"]
    if skillspector_ran:
        tools.append("skillspector")
    if agent_scan_bin:
        tools.append(agent_scan_bin)

    summary = (
        f"{len(runtimes)} runtime(s), {len(mcp_servers)} MCP server(s), "
        f"{len(skills_scanned)} skill(s) scanned, {len(exposed_ports)} exposed port(s)"
    )

    return CheckResult(
        name="ai",
        category="ai",
        status=status,
        summary=summary,
        tool_used=" + ".join(tools),
        available=True,
        findings=findings,
        metadata={
            "runtimes": runtimes,
            "mcp_servers": mcp_servers,
            "skills_scanned": skills_scanned,
            "exposed_ai_ports": exposed_ports,
            "external_scanners": {
                "skillspector": skillspector_ran,
                "snyk_agent_scan": bool(agent_scan_bin),
            },
        },
    )
