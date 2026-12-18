"""Application & repository security check (opt-in paths): SCA, Secrets, IaC/Docker, and on-demand --sast."""

from __future__ import annotations

import json
import os
import re
from collections import deque
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _safe_id(path_str: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", path_str).strip("_")[:48] or "repo"


def _rel_display_path(raw_file: str, project_root: Path) -> str:
    """Format an affected file path relative to project_root cleanly when possible."""
    txt = str(raw_file or "").strip()
    if not txt:
        return "?"
    try:
        return str(Path(txt).resolve().relative_to(project_root.resolve()))
    except (OSError, ValueError):
        return txt


_DOTENV_SAFE_NAMES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist", ".env.test"})
_DOTENV_SKIP_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache"}
)
_DOTENV_SECRET_KEY_RE = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH|DATABASE_URL|DSN|JWT|STRIPE|AWS_|OPENAI_|ANTHROPIC_|GEMINI_|DB_PASS)",
    re.IGNORECASE,
)
_DOTENV_PLACEHOLDERS = frozenset({"changeme", "example", "replace_me", "your_key_here", "xxx", "todo", "none", "null"})
_DOTENV_REMEDIATION = (
    "Avoid plaintext .env files on disk: encrypt values with SOPS + age (`sops exec-env .env.enc \"<cmd>\"`) "
    "or dotenvx (`dotenvx encrypt && dotenvx run -- <cmd>`), inject secrets from OS Keychain / Windows DPAPI / "
    "systemd-creds / `op run`, or mount Docker Compose `secrets:` (/run/secrets). Ensure .env* is in .gitignore and `chmod 600`."
)


def _classify_dotenv_content(text: str) -> tuple[bool, int]:
    """Inspect .env lines safely without storing or returning any secret value.

    Returns (is_encrypted, secret_key_count).
    """
    if "$ANSIBLE_VAULT;" in text or "ENC[AES256_GCM," in text or "sops_version=" in text:
        return True, 0
    if "DOTENV_PUBLIC_KEY" in text and "encrypted:" in text:
        return True, 0

    secret_keys = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, val = line.split("=", 1)
        key = key.strip()
        val_clean = val.strip().strip("\"'").strip()
        if not val_clean or val_clean.lower() in _DOTENV_PLACEHOLDERS:
            continue
        if val_clean.startswith(("your_", "<", "${")):
            continue
        if _DOTENV_SECRET_KEY_RE.search(key):
            secret_keys += 1
    return False, secret_keys


def _audit_dotenv_files(path: Path, safe_p: str, max_depth: int = 3, max_files: int = 400) -> list[Finding]:
    """Scan a project directory natively for plaintext, loose-permission, or git-tracked .env files."""
    dotenv_files: list[Path] = []
    examined = 0
    queue: deque[tuple[Path, int]] = deque([(path, 0)])

    while queue and examined < max_files:
        cur_dir, depth = queue.popleft()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue

        for entry in entries:
            if examined >= max_files:
                break
            examined += 1
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if depth < max_depth and entry.name not in _DOTENV_SKIP_DIRS:
                        queue.append((Path(entry.path), depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue

            name_low = entry.name.lower()
            if (name_low == ".env" or name_low.startswith(".env.")) and name_low not in _DOTENV_SAFE_NAMES:
                dotenv_files.append(Path(entry.path))

    if not dotenv_files:
        return []

    has_git = (path / ".git").exists() and bool(which("git"))
    git_tracked: list[str] = []
    loose_perms: list[str] = []
    plaintext_items: list[str] = []

    for fpath in dotenv_files[:25]:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            continue
        is_enc, secret_cnt = _classify_dotenv_content(text)
        if is_enc or secret_cnt == 0:
            continue

        rel = _rel_display_path(str(fpath), path)
        plaintext_items.append(f"{rel} ({secret_cnt} secret key(s))")

        if os.name != "nt":
            try:
                mode = os.stat(fpath).st_mode
                if (mode & 0o077) != 0:
                    loose_perms.append(f"{rel} (mode {oct(mode & 0o777)[-3:]})")
            except OSError:
                pass

        if has_git:
            gres = run_cmd(["git", "-C", str(path), "ls-files", "--error-unmatch", rel], timeout=5)
            if gres.returncode == 0:
                git_tracked.append(rel)

    findings: list[Finding] = []
    if git_tracked:
        findings.append(
            Finding(
                id=f"appsec:dotenv:git-tracked:{safe_p}",
                category="appsec",
                severity=Severity.CRITICAL,
                title=f"Secrets ({path.name}): {len(git_tracked)} plaintext .env file(s) tracked in Git",
                detail=f"Project: {path}\nTracked files: {', '.join(git_tracked[:6])}",
                remediation="Remove tracked .env files from Git (`git rm --cached`), rotate exposed secrets, add `.env*` to .gitignore. " + _DOTENV_REMEDIATION,
                source="dotenv-audit",
            )
        )
    if plaintext_items:
        sev = Severity.HIGH if loose_perms else Severity.MEDIUM
        detail_lines = [f"Project: {path}", f"Plaintext .env: {', '.join(plaintext_items[:6])}"]
        if loose_perms:
            detail_lines.append(f"Loose POSIX permissions (>0600): {', '.join(loose_perms[:6])}")
        findings.append(
            Finding(
                id=f"appsec:dotenv:plaintext:{safe_p}",
                category="appsec",
                severity=sev,
                title=f"Secrets ({path.name}): {len(plaintext_items)} unencrypted .env file(s) on disk",
                detail="\n".join(detail_lines),
                remediation=_DOTENV_REMEDIATION,
                source="dotenv-audit",
            )
        )
    return findings


_REPO_SENSITIVE_ALWAYS = frozenset({"terraform.tfstate", "terraform.tfstate.backup", "dump.rdb", "config.bak"})
_REPO_SENSITIVE_IF_TRACKED = frozenset({"wp-config.php", "laravel.log"})
_GIT_URL_CREDS_RE = re.compile(r"^\s*url\s*=\s*https?://[^/\s@]+:[^/\s@]+@([^\s/]+)", re.IGNORECASE)


def _audit_repo_sensitive_files(path: Path, safe_p: str, max_depth: int = 3, max_files: int = 400) -> list[Finding]:
    """Audit .git/config embedded credentials and sensitive infra/DB/LLM files in a project dir."""
    findings: list[Finding] = []
    has_git = (path / ".git").exists() and bool(which("git"))

    # 1. .git/config embedded URL token/password (log host only, never user/token!)
    git_cfg = path / ".git" / "config"
    try:
        git_cfg_ok = git_cfg.is_file()
    except OSError:
        git_cfg_ok = False
    if git_cfg_ok:
        try:
            cfg_txt = git_cfg.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            cfg_txt = ""
        embedded_hosts: list[str] = []
        for ln in cfg_txt.splitlines():
            m = _GIT_URL_CREDS_RE.match(ln)
            if m:
                host = m.group(1).strip()
                if host and host not in embedded_hosts:
                    embedded_hosts.append(host)
        if embedded_hosts:
            findings.append(
                Finding(
                    id=f"appsec:git-config-creds:{safe_p}",
                    category="appsec",
                    severity=Severity.HIGH,
                    title=f"Secrets ({path.name}): .git/config embeds plaintext remote URL credentials",
                    detail=f"Project: {path}\nRemote host(s) with embedded credentials: {', '.join(embedded_hosts[:5])}",
                    remediation="Remove user:token@ from .git/config remote URLs, rotate the token, and authenticate via SSH keys or a Git credential helper.",
                    source="git-config-audit",
                )
            )

    # 2. Walk project for terraform.tfstate, dump.rdb, config.bak, litellm_config.yaml, tracked wp-config/laravel.log
    flagged: list[str] = []
    tracked_flagged: list[str] = []
    examined = 0
    queue: deque[tuple[Path, int]] = deque([(path, 0)])

    while queue and examined < max_files:
        cur_dir, depth = queue.popleft()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            if examined >= max_files:
                break
            examined += 1
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if depth < max_depth and entry.name not in _DOTENV_SKIP_DIRS:
                        queue.append((Path(entry.path), depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue

            name_low = entry.name.lower()
            fpath = Path(entry.path)
            rel = _rel_display_path(str(fpath), path)

            include = False
            if name_low in _REPO_SENSITIVE_ALWAYS or name_low.endswith((".tfstate", ".rdb")):
                include = True
            elif name_low == "litellm_config.yaml":
                try:
                    ltxt = fpath.read_text(encoding="utf-8", errors="replace")[:65536]
                except OSError:
                    ltxt = ""
                for ln in ltxt.splitlines():
                    lm = re.match(r"^\s*api_key\s*:\s*(.+)$", ln)
                    if lm:
                        val = lm.group(1).strip().strip("\"'")
                        if val and not val.startswith(("os.environ/", "os.getenv", "${")):
                            include = True
                            break
            elif name_low in _REPO_SENSITIVE_IF_TRACKED and has_git:
                gres = run_cmd(["git", "-C", str(path), "ls-files", "--error-unmatch", rel], timeout=5)
                if gres.returncode == 0:
                    include = True
                    tracked_flagged.append(rel)

            if include:
                if has_git and rel not in tracked_flagged:
                    gres = run_cmd(["git", "-C", str(path), "ls-files", "--error-unmatch", rel], timeout=5)
                    if gres.returncode == 0:
                        tracked_flagged.append(rel)
                if len(flagged) < 15:
                    flagged.append(rel)

    if flagged:
        sev = Severity.HIGH if tracked_flagged else Severity.MEDIUM
        detail_lines = [f"Project: {path}", f"Sensitive files: {', '.join(flagged[:8])}"]
        if tracked_flagged:
            detail_lines.append(f"Tracked in Git: {', '.join(tracked_flagged[:6])}")
        findings.append(
            Finding(
                id=f"appsec:sensitive-files:{safe_p}",
                category="appsec",
                severity=sev,
                title=f"Secrets ({path.name}): {len(flagged)} sensitive infra/DB/config file(s) exposed",
                detail="\n".join(detail_lines),
                remediation=(
                    "Move terraform.tfstate to an encrypted remote backend, keep DB dumps/backups (dump.rdb, *.bak) "
                    "and debug logs outside repos/.gitignore, and reference LiteLLM keys via `os.environ/KEY`."
                ),
                source="repo-sensitive-audit",
            )
        )

    return findings


def _run_sca(path: Path, safe_p: str) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    if which("osv-scanner"):
        res = run_cmd(["osv-scanner", "--format", "json", "-r", str(path)], timeout=60)
        if res.stdout.strip():
            try:
                data = json.loads(res.stdout)
                results = data.get("results", []) if isinstance(data, dict) else []
                vuln_items: list[str] = []
                total_vulns = 0
                for r in results:
                    src_info = r.get("source") if isinstance(r.get("source"), dict) else {}
                    src_file = _rel_display_path(str(src_info.get("path") or ""), path)
                    for pkg in r.get("packages", []):
                        pkg_info = pkg.get("package") if isinstance(pkg.get("package"), dict) else {}
                        pkg_name = str(pkg_info.get("name") or "").strip()
                        for v in pkg.get("vulnerabilities", []):
                            total_vulns += 1
                            vid = str(v.get("id", "?"))
                            pkg_tag = f" {pkg_name}" if pkg_name else ""
                            vuln_items.append(f"{src_file} ({vid}{pkg_tag})")
                if total_vulns:
                    findings.append(
                        Finding(
                            id=f"appsec:sca:{safe_p}",
                            category="appsec",
                            severity=Severity.HIGH,
                            title=f"SCA ({path.name}): {total_vulns} vulnerable dependency issue(s)",
                            detail=f"Project: {path}\nAffected: {', '.join(vuln_items[:6])}",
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
                entries: list[tuple[dict, str]] = []
                for r in (data.get("Results", []) if isinstance(data, dict) else []):
                    tgt = str(r.get("Target") or "?")
                    for v in (r.get("Vulnerabilities") or []):
                        entries.append((v, tgt))
                if entries:
                    sev = Severity.CRITICAL if any(v.get("Severity") == "CRITICAL" for v, _ in entries) else Severity.HIGH
                    preview = ", ".join(
                        f"{tgt}: {v.get('VulnerabilityID')} ({v.get('PkgName')} -> {v.get('FixedVersion', '?')})"
                        for v, tgt in entries[:5]
                    )
                    findings.append(
                        Finding(
                            id=f"appsec:sca:{safe_p}",
                            category="appsec",
                            severity=sev,
                            title=f"SCA ({path.name}): {len(entries)} fixable HIGH/CRITICAL dependency CVE(s)",
                            detail=f"Project: {path}\nAffected: {preview}",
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
                locs: list[str] = []
                for x in leaks[:6]:
                    fpath = _rel_display_path(str(x.get("File") or "?"), path)
                    line = x.get("StartLine")
                    rule_id = str(x.get("RuleID", "?"))
                    loc = f"{fpath}:{line}" if line else fpath
                    locs.append(f"{loc} ({rule_id})")
                findings.append(
                    Finding(
                        id=f"appsec:secrets:{safe_p}",
                        category="appsec",
                        severity=Severity.CRITICAL,
                        title=f"Secrets ({path.name}): {len(leaks)} potential secret leak(s) detected",
                        detail=f"Project: {path}\nLocations: {', '.join(locs)}",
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
                misconfs: list[tuple[dict, str]] = []
                for r in (data.get("Results", []) if isinstance(data, dict) else []):
                    tgt = str(r.get("Target") or "?")
                    for m in (r.get("Misconfigurations") or []):
                        misconfs.append((m, tgt))
                if misconfs:
                    preview = ", ".join(
                        f"{tgt} ({m.get('ID', m.get('Title', '?'))})"
                        for m, tgt in misconfs[:5]
                    )
                    findings.append(
                        Finding(
                            id=f"appsec:iac:{safe_p}",
                            category="appsec",
                            severity=Severity.HIGH,
                            title=f"IaC ({path.name}): {len(misconfs)} HIGH/CRITICAL misconfiguration(s)",
                            detail=f"Project: {path}\nLocations: {preview}",
                            remediation="Fix Dockerfile/Compose security settings flagged by trivy config.",
                            source="trivy config",
                        )
                    )
            except json.JSONDecodeError:
                pass

    if which("hadolint"):
        used.append("hadolint")
        dockerfiles = sorted({p for p in path.glob("Dockerfile*") if p.is_file()})
        total_issues = 0
        hadolint_locs: list[str] = []
        for df in dockerfiles:
            hres = run_cmd(["hadolint", "--format", "json", str(df)], timeout=20)
            if hres.stdout.strip():
                try:
                    items = json.loads(hres.stdout)
                    if isinstance(items, list):
                        total_issues += len(items)
                        for it in items:
                            if len(hadolint_locs) < 6 and isinstance(it, dict):
                                fname = _rel_display_path(str(it.get("file") or df.name), path)
                                line = it.get("line")
                                code = str(it.get("code") or "?")
                                loc = f"{fname}:{line}" if line else fname
                                hadolint_locs.append(f"{loc} ({code})")
                except json.JSONDecodeError:
                    pass
        if total_issues > 0:
            loc_txt = f"Locations: {', '.join(hadolint_locs)}" if hadolint_locs else "Run hadolint Dockerfile to inspect rule details."
            findings.append(
                Finding(
                    id=f"appsec:hadolint:{safe_p}",
                    category="appsec",
                    severity=Severity.MEDIUM,
                    title=f"Hadolint ({path.name}): {total_issues} Dockerfile issue(s)",
                    detail=f"Project: {path}\n{loc_txt}",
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
                locs: list[str] = []
                for r in results[:5]:
                    fpath = _rel_display_path(str(r.get("path") or "?"), path)
                    line = (r.get("start") or {}).get("line") if isinstance(r.get("start"), dict) else None
                    cid = str(r.get("check_id", "?"))
                    loc = f"{fpath}:{line}" if line else fpath
                    locs.append(f"{loc} ({cid})")
                findings.append(
                    Finding(
                        id=f"appsec:sast:{safe_p}",
                        category="appsec",
                        severity=sev,
                        title=f"SAST ({path.name}): {len(results)} Semgrep finding(s)",
                        detail=f"Project: {path}\nLocations: {', '.join(locs)}",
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
        "secrets": "gitleaks + native dotenv-audit" if which("gitleaks") else "native dotenv-audit (gitleaks missing)",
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
            findings=[
                Finding(
                    id="appsec:unconfigured",
                    category="appsec",
                    severity=Severity.INFO,
                    title="No project paths configured for AppSec / npm SCA scanning",
                    detail=(
                        "appsec.paths is empty in config.json, so local repository npm/lockfile SCA (osv-scanner / trivy fs), "
                        "Gitleaks/.env secret checks, and Dockerfile audits are skipped."
                    ),
                    remediation='Add repository folders to "appsec": {"paths": ["C:\\\\path\\\\to\\\\repo"]} in config.json to scan npm and app dependencies.',
                    source="appsec",
                )
            ],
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
            dotenv_findings = _audit_dotenv_files(p, sp)
            if dotenv_findings:
                tools_used.add("dotenv-audit")
                for df_item in dotenv_findings:
                    findings_by_id[df_item.id] = df_item
            repo_sens_findings = _audit_repo_sensitive_files(p, sp)
            if repo_sens_findings:
                tools_used.add("repo-sensitive-audit")
                for rs_item in repo_sens_findings:
                    findings_by_id[rs_item.id] = rs_item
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
            "audited_paths": [str(p) for p in valid_paths],
            "sast_enabled": enable_sast,
            "tools_status": tools_status,
        },
    )
