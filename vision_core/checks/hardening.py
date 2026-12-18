"""Local OS hardening check (zero network): permissions/sysctl/Lynis on Linux, UAC/RDP/SMBv1/LSA on Windows."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import deque
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import prefetch_cmds, run_cmd, which

_TAINT_FLAGS: dict[int, str] = {
    0: "P (proprietary module loaded)",
    1: "F (module force-loaded)",
    2: "S (out-of-spec CPU)",
    3: "R (module force-unloaded)",
    4: "M (machine check exception)",
    5: "B (bad page referenced)",
    6: "U (userspace-requested taint)",
    7: "D (kernel OOPS/BUG occurred)",
    8: "A (ACPI table overridden)",
    9: "W (kernel warning occurred)",
    10: "C (staging driver loaded)",
    11: "I (firmware bug workaround)",
    12: "O (out-of-tree module loaded)",
    13: "E (unsigned module loaded)",
    14: "L (soft lockup occurred)",
    15: "K (kernel live-patched)",
    16: "X (auxiliary taint)",
    17: "T (struct randomization)",
    18: "N (in-kernel test run)",
}


def _short_hash(items: list[str]) -> str:
    payload = "\n".join(sorted(items)).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:8]


def _parse_bcdedit_output(stdout: str) -> dict[str, bool]:
    """Parse testsigning, nointegritychecks, and debug flags from bcdedit /enum {current}."""
    parsed: dict[str, bool] = {}
    for line in stdout.splitlines():
        m = re.match(r"^\s*(testsigning|nointegritychecks|debug)\s+(\S+)\s*$", line, re.IGNORECASE)
        if not m:
            continue
        key = m.group(1).lower()
        val = m.group(2).strip().lower()
        if val in {"yes", "true", "on", "1", "oui"}:
            parsed[key] = True
        elif val in {"no", "false", "off", "0", "non"}:
            parsed[key] = False
    return parsed


def _parse_dsregcmd_output(stdout: str) -> dict[str, str | bool]:
    """Parse device join state and MDMUrl from dsregcmd /status output."""
    canon_map = {
        "azureadjoined": "AzureAdJoined",
        "enterprisejoined": "EnterpriseJoined",
        "domainjoined": "DomainJoined",
        "workplacejoined": "WorkplaceJoined",
        "mdmurl": "MDMUrl",
    }
    parsed: dict[str, str | bool] = {}
    for line in stdout.splitlines():
        m = re.match(
            r"^\s*(AzureAdJoined|EnterpriseJoined|DomainJoined|WorkplaceJoined|MDMUrl)\s*:\s*(.*?)\s*$",
            line,
            re.IGNORECASE,
        )
        if not m:
            continue
        canon = canon_map[m.group(1).lower()]
        val = m.group(2).strip()
        if canon == "MDMUrl":
            if val and val.lower() not in {"none", "n/a", "(none)"}:
                parsed[canon] = val
        else:
            vlow = val.lower()
            if vlow in {"yes", "true", "oui"}:
                parsed[canon] = True
            elif vlow in {"no", "false", "non"}:
                parsed[canon] = False
    return parsed


def _parse_net_accounts(stdout: str) -> dict[str, int | str | None]:
    """Parse min_password_len and lockout_threshold from English or French net accounts output."""
    parsed: dict[str, int | str | None] = {}
    for line in stdout.splitlines():
        m = re.match(r"^\s*([^:]+?)\s*:\s*(.*?)\s*$", line)
        if not m:
            continue
        label = m.group(1).strip().lower()
        raw_val = m.group(2).strip()
        if "minimum password length" in label or "longueur minimale du mot de passe" in label:
            key = "min_password_len"
        elif "lockout threshold" in label or "seuil de verrouillage" in label:
            key = "lockout_threshold"
        else:
            continue

        vlow = raw_val.lower()
        if vlow in {"none", "never", "jamais", "aucun", "aucune", ""}:
            parsed[key] = None
        elif raw_val.isdigit():
            parsed[key] = int(raw_val)
        else:
            parsed[key] = raw_val
    return parsed


def _parse_linux_lockdown(text: str) -> str:
    """Parse the active bracketed mode from /sys/kernel/security/lockdown."""
    m = re.search(r"\[([a-zA-Z0-9_-]+)\]", text)
    if m:
        return m.group(1).lower()
    stripped = text.strip().lower()
    if stripped in {"none", "integrity", "confidentiality"}:
        return stripped
    return "unknown"


def _decode_kernel_taint(taint_val: int) -> list[str]:
    """Decode Linux /proc/sys/kernel/tainted bitmask into human-readable labels."""
    if taint_val <= 0:
        return []
    labels: list[str] = []
    bit = 0
    remaining = taint_val
    while remaining > 0:
        if remaining & 1:
            labels.append(_TAINT_FLAGS.get(bit, f"bit{bit} (unknown taint)"))
        remaining >>= 1
        bit += 1
    return labels


def _parse_hardeningkitty_output(stdout: str) -> dict[str, int]:
    """Parse HardeningKitty stdout or CSV/tabular output into severity counts."""
    counts = {"passed": 0, "low": 0, "medium": 0, "high": 0}
    if not stdout or not stdout.strip():
        return {**counts, "total": 0}

    lines = [ln for ln in stdout.splitlines() if ln.strip()]

    # 1. Try CSV / delimited table with a "Result" column header
    for delim in (",", ";", "\t", "|"):
        header_idx: int | None = None
        result_col: int | None = None
        for idx, ln in enumerate(lines):
            if delim not in ln:
                continue
            try:
                row = next(csv.reader([ln], delimiter=delim))
            except csv.Error:
                continue
            cols = [c.strip().lower() for c in row]
            if "result" in cols:
                header_idx = idx
                result_col = cols.index("result")
                break
        if header_idx is not None and result_col is not None:
            csv_counts = {"passed": 0, "low": 0, "medium": 0, "high": 0}
            for row in csv.reader(lines[header_idx + 1 :], delimiter=delim):
                if not row or len(row) <= result_col:
                    continue
                val = row[result_col].strip().lower()
                if val in csv_counts:
                    csv_counts[val] += 1
            if sum(csv_counts.values()) > 0:
                return {**csv_counts, "total": sum(csv_counts.values())}

    # 2. Try explicit text summary counts (e.g. "Passed: 120, Low: 10" or "120 Passed")
    text_counts = {"passed": 0, "low": 0, "medium": 0, "high": 0}
    matched_text = False
    for ln in lines:
        for m in re.finditer(r"\b(passed|low|medium|high)\s*[:=]\s*(\d+)\b", ln, re.IGNORECASE):
            text_counts[m.group(1).lower()] = int(m.group(2))
            matched_text = True
        for m in re.finditer(r"(?<![.\d])(\d+)\s+(passed|low|medium|high)\b", ln, re.IGNORECASE):
            text_counts[m.group(2).lower()] = int(m.group(1))
            matched_text = True
    if matched_text:
        return {**text_counts, "total": sum(text_counts.values())}

    # 3. Fallback: per-finding lines like "Result: High" or trailing severity column
    for ln in lines:
        m = re.search(r"\bresult\s*[:=]\s*(passed|low|medium|high)\b", ln, re.IGNORECASE)
        if m:
            counts[m.group(1).lower()] += 1
            continue
        parts = [p.strip().lower() for p in re.split(r"\s{2,}|\|", ln) if p.strip()]
        for tok in reversed(parts):
            if tok in counts:
                counts[tok] += 1
                break

    return {**counts, "total": sum(counts.values())}


def _parse_openscap_output(stdout: str) -> dict[str, int | list[str]]:
    """Parse oscap xccdf eval stdout lines into pass/fail counts and failed rule titles."""
    passed = 0
    failed = 0
    failed_rules: list[str] = []
    current_title: str | None = None
    current_rule: str | None = None

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        m_title = re.match(r"^Title(?:\s*:\s*|\s+)(.+)$", stripped, re.IGNORECASE)
        if m_title:
            current_title = m_title.group(1).strip()
            current_rule = None
            continue
        m_rule = re.match(r"^Rule(?:\s*:\s*|\s+)(.+)$", stripped, re.IGNORECASE)
        if m_rule:
            current_rule = m_rule.group(1).strip()
            continue
        m_res = re.match(r"^Result(?:\s*:\s*|\s+)([A-Za-z_]+)\b", stripped, re.IGNORECASE)
        if m_res:
            res_val = m_res.group(1).strip().lower()
            if res_val == "pass":
                passed += 1
            elif res_val == "fail":
                failed += 1
                if len(failed_rules) < 10:
                    failed_rules.append(current_title or current_rule or "unknown rule")
            current_title = None
            current_rule = None

    return {"pass": passed, "fail": failed, "failed_rules": failed_rules}


def _parse_pingcastle_summary(stdout: str, report_dir: str | None = None) -> dict[str, int | None]:
    """Parse PingCastle stdout or generated XML/text report files for domain risk scores."""
    summary: dict[str, int | None] = {
        "global_score": None,
        "stale_objects": None,
        "privileged_accounts": None,
        "trusts": None,
    }

    def _scan_text(text: str) -> None:
        if not text:
            return
        patterns = {
            "global_score": [
                r"<(?:GlobalScore|RiskScore)>\s*(\d+)\s*</(?:GlobalScore|RiskScore)>",
                r"(?:global\s*score|risk\s*score)\s*[:=]\s*(\d+)",
            ],
            "stale_objects": [
                r"<(?:StaleObjectsScore|StaleObjectScore|StaleObjects)>\s*(\d+)\s*</(?:StaleObjectsScore|StaleObjectScore|StaleObjects)>",
                r"stale\s*objects?(?:\s*score)?\s*[:=]\s*(\d+)",
            ],
            "privileged_accounts": [
                r"<(?:PrivilegedAccountsScore|PrivilegedGroupScore|PrivilegiedGroupScore|PrivilegedAccounts)>\s*(\d+)\s*</(?:PrivilegedAccountsScore|PrivilegedGroupScore|PrivilegiedGroupScore|PrivilegedAccounts)>",
                r"privileged\s*(?:accounts?|groups?)(?:\s*score)?\s*[:=]\s*(\d+)",
            ],
            "trusts": [
                r"<(?:TrustsScore|TrustScore|Trusts)>\s*(\d+)\s*</(?:TrustsScore|TrustScore|Trusts)>",
                r"trusts?(?:\s*score)?\s*[:=]\s*(\d+)",
            ],
        }
        for field, pats in patterns.items():
            if summary[field] is not None:
                continue
            for pat in pats:
                m = re.search(pat, text, re.IGNORECASE)
                if m:
                    summary[field] = int(m.group(1))
                    break

    def _scan_xml(xml_text: str) -> None:
        if not xml_text or "<" not in xml_text:
            return
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return
        tag_map = {
            "globalscore": "global_score",
            "riskscore": "global_score",
            "staleobjectsscore": "stale_objects",
            "staleobjectscore": "stale_objects",
            "staleobjects": "stale_objects",
            "privilegedaccountsscore": "privileged_accounts",
            "privilegedgroupscore": "privileged_accounts",
            "privilegiedgroupscore": "privileged_accounts",
            "privilegedaccounts": "privileged_accounts",
            "trustsscore": "trusts",
            "trustscore": "trusts",
            "trusts": "trusts",
        }
        for elem in root.iter():
            tag = elem.tag.split("}")[-1].lower()
            field = tag_map.get(tag)
            if field and summary[field] is None and elem.text and elem.text.strip().isdigit():
                summary[field] = int(elem.text.strip())

    _scan_xml(stdout)
    _scan_text(stdout)

    if report_dir:
        rdir = Path(report_dir)
        if rdir.is_dir():
            for xml_path in sorted(rdir.glob("*.xml")):
                try:
                    xml_txt = xml_path.read_text(encoding="utf-8", errors="replace")
                    _scan_xml(xml_txt)
                    _scan_text(xml_txt)
                except OSError:
                    continue
            for txt_path in sorted(rdir.glob("*.txt")):
                try:
                    _scan_text(txt_path.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    continue

    return summary


_GTFOBINS_PRIVESC: frozenset[str] = frozenset(
    {
        "python",
        "python3",
        "perl",
        "ruby",
        "php",
        "vim",
        "vi",
        "nano",
        "less",
        "more",
        "find",
        "awk",
        "gawk",
        "nawk",
        "tar",
        "zip",
        "unzip",
        "env",
        "bash",
        "sh",
        "dash",
        "zsh",
        "cp",
        "mv",
        "chmod",
        "chown",
        "nmap",
        "nc",
        "ncat",
        "socat",
        "curl",
        "wget",
        "gdb",
        "strace",
        "ltrace",
        "tcpdump",
        "docker",
        "node",
        "lua",
        "ed",
        "tee",
        "dd",
        "base64",
        "xxd",
        "rsync",
        "git",
        "ssh",
    }
)


def _is_gtfobins_name(name: str) -> bool:
    low = name.lower()
    return low in _GTFOBINS_PRIVESC or bool(re.match(r"^python3(?:\.\d+)+$", low))


def _evaluate_win_debloat(reg_state: dict) -> dict:
    """Evaluate Windows telemetry, DiagTrack, Advertising ID, and Consumer Features posture."""
    allow_telemetry = reg_state.get("allow_telemetry")
    diagtrack_start = reg_state.get("diagtrack_start")
    advertising_id = reg_state.get("advertising_id")
    disable_consumer_features = reg_state.get("disable_consumer_features")

    active_items: list[str] = []
    if allow_telemetry is None or allow_telemetry > 0:
        active_items.append(f"Windows Telemetry allowed (AllowTelemetry={allow_telemetry})")
    if diagtrack_start is not None and diagtrack_start != 4:
        active_items.append(f"DiagTrack telemetry service active (Start={diagtrack_start})")
    if advertising_id == 1:
        active_items.append("Advertising ID enabled (Enabled=1)")
    if disable_consumer_features != 1:
        active_items.append(
            f"Windows Consumer Features enabled (DisableWindowsConsumerFeatures={disable_consumer_features})"
        )

    active_count = len(active_items)
    return {
        "active_items": active_items,
        "active_count": active_count,
        "needs_debloat": active_count >= 2,
    }


def _parse_linux_mac_status(
    selinux_enforce: str,
    getenforce_out: str,
    apparmor_enabled: str,
    aa_status_out: str,
) -> dict:
    """Determine Linux Mandatory Access Control (SELinux/AppArmor) status."""
    se_val = (selinux_enforce or "").strip()
    ge_low = (getenforce_out or "").lower()
    aa_en = (apparmor_enabled or "").strip().upper()
    aa_low = (aa_status_out or "").lower()

    if se_val == "1" or "enforcing" in ge_low:
        return {"engine": "SELinux", "mode": "Enforcing", "enforcing": True}
    if se_val == "0" or "permissive" in ge_low:
        return {"engine": "SELinux", "mode": "Permissive", "enforcing": False}

    if aa_en == "Y" or "profiles are loaded" in aa_low:
        m_enf = re.search(r"(\d+)\s+profiles?\s+are\s+in\s+enforce\s+mode", aa_low)
        if m_enf:
            enforcing = int(m_enf.group(1)) > 0
            return {
                "engine": "AppArmor",
                "mode": "Enforcing" if enforcing else "Permissive",
                "enforcing": enforcing,
            }
        m_loaded = re.search(r"(\d+)\s+profiles?\s+are\s+loaded", aa_low)
        if m_loaded and int(m_loaded.group(1)) == 0:
            return {"engine": "AppArmor", "mode": "Permissive", "enforcing": False}
        if "complain" in aa_low and "enforce" not in aa_low:
            return {"engine": "AppArmor", "mode": "Permissive", "enforcing": False}
        return {"engine": "AppArmor", "mode": "Enabled", "enforcing": True}

    return {"engine": "None", "mode": "Disabled", "enforcing": False}


_CONFINED_SERVICE_CANDIDATES = frozenset(
    {
        "nginx",
        "apache2",
        "httpd",
        "sshd",
        "postgres",
        "mysqld",
        "mariadbd",
        "redis-server",
        "mongod",
        "caddy",
        "haproxy",
        "smbd",
        "named",
        "dovecot",
        "postfix",
        "vsftpd",
        "dockerd",
        "containerd",
    }
)
_RISKY_SELINUX_BOOLEANS = frozenset(
    {
        "httpd_execmem",
        "allow_execstack",
        "selinuxuser_execmod",
        "domain_can_mmap_files",
        "httpd_can_network_connect_db",
    }
)


def _parse_apparmor_coverage(aa_status_out: str, proc_confinement: list[tuple[str, str]]) -> dict:
    """Parse aa-status profile mode counts and /proc/<pid>/attr/current daemon confinement."""
    aa_low = (aa_status_out or "").lower()
    m_loaded = re.search(r"(\d+)\s+profiles?\s+are\s+loaded", aa_low)
    m_enf = re.search(r"(\d+)\s+profiles?\s+are\s+in\s+enforce\s+mode", aa_low)
    m_comp = re.search(r"(\d+)\s+profiles?\s+are\s+in\s+complain\s+mode", aa_low)
    m_unconf_prof = re.search(
        r"(\d+)\s+processes?\s+are\s+unconfined\s+but\s+have\s+a\s+profile\s+defined",
        aa_low,
    )

    confined: set[str] = set()
    unconfined: set[str] = set()
    for comm, attr_cur in proc_confinement:
        svc = (comm or "").strip().lower()
        if svc not in _CONFINED_SERVICE_CANDIDATES:
            continue
        label = (attr_cur or "").strip().lower()
        if not label:
            continue
        if label == "unconfined":
            unconfined.add(svc)
        else:
            confined.add(svc)

    return {
        "engine": "AppArmor",
        "profiles_loaded": int(m_loaded.group(1)) if m_loaded else 0,
        "profiles_enforce": int(m_enf.group(1)) if m_enf else 0,
        "profiles_complain": int(m_comp.group(1)) if m_comp else 0,
        "unconfined_with_profile": int(m_unconf_prof.group(1)) if m_unconf_prof else 0,
        "confined_services": sorted(confined),
        "unconfined_services": sorted(unconfined - confined),
    }


def _parse_selinux_coverage(ps_ez_out: str, permissive_out: str, sebool_out: str) -> dict:
    """Parse SELinux ps -eZ daemon contexts, permissive domains, and risky booleans."""
    unconfined: set[str] = set()
    for raw_line in (ps_ez_out or "").splitlines():
        parts = raw_line.strip().split()
        if len(parts) < 5 or parts[0].upper() == "LABEL":
            continue
        label = parts[0].lower()
        comm = Path(parts[-1]).name.lower()
        if comm in _CONFINED_SERVICE_CANDIDATES and ("unconfined_service_t" in label or "unconfined_t" in label):
            unconfined.add(comm)

    permissive_domains: list[str] = []
    for raw_line in (permissive_out or "").splitlines():
        line = raw_line.strip()
        low = line.lower()
        if not line or low.startswith(("built-in", "customized", "selinux", "no ")):
            continue
        tok = line.split()[0]
        if tok.endswith("_t") or tok.endswith("_u"):
            permissive_domains.append(tok)

    risky_booleans: list[str] = []
    for raw_line in (sebool_out or "").splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*-->\s*on\b", raw_line.strip(), re.IGNORECASE)
        if m and m.group(1).lower() in _RISKY_SELINUX_BOOLEANS:
            risky_booleans.append(m.group(1))

    return {
        "engine": "SELinux",
        "unconfined_services": sorted(unconfined),
        "permissive_domains": sorted(set(permissive_domains)),
        "risky_booleans": sorted(set(risky_booleans)),
    }


def _find_gtfobins_suid(suid_paths: list[str]) -> list[str]:
    """Filter SUID/SGID binary paths matching known GTFOBins privilege-escalation binaries."""
    matches: set[str] = set()
    for raw_path in suid_paths:
        p_str = (raw_path or "").strip()
        if not p_str:
            continue
        name = Path(p_str).name.lower()
        if _is_gtfobins_name(name):
            matches.add(p_str)
    return sorted(matches)[:15]


def _parse_sudoers_nopasswd(sudoers_text: str) -> list[str]:
    """Extract dangerous NOPASSWD sudoers rules granting ALL or GTFOBins binaries."""
    flagged: list[str] = []
    for raw_line in sudoers_text.splitlines():
        clean = raw_line.split("#", 1)[0].strip()
        if not clean:
            continue
        m = re.search(r"\bNOPASSWD\s*:(.*)$", clean)
        if not m:
            continue
        rhs = m.group(1).strip()
        if not rhs:
            continue
        is_dangerous = False
        for cmd_part in rhs.split(","):
            tokens = cmd_part.strip().split()
            if not tokens:
                continue
            idx = 0
            while idx < len(tokens) and (
                tokens[idx].endswith(":") or (tokens[idx].startswith("sha") and ":" in tokens[idx])
            ):
                idx += 1
            if idx >= len(tokens):
                continue
            cmd_token = tokens[idx].strip()
            if cmd_token == "ALL" or _is_gtfobins_name(Path(cmd_token).name):
                is_dangerous = True
                break
        if is_dangerous:
            flagged.append(" ".join(clean.split())[:120])
            if len(flagged) >= 10:
                break
    return flagged


def _normalize_wdac_status(ci_status: object, umci_status: object = None) -> dict[str, str | None]:
    """Normalize Win32_DeviceGuard WDAC enforcement status codes into labels."""
    code_map = {0: "Off", 1: "Audit", 2: "Enforced"}

    def _map_code(val: object) -> str | None:
        if val is None or isinstance(val, bool):
            return None
        if isinstance(val, (int, float)):
            return code_map.get(int(val))
        if isinstance(val, str):
            s = val.strip()
            if s.isdigit():
                return code_map.get(int(s))
            low = s.lower()
            for label in code_map.values():
                if low == label.lower():
                    return label
        return None

    return {
        "kernel": _map_code(ci_status),
        "usermode": _map_code(umci_status),
    }


def _normalize_cfa_status(cfa_value: object) -> str | None:
    """Normalize Defender EnableControlledFolderAccess code into a readable label."""
    code_map = {0: "Disabled", 1: "Enabled", 2: "Audit"}
    if cfa_value is None or isinstance(cfa_value, bool):
        return None
    if isinstance(cfa_value, (int, float)):
        return code_map.get(int(cfa_value))
    if isinstance(cfa_value, str):
        s = cfa_value.strip()
        if s.isdigit():
            return code_map.get(int(s))
        low = s.lower()
        for label in code_map.values():
            if low == label.lower():
                return label
    return None


_CRITICAL_ASR_RULES: dict[str, str] = {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block LSASS credential stealing",
    "d1e49aac-8f56-4280-b9ba-993a6d77406c": "Block PsExec/WMI process creations",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Block Office child processes",
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Block obfuscated scripts",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email/webmail",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Block Office creating executable content",
    "01443614-cd74-433a-b99e-2ecdc07bfc25": "Block untrusted/unsigned executables",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "Block WMI event subscription persistence",
}


def _normalize_asr_action(raw_action: object) -> str:
    """Normalize Microsoft ASR rule action codes/names to block, audit, warn, or disabled."""
    if raw_action is None:
        return "unknown"
    txt = str(raw_action).strip().lower()
    if txt in ("1", "enabled", "block"):
        return "block"
    if txt in ("2", "auditmode", "audit"):
        return "audit"
    if txt in ("6", "warn"):
        return "warn"
    if txt in ("0", "disabled", "off"):
        return "disabled"
    return "unknown"


def _filter_defender_exclusions(
    exclusions: list[str],
    allowlist: list[str] | tuple[str, ...] | set[str],
) -> tuple[list[str], list[str]]:
    """Split Defender exclusions into (unapproved, allowlisted) using normalized Windows path matching."""
    def _norm(val: str) -> str:
        return val.strip().strip('"').rstrip("\\/").replace("/", "\\").lower()

    allowed = {_norm(str(a)) for a in (allowlist or ()) if _norm(str(a))}
    unapproved: list[str] = []
    approved: list[str] = []
    for item in exclusions:
        if _norm(item) in allowed:
            approved.append(item)
        else:
            unapproved.append(item)
    return unapproved, approved


def _parse_defender_evasion_prefs(payload: str | dict) -> dict:
    """Parse Defender Get-MpPreference + Get-MpComputerStatus JSON payload."""
    default = {
        "exclusions": [],
        "tamper_protected": None,
        "asr_rules_count": 0,
        "asr_block_count": 0,
        "asr_audit_count": 0,
        "asr_disabled_count": 0,
        "asr_missing_critical": [],
        "asr_audit_critical": [],
        "controlled_folder_access": None,
    }
    data: dict | None = None
    if isinstance(payload, dict):
        data = payload
    elif isinstance(payload, str):
        txt = payload.strip()
        if not txt:
            return default
        try:
            parsed = json.loads(txt)
            if isinstance(parsed, dict):
                data = parsed
        except (json.JSONDecodeError, ValueError, TypeError):
            return default
    if data is None:
        return default

    def _as_str_list(val: object) -> list[str]:
        if val is None:
            return []
        if isinstance(val, str):
            s = val.strip()
            return [s] if s else []
        if isinstance(val, list):
            out: list[str] = []
            for item in val:
                if item is None:
                    continue
                s = str(item).strip()
                if s:
                    out.append(s)
            return out
        return []

    exclusions: list[str] = []
    seen_excl: set[str] = set()
    for key in ("ExclusionPath", "ExclusionProcess", "ExclusionExtension"):
        for item in _as_str_list(data.get(key)):
            if item not in seen_excl:
                seen_excl.add(item)
                exclusions.append(item)
                if len(exclusions) >= 15:
                    break
        if len(exclusions) >= 15:
            break

    raw_tp = data.get("IsTamperProtected")
    tamper_protected: bool | None
    if isinstance(raw_tp, bool):
        tamper_protected = raw_tp
    elif isinstance(raw_tp, (int, float)):
        tamper_protected = bool(raw_tp)
    elif isinstance(raw_tp, str):
        low_tp = raw_tp.strip().lower()
        if low_tp == "true":
            tamper_protected = True
        elif low_tp == "false":
            tamper_protected = False
        else:
            tamper_protected = None
    else:
        tamper_protected = None

    asr_ids = [x.lower() for x in _as_str_list(data.get("AttackSurfaceReductionRules_Ids"))]
    asr_actions = _as_str_list(data.get("AttackSurfaceReductionRules_Actions"))
    asr_modes: dict[str, str] = {}
    asr_block_count = 0
    asr_audit_count = 0
    asr_disabled_count = 0

    for idx, guid in enumerate(asr_ids):
        act = _normalize_asr_action(asr_actions[idx] if idx < len(asr_actions) else None)
        asr_modes[guid] = act
        if act == "block":
            asr_block_count += 1
        elif act == "audit":
            asr_audit_count += 1
        elif act == "disabled":
            asr_disabled_count += 1

    asr_missing_critical: list[str] = []
    asr_audit_critical: list[str] = []
    for guid, label in _CRITICAL_ASR_RULES.items():
        mode = asr_modes.get(guid)
        if mode is None or mode == "disabled":
            asr_missing_critical.append(f"{label} ({guid})")
        elif mode == "audit":
            asr_audit_critical.append(f"{label} ({guid})")

    cfa_status = _normalize_cfa_status(data.get("EnableControlledFolderAccess"))
    return {
        "exclusions": exclusions,
        "tamper_protected": tamper_protected,
        "asr_rules_count": len(asr_ids),
        "asr_block_count": asr_block_count,
        "asr_audit_count": asr_audit_count,
        "asr_disabled_count": asr_disabled_count,
        "asr_missing_critical": asr_missing_critical,
        "asr_audit_critical": asr_audit_critical,
        "controlled_folder_access": cfa_status,
    }


def _parse_win_exploit_protection(raw_json: str) -> dict:
    """Parse Get-ProcessMitigation -System JSON (0=NOTSET, 1=ON, 2=OFF)."""
    if not raw_json or not raw_json.strip():
        return {"checked": False, "disabled_controls": []}
    try:
        data = json.loads(raw_json.strip())
    except (json.JSONDecodeError, ValueError, TypeError):
        return {"checked": False, "disabled_controls": []}
    if not isinstance(data, dict):
        return {"checked": False, "disabled_controls": []}

    def _is_off(section: str, key: str) -> bool:
        sec_obj = data.get(section)
        if not isinstance(sec_obj, dict):
            return False
        val = sec_obj.get(key)
        if val is None:
            return False
        if isinstance(val, int) and not isinstance(val, bool):
            return val == 2
        if isinstance(val, bool):
            return not val
        return str(val).strip().upper() in {"OFF", "FALSE", "DISABLED", "2"}

    checks = [
        ("Dep", "Enable", "DEP"),
        ("Cfg", "Enable", "CFG"),
        ("Sehop", "Enable", "SEHOP"),
        ("Aslr", "BottomUp", "BottomUpASLR"),
        ("Aslr", "ForceRelocateImages", "ForceRelocateImages"),
    ]
    disabled = [label for sec, key, label in checks if _is_off(sec, key)]
    return {"checked": True, "disabled_controls": disabled}


def _evaluate_win_lan_hardening(reg_state: dict) -> list[dict]:
    """Evaluate Windows LAN/AD lateral-movement hardening registry controls."""
    gaps: list[dict] = []
    smb_require_sig = reg_state.get("smb_require_sig")
    llmnr_enable_multicast = reg_state.get("llmnr_enable_multicast")
    ntlm_compat_level = reg_state.get("ntlm_compat_level")

    if smb_require_sig != 1:
        gaps.append(
            {
                "id": "hardening:win:smb-signing-disabled",
                "title": "SMB server signing is not required",
                "detail": f"LanmanServer\\Parameters\\RequireSecuritySignature = {smb_require_sig} (expected 1).",
                "remediation": (
                    "Require SMB signing via Group Policy "
                    "('Microsoft network server: Digitally sign communications (always)') "
                    "or set RequireSecuritySignature = 1."
                ),
            }
        )
    if llmnr_enable_multicast != 0:
        gaps.append(
            {
                "id": "hardening:win:llmnr-enabled",
                "title": "LLMNR (Link-Local Multicast Name Resolution) is enabled",
                "detail": f"DNSClient\\EnableMulticast = {llmnr_enable_multicast} (expected 0 to disable LLMNR).",
                "remediation": (
                    "Disable LLMNR via Group Policy ('Turn off multicast name resolution' = Enabled) "
                    "or set HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast = 0."
                ),
            }
        )
    if ntlm_compat_level is None or ntlm_compat_level < 5:
        gaps.append(
            {
                "id": "hardening:win:ntlm-weak-compat",
                "title": "NTLM authentication level allows legacy NTLMv1/LM responses",
                "detail": (
                    f"Control\\Lsa\\LmCompatibilityLevel = {ntlm_compat_level} "
                    "(expected 5: Send NTLMv2 response only, refuse LM & NTLM)."
                ),
                "remediation": (
                    "Set LmCompatibilityLevel = 5 via Local Security Policy "
                    "('Network security: LAN Manager authentication level')."
                ),
            }
        )
    return gaps


_AUDITPOL_SUBCATEGORIES: dict[str, tuple[str, ...]] = {
    "Process Creation": ("process creation", "création de processus"),
    "Filtering Platform Policy Change": (
        "filtering platform policy change",
        "modification de stratégie de la plateforme de filtrage",
    ),
    "Filtering Platform Connection": (
        "filtering platform connection",
        "connexion de la plateforme de filtrage",
    ),
    "Security System Extension": (
        "security system extension",
        "extension système de sécurité",
    ),
    "Audit Policy Change": (
        "audit policy change",
        "modification de stratégie d'audit",
    ),
}

_AUDITPOL_ALIAS_TO_CANON: dict[str, str] = {
    alias: canon
    for canon, aliases in _AUDITPOL_SUBCATEGORIES.items()
    for alias in aliases
}


def _parse_auditpol_output(stdout: str) -> dict:
    """Parse English or French `auditpol /get /category:*` output for key SOC subcategories."""
    subcategories: dict[str, bool] = {}
    if not stdout or not stdout.strip():
        return {"checked": False, "subcategories": subcategories, "disabled_count": 0, "disabled": []}

    for raw_line in stdout.splitlines():
        line = raw_line.replace("’", "'").strip()
        if not line:
            continue

        name_part: str | None = None
        setting_part: str | None = None

        cols = re.split(r"\t+|\s{2,}", line, maxsplit=1)
        if len(cols) == 2:
            name_part, setting_part = cols[0], cols[1]
        else:
            norm_line = " ".join(line.split()).lower()
            for alias in _AUDITPOL_ALIAS_TO_CANON:
                if norm_line.startswith(alias) and len(norm_line) > len(alias) and norm_line[len(alias)] in (" ", ":"):
                    name_part = alias
                    setting_part = norm_line[len(alias) :].lstrip(" :")
                    break

        if not name_part or not setting_part:
            continue

        canon = _AUDITPOL_ALIAS_TO_CANON.get(" ".join(name_part.split()).lower())
        if canon is None:
            continue

        setting_low = " ".join(setting_part.replace("’", "'").split()).lower()
        if "no auditing" in setting_low or "aucun audit" in setting_low:
            subcategories[canon] = False
        elif any(tok in setting_low for tok in ("success", "failure", "succès", "échec", "succes", "echec")):
            subcategories[canon] = True

    disabled = [name for name, enabled in subcategories.items() if not enabled]
    return {
        "checked": len(subcategories) >= 1,
        "subcategories": subcategories,
        "disabled_count": len(disabled),
        "disabled": disabled,
    }


def _parse_sshd_hardening(text: str) -> dict:
    """Parse sshd_config text using OpenSSH first-match semantics for root login and password auth."""
    permit_root_login: str | None = None
    password_authentication: str | None = None
    in_conditional_match = False

    for raw_line in text.splitlines():
        clean = raw_line.split("#", 1)[0].strip()
        if not clean:
            continue
        parts = re.split(r"[\s=]+", clean, maxsplit=1)
        if len(parts) < 2:
            continue
        key = parts[0].strip().lower()
        val_raw = parts[1].strip().strip("\"'").strip()
        if not val_raw:
            continue
        if key == "match":
            in_conditional_match = val_raw.lower() != "all"
            continue
        if in_conditional_match:
            continue
        val_tok = val_raw.split()[0].strip("\"'").lower()
        if key == "permitrootlogin" and permit_root_login is None and val_tok:
            permit_root_login = val_tok
        elif key == "passwordauthentication" and password_authentication is None and val_tok:
            password_authentication = val_tok

    return {
        "permit_root_login": permit_root_login,
        "password_authentication": password_authentication,
    }


def _parse_linux_mount_hardening(mounts_text: str) -> list[dict]:
    """Parse /proc/mounts for /tmp and /dev/shm and report missing noexec/nosuid/nodev options."""
    required_opts = ("noexec", "nosuid", "nodev")
    target_mounts = {"/tmp", "/dev/shm"}
    by_mount: dict[str, dict] = {}

    for raw_line in mounts_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        mountpoint = parts[1]
        if mountpoint not in target_mounts:
            continue
        options = [opt.strip() for opt in parts[3].split(",") if opt.strip()]
        opt_set = {opt.lower() for opt in options}
        missing = [req for req in required_opts if req not in opt_set]
        by_mount[mountpoint] = {
            "mount": mountpoint,
            "options": options,
            "missing": missing,
        }

    return list(by_mount.values())


def _parse_linux_ad_audit(tool_name: str, returncode: int, stdout: str) -> dict:
    """Parse ipa-healthcheck JSON/text or samba-tool dbcheck output into normalized health status."""
    text = (stdout or "").strip()
    tool_low = (tool_name or "").lower()

    if "ipa" in tool_low:
        if text.startswith(("[", "{")):
            try:
                parsed = json.loads(text)
                items: list[dict] | None = None
                if isinstance(parsed, dict) and isinstance(parsed.get("checks"), list):
                    items = [x for x in parsed["checks"] if isinstance(x, dict)]
                elif isinstance(parsed, dict):
                    items = [parsed]
                elif isinstance(parsed, list):
                    items = [x for x in parsed if isinstance(x, dict)]

                if items is not None:
                    errors = sum(
                        1 for it in items if str(it.get("result") or "").upper() in {"ERROR", "CRITICAL"}
                    )
                    warnings = sum(1 for it in items if str(it.get("result") or "").upper() == "WARNING")
                    total = len(items)
                    if total == 0 and returncode != 0:
                        errors = 1
                    healthy = errors == 0 and (returncode == 0 or total > 0)
                    summary = f"{total} check(s), {errors} error(s), {warnings} warning(s)"
                    return {"tool": tool_name, "healthy": healthy, "errors": errors, "summary": summary}
            except (json.JSONDecodeError, ValueError, TypeError):
                pass

        errors = sum(1 for ln in text.splitlines() if re.search(r"\b(ERROR|CRITICAL)\b", ln))
        if returncode != 0 and errors == 0:
            errors = 1
        healthy = returncode == 0 and errors == 0
        first_line = text.splitlines()[0][:160] if text else f"exit code {returncode} (no output)"
        summary = f"{errors} error(s); {first_line}" if errors else first_line
        return {"tool": tool_name, "healthy": healthy, "errors": errors, "summary": summary}

    # samba-tool dbcheck (or generic Linux AD audit text)
    m_checked = re.search(r"Checked\s+\d+\s+objects?\s*\((\d+)\s+errors?\)", text, re.IGNORECASE)
    if m_checked:
        errors = int(m_checked.group(1))
        summary = m_checked.group(0)
    else:
        errors = sum(1 for ln in text.splitlines() if re.search(r"^\s*ERROR\b|\bERROR:", ln))
        summary = text.splitlines()[-1][:160] if text else f"exit code {returncode} (no output)"

    if returncode != 0 and errors == 0:
        errors = 1
    healthy = returncode == 0 and errors == 0
    return {"tool": tool_name, "healthy": healthy, "errors": errors, "summary": summary}


_SENSITIVE_DLP_EXTS = frozenset({".kdbx", ".pfx", ".p12", ".ovpn", ".sql", ".sqlite", ".sqlite3", ".tfstate", ".rdb", ".bak"})
_SENSITIVE_DLP_EXACT_NAMES = frozenset(
    {"dump.rdb", "terraform.tfstate", "terraform.tfstate.backup", "config.bak", "wp-config.php", "laravel.log", "litellm_config.yaml"}
)
_DOTENV_SAFE_SUFFIXES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist", ".env.test"})
_STAGING_ARCHIVE_EXTS = (".zip", ".7z", ".tar.gz", ".tgz", ".rar")
_STAGING_ARCHIVE_MIN_BYTES = 100 * 1024 * 1024


def _parse_windows_net_share(stdout: str) -> list[dict]:
    """Parse non-administrative SMB shares from English or French `net share` output."""
    shares: list[dict] = []
    in_body = False
    res_col: int | None = None
    rem_col: int | None = None
    last_entry: dict | None = None

    for raw_line in stdout.splitlines():
        line = raw_line.rstrip("\r\n")
        low = line.lower()

        if not in_body:
            if re.search(r"(share\s+name|nom\s+de\s+partage)", low):
                m_res = re.search(r"\b(resource|ressource)\b", low)
                m_rem = re.search(r"\b(remark|remarque)\b", low)
                if m_res:
                    res_col = m_res.start()
                if m_rem:
                    rem_col = m_rem.start()
                continue
            if re.match(r"^\s*-{3,}\s*$", line):
                in_body = True
                continue
            continue

        if re.match(r"^\s*(the command completed|la commande s['’]?est termin)", low):
            break

        if not line.strip():
            continue

        if line[0].isspace():
            cont = line.strip()
            if last_entry is not None and not last_entry["path"]:
                cont_parts = re.split(r"\s{2,}", cont)
                cand = cont_parts[0]
                if re.match(r"^(?:[A-Za-z]:\\|\\\\)", cand):
                    last_entry["path"] = cand
            continue

        parts = re.split(r"\s{2,}", line.strip())
        name = parts[0].strip()
        path = ""
        if len(parts) >= 3:
            path = parts[1].strip()
        elif len(parts) == 2:
            if res_col is not None and rem_col is not None and len(line) >= rem_col and not line[res_col:rem_col].strip():
                path = ""
            else:
                path = parts[1].strip()
        else:
            tokens = line.strip().split(None, 1)
            if len(tokens) == 2 and re.match(r"^(?:[A-Za-z]:\\|\\\\)", tokens[1]):
                name, path = tokens[0], tokens[1].strip()

        name_upper = name.upper()
        if not name or name_upper in {"ADMIN$", "IPC$", "PRINT$"} or re.match(r"^[A-Z]\$$", name_upper):
            last_entry = None
            continue

        entry = {"name": name, "path": path}
        shares.append(entry)
        last_entry = entry

    return shares


def _parse_linux_network_shares(exports_text: str, smb_conf_text: str) -> dict:
    """Parse `/etc/exports` and `/etc/samba/smb.conf` for active and insecure network shares."""
    nfs_exports: list[str] = []
    nfs_insecure: list[str] = []
    for raw_line in exports_text.splitlines():
        clean = re.sub(r"(?:^|\s)#.*$", "", raw_line).strip()
        if not clean:
            continue
        nfs_exports.append(clean)
        if "*(" in clean or re.search(r"(?:^|\s)\*\s*\(", clean) or re.search(r"\bno_root_squash\b", clean, re.IGNORECASE):
            nfs_insecure.append(clean)

    smb_shares: list[str] = []
    for raw_line in smb_conf_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        m = re.match(r"^\[([^\]]+)\]", stripped)
        if not m:
            continue
        section = m.group(1).strip()
        if not section or section.lower() in {"global", "printers", "print$"}:
            continue
        smb_shares.append(section)

    return {
        "nfs_exports": nfs_exports,
        "nfs_insecure": nfs_insecure,
        "smb_shares": smb_shares,
        "shares_count": len(nfs_exports) + len(smb_shares),
    }


def _scan_dlp_exposed_files(
    dirs: list[Path],
    now_ts: float | None = None,
    max_files: int = 200,
    require_uid: int | None = None,
) -> dict:
    """Scan user exposure directories using filename and stat metadata only (never reads file contents)."""
    now = time.time() if now_ts is None else now_ts
    sensitive_files: list[str] = []
    staging_archives: list[str] = []
    seen_roots: set[str] = set()

    for root in dirs:
        try:
            if not root.exists() or not root.is_dir():
                continue
            resolved_key = os.path.normcase(str(root.resolve()))
        except OSError:
            continue
        if resolved_key in seen_roots:
            continue
        seen_roots.add(resolved_key)

        examined = 0
        queue: deque[tuple[Path, int]] = deque([(root, 0)])
        while queue and examined < max_files:
            current_dir, depth = queue.popleft()
            try:
                with os.scandir(current_dir) as it:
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
                        if depth < 2:
                            queue.append((Path(entry.path), depth + 1))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue

                if require_uid is not None:
                    if st.st_uid != require_uid and (st.st_mode & 0o004) == 0:
                        continue

                name_low = entry.name.lower()
                is_dotenv = (name_low == ".env" or name_low.startswith(".env.")) and (
                    name_low not in _DOTENV_SAFE_SUFFIXES
                )
                suffix = Path(name_low).suffix
                if is_dotenv or suffix in _SENSITIVE_DLP_EXTS or name_low in _SENSITIVE_DLP_EXACT_NAMES:
                    if len(sensitive_files) < 15:
                        sensitive_files.append(entry.path)

                if any(name_low.endswith(ext) for ext in _STAGING_ARCHIVE_EXTS):
                    if st.st_size >= _STAGING_ARCHIVE_MIN_BYTES and (now - st.st_mtime) <= 86400:
                        if len(staging_archives) < 15:
                            size_mb = st.st_size / (1024 * 1024)
                            staging_archives.append(f"{entry.path} ({size_mb:.1f} MB)")

    return {
        "sensitive_files": sensitive_files,
        "staging_archives": staging_archives,
    }


_CRED_PLACEHOLDER_VALUES = frozenset({"", "changeme", "example", "replace_me", "your_key_here", "xxx", "none", "null"})
_SHELL_HISTORY_SECRET_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"Authorization\s*:\s*Bearer\s+\S{8,}", re.IGNORECASE),
    re.compile(r"AWS_SECRET_ACCESS_KEY\s*=\s*['\"]?[^$\s'\"]{8,}", re.IGNORECASE),
    re.compile(r"(?:^|\s)export\s+[A-Za-z0-9_]*(?:SECRET|TOKEN|API[_-]?KEY|PASSWORD)\s*=\s*['\"]?[^$\s'\"]{6,}", re.IGNORECASE),
    re.compile(r"\b(?:mysql|psql|redis-cli)\b[^\n]*?(?:\s-p[^\s-]\S*|\s-a\s+\S+)", re.IGNORECASE),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})\b"),
)


def _audit_local_dev_credentials(home: Path, is_posix: bool) -> dict:
    """Audit home-directory cloud/dev credential files and shell history without logging secrets."""
    cred_items: list[dict] = []
    has_loose_perms = False

    def _safe_is_file(fpath: Path) -> bool:
        try:
            return fpath.is_file()
        except OSError:
            return False

    def _check_perm(fpath: Path) -> bool:
        nonlocal has_loose_perms
        if not is_posix:
            return False
        try:
            if (os.stat(fpath).st_mode & 0o077) != 0:
                has_loose_perms = True
                return True
        except OSError:
            pass
        return False

    def _add_cred(fpath: Path, reason: str) -> None:
        loose = _check_perm(fpath)
        cred_items.append({"path": str(fpath), "reason": reason, "loose_perm": loose})

    def _read_head(fpath: Path, limit: int = 131072) -> str:
        try:
            with fpath.open("r", encoding="utf-8", errors="replace") as fh:
                return fh.read(limit)
        except OSError:
            return ""

    # 1. ~/.aws/credentials
    aws_creds = home / ".aws" / "credentials"
    if _safe_is_file(aws_creds):
        txt = _read_head(aws_creds)
        has_aws_secret = False
        for ln in txt.splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", ";", "[")) or "=" not in s:
                continue
            k, v = s.split("=", 1)
            if k.strip().lower() in {"aws_secret_access_key", "aws_access_key_id"}:
                val = v.strip().strip("\"'").lower()
                if val and val not in _CRED_PLACEHOLDER_VALUES and not val.startswith(("<", "${")):
                    has_aws_secret = True
                    break
        if has_aws_secret:
            _add_cred(aws_creds, "plaintext static AWS credentials")

    # 2. ~/.docker/config.json
    docker_cfg = home / ".docker" / "config.json"
    if _safe_is_file(docker_cfg):
        txt = _read_head(docker_cfg)
        try:
            djson = json.loads(txt)
        except json.JSONDecodeError:
            djson = None
        if isinstance(djson, dict):
            has_store = bool(djson.get("credsStore") or djson.get("credHelpers"))
            auths = djson.get("auths") if isinstance(djson.get("auths"), dict) else {}
            plaintext_regs = [
                reg
                for reg, obj in auths.items()
                if isinstance(obj, dict) and str(obj.get("auth") or "").strip()
            ]
            if plaintext_regs and not has_store:
                _add_cred(docker_cfg, f"plaintext base64 Docker auth ({len(plaintext_regs)} registry) without credsStore")

    # 3. ~/.kube/config
    kube_cfg = home / ".kube" / "config"
    if _safe_is_file(kube_cfg):
        txt = _read_head(kube_cfg)
        if re.search(r"^\s*(?:client-key-data|token|password)\s*:\s*\S+", txt, re.MULTILINE):
            _add_cred(kube_cfg, "kubeconfig contains inline client key/token")
        elif _check_perm(kube_cfg):
            cred_items.append({"path": str(kube_cfg), "reason": "kubeconfig permissions wider than 0600", "loose_perm": True})

    # 4. ~/.npmrc
    npmrc = home / ".npmrc"
    if _safe_is_file(npmrc):
        txt = _read_head(npmrc)
        for ln in txt.splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", ";")):
                continue
            m = re.match(r"^(?:.*:)?_auth(?:Token)?\s*=\s*(.+)$", s)
            if m:
                val = m.group(1).strip().strip("\"'")
                if val and not val.startswith("${") and val.lower() not in _CRED_PLACEHOLDER_VALUES:
                    _add_cred(npmrc, "plaintext npm auth token")
                    break

    # 5. ~/.pypirc
    pypirc = home / ".pypirc"
    if _safe_is_file(pypirc):
        txt = _read_head(pypirc)
        for ln in txt.splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", ";", "[")):
                continue
            m = re.match(r"^password\s*[:=]\s*(.+)$", s, re.IGNORECASE)
            if m:
                val = m.group(1).strip().strip("\"'")
                if val and not val.startswith(("$", "<")) and val.lower() not in _CRED_PLACEHOLDER_VALUES:
                    _add_cred(pypirc, "plaintext PyPI token/password")
                    break

    # 6. LiteLLM configs
    for llm_cfg in (home / ".config" / "litellm" / "config.yaml", home / "litellm_config.yaml"):
        if _safe_is_file(llm_cfg):
            txt = _read_head(llm_cfg)
            for ln in txt.splitlines():
                m = re.match(r"^\s*api_key\s*:\s*(.+)$", ln)
                if m:
                    val = m.group(1).strip().strip("\"'")
                    if val and not val.startswith(("os.environ/", "os.getenv", "${")) and val.lower() not in _CRED_PLACEHOLDER_VALUES:
                        _add_cred(llm_cfg, "plaintext LiteLLM api_key")
                        break

    # 7. Shell history secret counts (never store raw command lines!)
    hist_candidates = [home / ".bash_history", home / ".zsh_history"]
    if not is_posix:
        hist_candidates.append(home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt")

    history_leaks: list[dict] = []
    for hpath in hist_candidates:
        if not _safe_is_file(hpath):
            continue
        try:
            with hpath.open("rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if size > 524288:
                    fh.seek(size - 524288)
                else:
                    fh.seek(0)
                raw_txt = fh.read().decode("utf-8", errors="replace")
        except OSError:
            continue

        cnt = 0
        for ln in raw_txt.splitlines():
            if len(ln) > 1000:
                continue
            if any(rx.search(ln) for rx in _SHELL_HISTORY_SECRET_RES):
                cnt += 1
        if cnt > 0:
            history_leaks.append({"file": str(hpath), "count": cnt})

    return {
        "cred_items": cred_items,
        "has_loose_perms": has_loose_perms,
        "history_leaks": history_leaks,
    }


def _collect_dlp_posture(
    platform_kind: str,
    findings: list[Finding],
    meta: dict,
    tools: list[str] | None = None,
) -> None:
    """Collect Posture DLP signals (shares, metadata-only exposed files, removable USB policy)."""
    shares_count = 0
    sensitive_files: list[str] = []
    staging_archives: list[str] = []
    usb_restricted: bool | None = None

    if platform_kind == "windows":
        import winreg  # type: ignore[import-not-found]

        if which("net"):
            share_res = run_cmd(["net", "share"], timeout=6)
            if share_res.returncode == 0 and share_res.stdout.strip():
                if tools is not None and "net share" not in tools:
                    tools.append("net share")
                shares = _parse_windows_net_share(share_res.stdout)
                shares_count = len(shares)
                if shares:
                    detail_str = ", ".join(f"{s['name']} -> {s['path'] or '(no path)'}" for s in shares[:10])
                    if len(shares) > 10:
                        detail_str += f" (+{len(shares) - 10} more)"
                    findings.append(
                        Finding(
                            id="hardening:dlp:win-smb-shares",
                            category="hardening",
                            severity=Severity.MEDIUM,
                            title=f"{len(shares)} non-administrative Windows SMB share(s) active",
                            detail=detail_str,
                            remediation="Verify whether these SMB shares are intentionally exposed and restrict share/NTFS permissions or remove via: net share <name> /delete.",
                            source="net share",
                        )
                    )

        scan_res = _scan_dlp_exposed_files(
            [Path.home() / "Desktop", Path.home() / "Downloads", Path(r"C:\Users\Public")]
        )
        sensitive_files = scan_res["sensitive_files"]
        staging_archives = scan_res["staging_archives"]

        usbstor_start = _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\USBSTOR",
            "Start",
        )
        deny_all = _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices",
            "Deny_All",
        )
        usb_restricted = (usbstor_start == 4) or (deny_all == 1)

    else:
        exports_text = ""
        smb_conf_text = ""
        exports_path = Path("/etc/exports")
        if exports_path.is_file():
            try:
                exports_text = exports_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                exports_text = ""
        if platform_kind == "linux":
            smb_path = Path("/etc/samba/smb.conf")
            if smb_path.is_file():
                try:
                    smb_conf_text = smb_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    smb_conf_text = ""

        parsed_shares = _parse_linux_network_shares(exports_text, smb_conf_text)
        shares_count = int(parsed_shares["shares_count"])
        nfs_insecure = parsed_shares["nfs_insecure"]
        nfs_exports = parsed_shares["nfs_exports"]
        smb_shares = parsed_shares["smb_shares"]
        other_nfs = [exp for exp in nfs_exports if exp not in nfs_insecure]

        if nfs_insecure:
            findings.append(
                Finding(
                    id="hardening:dlp:linux-nfs-insecure",
                    category="hardening",
                    severity=Severity.HIGH,
                    title=f"{len(nfs_insecure)} insecure NFS export(s) detected (wildcard or no_root_squash)",
                    detail="; ".join(nfs_insecure[:8]),
                    remediation="Restrict /etc/exports hosts (avoid wildcard '*') and remove no_root_squash, then reload with exportfs -ra.",
                    source="/etc/exports",
                )
            )
        if smb_shares or other_nfs:
            parts: list[str] = []
            if other_nfs:
                parts.append(f"NFS exports ({len(other_nfs)}): {'; '.join(other_nfs[:5])}")
            if smb_shares:
                parts.append(f"Samba shares ({len(smb_shares)}): {', '.join(smb_shares[:8])}")
            findings.append(
                Finding(
                    id="hardening:dlp:linux-network-shares",
                    category="hardening",
                    severity=Severity.LOW,
                    title=f"{len(smb_shares) + len(other_nfs)} active network file share(s) configured (NFS/Samba)",
                    detail=" | ".join(parts),
                    remediation="Review /etc/exports and /etc/samba/smb.conf to verify all shared directories require network exposure.",
                    source="/etc/exports + smb.conf",
                )
            )

        user_scan = _scan_dlp_exposed_files([Path.home() / "Desktop", Path.home() / "Downloads"])
        uid = os.getuid() if hasattr(os, "getuid") else None
        tmp_scan = _scan_dlp_exposed_files([Path("/tmp")], require_uid=uid)
        sensitive_files = list(dict.fromkeys(user_scan["sensitive_files"] + tmp_scan["sensitive_files"]))[:15]
        staging_archives = list(dict.fromkeys(user_scan["staging_archives"] + tmp_scan["staging_archives"]))[:15]

        if platform_kind == "linux":
            usb_restricted = False
            if which("systemctl"):
                ug_res = run_cmd(["systemctl", "is-active", "usbguard"], timeout=5)
                if ug_res.returncode == 0:
                    usb_restricted = True
            if not usb_restricted:
                modprobe_dir = Path("/etc/modprobe.d")
                if modprobe_dir.is_dir():
                    try:
                        for conf in sorted(modprobe_dir.glob("*.conf")):
                            try:
                                txt = conf.read_text(encoding="utf-8", errors="replace")
                            except OSError:
                                continue
                            for ln in txt.splitlines():
                                stripped = ln.split("#", 1)[0].strip()
                                if re.match(r"^blacklist\s+usb[-_]storage\b", stripped):
                                    usb_restricted = True
                                    break
                            if usb_restricted:
                                break
                    except OSError:
                        pass
        else:
            usb_restricted = None

    if sensitive_files:
        findings.append(
            Finding(
                id="hardening:dlp:exposed-sensitive-files",
                category="hardening",
                severity=Severity.LOW,
                title=f"{len(sensitive_files)} sensitive credential/DB/env file(s) in user exposure folders",
                detail=", ".join(sensitive_files[:8]),
                remediation="Move credential databases, private bundles, .env files, or DB dumps out of Desktop/Downloads/Public/Temp into encrypted/restricted storage (chmod 600). Prefer SOPS + age (`sops exec-env`), dotenvx (`dotenvx encrypt`), or OS Keychain/DPAPI instead of plaintext .env files.",
                source="filesystem metadata",
            )
        )

    if staging_archives:
        findings.append(
            Finding(
                id="hardening:dlp:staging-archives-24h",
                category="hardening",
                severity=Severity.LOW,
                title=f"{len(staging_archives)} large (>=100 MB) recent archive(s) in exposure folders",
                detail=", ".join(staging_archives[:5]),
                remediation="Verify recent large archives in Downloads/Desktop/Temp are legitimate and not data staging for exfiltration.",
                source="filesystem metadata",
            )
        )

    dev_creds = _audit_local_dev_credentials(Path.home(), is_posix=(os.name != "nt"))
    cred_items = dev_creds["cred_items"]
    history_leaks = dev_creds["history_leaks"]
    if cred_items:
        cred_sev = Severity.HIGH if dev_creds["has_loose_perms"] else Severity.MEDIUM
        cred_preview = "; ".join(
            f"{c['path']} ({c['reason']}{', loose perms >0600' if c['loose_perm'] else ''})"
            for c in cred_items[:6]
        )
        findings.append(
            Finding(
                id="hardening:dlp:dev-credentials",
                category="hardening",
                severity=cred_sev,
                title=f"{len(cred_items)} local cloud/dev credential file(s) with plaintext auth",
                detail=cred_preview,
                remediation=(
                    "Use OS keychain helpers (`credsStore` in ~/.docker/config.json), AWS SSO (`aws sso login`), "
                    "env-var references (`${TOKEN}`, `os.environ/`), or `chmod 600` on ~/.aws/credentials, ~/.kube/config, ~/.npmrc, ~/.pypirc."
                ),
                source="home credential audit",
            )
        )
    if history_leaks:
        total_hl = sum(h["count"] for h in history_leaks)
        hl_preview = ", ".join(f"{h['file']} ({h['count']} line(s))" for h in history_leaks[:4])
        findings.append(
            Finding(
                id="hardening:dlp:shell-history-secrets",
                category="hardening",
                severity=Severity.MEDIUM,
                title=f"{total_hl} potential typed secret(s) detected in shell history",
                detail=f"History file(s): {hl_preview} (raw lines suppressed).",
                remediation="Rotate any tokens typed in shell commands, clear affected lines from shell history, and set HISTCONTROL=ignorespace.",
                source="shell history audit",
            )
        )

    meta["dlp"] = {
        "shares_count": shares_count,
        "exposed_sensitive_count": len(sensitive_files),
        "staging_archives_count": len(staging_archives),
        "dev_credentials_count": len(cred_items),
        "history_secret_lines": sum(h["count"] for h in history_leaks),
        "usb_storage_restricted": usb_restricted,
    }
    usb_label = "Restricted" if usb_restricted else ("Allowed (Default)" if usb_restricted is False else "Unknown")
    findings.append(
        Finding(
            id="hardening:dlp:posture",
            category="hardening",
            severity=Severity.INFO,
            title="Posture DLP exposure summary",
            detail=(
                f"Network shares={shares_count}, "
                f"Exposed sensitive files={len(sensitive_files)}, "
                f"Recent >=100MB archives={len(staging_archives)}, "
                f"USB storage={usb_label}"
            ),
            remediation="Informational baseline for local data exposure, network shares, and removable storage controls.",
            source="dlp-posture",
        )
    )


def _evaluate_linux_aide(
    aide_installed: bool,
    db_path: str | None,
    db_age_days: int | None,
    db_new_only: bool,
    scheduled: bool,
) -> list[Finding]:
    """Evaluate Linux AIDE File Integrity Monitoring presence, DB state, and scheduling."""
    findings: list[Finding] = []
    if not aide_installed:
        findings.append(
            Finding(
                id="hardening:linux:aide-not-installed",
                category="hardening",
                severity=Severity.INFO,
                title="AIDE file integrity monitor is not installed",
                detail="No AIDE (Advanced Intrusion Detection Environment) binary found on PATH.",
                remediation="Optional on servers: install and initialize AIDE (`sudo apt install --no-install-recommends aide && sudo aideinit`) to detect unexpected system binary/config changes.",
                source="aide",
            )
        )
        return findings

    if not db_path:
        extra = " Found unpromoted '/var/lib/aide/aide.db.new' — copy it to '/var/lib/aide/aide.db'." if db_new_only else ""
        findings.append(
            Finding(
                id="hardening:linux:aide-no-db",
                category="hardening",
                severity=Severity.LOW,
                title="AIDE is installed but its integrity database is not initialized",
                detail=f"Neither /var/lib/aide/aide.db nor /var/lib/aide/aide.db.gz was found.{extra}",
                remediation="Initialize the AIDE baseline database: sudo aideinit && sudo cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db",
                source="aide",
            )
        )
        return findings

    age_str = f"{db_age_days}d old" if db_age_days is not None else "age unknown"
    sched_str = "scheduled check active" if scheduled else "no cron/systemd timer detected"
    findings.append(
        Finding(
            id="hardening:linux:aide-active",
            category="hardening",
            severity=Severity.INFO,
            title=f"AIDE file integrity database present ({age_str})",
            detail=f"Database: {db_path} | Schedule: {sched_str}.",
            remediation="Informational baseline: keep AIDE database updated after legitimate OS upgrades (`sudo aide --update`).",
            source="aide",
        )
    )
    if not scheduled:
        findings.append(
            Finding(
                id="hardening:linux:aide-no-schedule",
                category="hardening",
                severity=Severity.LOW,
                title="AIDE database exists but no scheduled check (cron/timer) was found",
                detail=f"Baseline DB exists at {db_path}, but neither /etc/cron.daily/aide, /etc/cron.d/aide, nor dailyaidecheck.timer/aidecheck.timer is enabled.",
                remediation="Enable periodic integrity checks via systemd (`sudo systemctl enable --now dailyaidecheck.timer`) or /etc/cron.daily/aide.",
                source="aide",
            )
        )
    return findings


def _check_linux_aide(findings: list[Finding], meta: dict, tools: list[str]) -> None:
    """Inspect Linux AIDE File Integrity Monitoring installation, database, and timer/cron schedule."""
    aide_bin = which("aide")
    aide_installed = bool(aide_bin)
    if aide_installed:
        tools.append("aide")

    db_path: str | None = None
    db_age_days: int | None = None
    for candidate in ("/var/lib/aide/aide.db", "/var/lib/aide/aide.db.gz"):
        try:
            p = Path(candidate)
            if p.is_file():
                db_path = candidate
                st = p.stat()
                db_age_days = max(0, int((time.time() - st.st_mtime) / 86400))
                break
        except OSError:
            pass

    db_new_only = False
    if not db_path:
        for cand_new in ("/var/lib/aide/aide.db.new", "/var/lib/aide/aide.db.new.gz"):
            try:
                if Path(cand_new).is_file():
                    db_new_only = True
                    break
            except OSError:
                pass

    scheduled = False
    for cron_cand in ("/etc/cron.daily/aide", "/etc/cron.d/aide"):
        try:
            if Path(cron_cand).is_file():
                scheduled = True
                break
        except OSError:
            pass

    if not scheduled and aide_installed and which("systemctl"):
        for unit in ("dailyaidecheck.timer", "aidecheck.timer"):
            sres = run_cmd(["systemctl", "is-enabled", unit], timeout=5)
            if sres.returncode == 0 or "enabled" in (sres.stdout or "").lower():
                scheduled = True
                break

    meta["aide"] = {
        "installed": aide_installed,
        "db_path": db_path,
        "db_age_days": db_age_days,
        "db_new_only": db_new_only,
        "scheduled": scheduled,
    }
    findings.extend(_evaluate_linux_aide(aide_installed, db_path, db_age_days, db_new_only, scheduled))


def _check_linux_hardening(cfg: dict) -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = ["stat/proc-sys"]
    meta: dict = {}

    # 1. Sensitive file permissions
    shadow = Path("/etc/shadow")
    if shadow.exists():
        try:
            mode = stat.S_IMODE(shadow.stat().st_mode)
            if mode & 0o004:
                findings.append(
                    Finding(
                        id="hardening:linux:shadow-world-readable",
                        category="hardening",
                        severity=Severity.CRITICAL,
                        title="/etc/shadow is world-readable",
                        detail=f"Current permissions: {oct(mode)}",
                        remediation="Run: sudo chmod 640 /etc/shadow",
                        source="os.stat",
                    )
                )
        except OSError:
            pass

    for path_str, max_other in [("/etc/ssh/sshd_config", 0o002), ("/etc/sudoers", 0o007)]:
        p = Path(path_str)
        if p.exists():
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
                if mode & max_other:
                    findings.append(
                        Finding(
                            id=f"hardening:linux:perm:{p.name}",
                            category="hardening",
                            severity=Severity.HIGH,
                            title=f"Overly permissive permissions on {path_str}",
                            detail=f"Current permissions: {oct(mode)}",
                            remediation=f"Restrict permissions on {path_str}.",
                            source="os.stat",
                        )
                    )
            except OSError:
                pass

    # 2. Kernel sysctl settings via /proc/sys
    sysctls = [
        ("/proc/sys/kernel/randomize_va_space", "2", Severity.HIGH, "ASLR disabled or partial"),
        ("/proc/sys/fs/protected_symlinks", "1", Severity.MEDIUM, "fs.protected_symlinks disabled"),
        ("/proc/sys/net/ipv4/conf/all/accept_redirects", "0", Severity.MEDIUM, "ICMP redirects accepted"),
    ]
    sysctl_meta: dict[str, str] = {}
    for proc_path, expected, sev, label in sysctls:
        p = Path(proc_path)
        if p.is_file():
            try:
                val = p.read_text(encoding="utf-8", errors="replace").strip()
                key = proc_path.replace("/proc/sys/", "").replace("/", ".")
                sysctl_meta[key] = val
                if val != expected:
                    findings.append(
                        Finding(
                            id=f"hardening:sysctl:{key}",
                            category="hardening",
                            severity=sev,
                            title=f"{label} ({key}={val})",
                            detail=f"Expected value: {expected}",
                            remediation=f"Set {key} = {expected} in /etc/sysctl.d/99-hardening.conf",
                            source="/proc/sys",
                        )
                    )
            except OSError:
                pass
    meta["sysctls"] = sysctl_meta

    # Optional Lynis quick audit
    if cfg.get("run_lynis", False) and which("lynis"):
        tools.append("lynis")
        res = run_cmd(["lynis", "audit", "system", "--quick", "--no-colors"], timeout=90)
        for line in res.stdout.splitlines():
            if "Hardening index" in line:
                meta["lynis_hardening_index"] = line.strip()
                break

    # LUKS disk encryption & UEFI Secure Boot
    if which("lsblk"):
        lres = run_cmd(["lsblk", "-no", "FSTYPE"], timeout=8)
        if lres.returncode == 0:
            meta["luks_detected"] = "crypto_luks" in lres.stdout.lower()
    if which("mokutil"):
        mres = run_cmd(["mokutil", "--sb-state"], timeout=8)
        if mres.returncode == 0:
            meta["secure_boot_enabled"] = "secureboot enabled" in mres.stdout.lower()

    # Sticky bit on /tmp
    tmp_dir = Path("/tmp")
    if tmp_dir.is_dir():
        try:
            tmp_mode = stat.S_IMODE(tmp_dir.stat().st_mode)
            if not (tmp_mode & stat.S_ISVTX):
                findings.append(
                    Finding(
                        id="hardening:linux:tmp-no-sticky",
                        category="hardening",
                        severity=Severity.MEDIUM,
                        title="/tmp is missing the sticky bit (1777)",
                        detail=f"Current permissions: {oct(tmp_mode)} (users may delete or rename others' temp files).",
                        remediation="Run: sudo chmod 1777 /tmp",
                        source="os.stat",
                    )
                )
        except OSError:
            pass

    # Empty password accounts in /etc/shadow (only when readable, e.g., root)
    if shadow.is_file():
        try:
            empty_pw_users: list[str] = []
            for line in shadow.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.split(":")
                if len(parts) >= 2 and parts[1] == "" and parts[0] and parts[0] != "nobody":
                    empty_pw_users.append(parts[0])
            if empty_pw_users:
                findings.append(
                    Finding(
                        id="hardening:linux:empty-passwords",
                        category="hardening",
                        severity=Severity.CRITICAL,
                        title=f"Account(s) with empty password hash in /etc/shadow: {', '.join(empty_pw_users)}",
                        detail="Accounts without password hashes can allow unauthenticated local login.",
                        remediation="Lock or set strong passwords for accounts with empty hashes (sudo passwd -l <user>).",
                        source="/etc/shadow",
                    )
                )
        except OSError:
            pass

    # Automatic security updates visibility (unattended-upgrades / dnf-automatic)
    auto_apt = Path("/etc/apt/apt.conf.d/20auto-upgrades")
    if auto_apt.is_file():
        try:
            txt = auto_apt.read_text(encoding="utf-8", errors="replace")
            meta["auto_updates_enabled"] = 'Unattended-Upgrade "1"' in txt
        except OSError:
            pass
    elif which("dnf") and which("systemctl"):
        dres = run_cmd(["systemctl", "is-enabled", "dnf-automatic.timer"], timeout=5)
        if not dres.not_found:
            meta["auto_updates_enabled"] = (dres.returncode == 0 and dres.stdout.strip().lower() == "enabled")

    if "auto_updates_enabled" not in meta and which("apt-get") and not auto_apt.exists():
        meta["auto_updates_enabled"] = False

    if meta.get("auto_updates_enabled") is False:
        findings.append(
            Finding(
                id="hardening:linux:auto-updates-disabled",
                category="hardening",
                severity=Severity.LOW,
                title="Automatic security updates are disabled",
                detail="unattended-upgrades / dnf-automatic automatic security patching is not enabled.",
                remediation="Enable automatic security updates: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades (or sudo systemctl enable --now dnf-automatic.timer).",
                source="auto-upgrades",
            )
        )

    # Boot, firmware, kernel integrity & partition baseline
    boot_meta: dict = {}
    if Path("/sys/firmware/efi").exists():
        boot_meta["boot_mode"] = "UEFI"
    else:
        boot_meta["boot_mode"] = "Legacy BIOS/MBR"
        findings.append(
            Finding(
                id="hardening:linux:legacy-bios",
                category="hardening",
                severity=Severity.LOW,
                title="System booted in Legacy BIOS/MBR mode instead of UEFI",
                detail="Directory /sys/firmware/efi is absent; UEFI Secure Boot cannot be enforced.",
                remediation="Consider migrating to UEFI boot with Secure Boot enabled if supported by hardware.",
                source="/sys/firmware/efi",
            )
        )

    boot_meta["tpm_present"] = Path("/sys/class/tpm/tpm0").exists() or Path("/dev/tpmrm0").exists()

    lockdown_path = Path("/sys/kernel/security/lockdown")
    if lockdown_path.is_file():
        try:
            boot_meta["kernel_lockdown"] = _parse_linux_lockdown(
                lockdown_path.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            pass

    taint_path = Path("/proc/sys/kernel/tainted")
    if taint_path.is_file():
        try:
            taint_val = int(taint_path.read_text(encoding="utf-8", errors="replace").strip())
            boot_meta["kernel_tainted"] = taint_val
            if taint_val != 0:
                taint_labels = _decode_kernel_taint(taint_val)
                findings.append(
                    Finding(
                        id="hardening:linux:kernel-tainted",
                        category="hardening",
                        severity=Severity.LOW,
                        title=f"Linux kernel is tainted (value={taint_val})",
                        detail="; ".join(taint_labels),
                        remediation="Inspect loaded out-of-tree, unsigned, or proprietary kernel modules (lsmod / dmesg).",
                        source="/proc/sys/kernel/tainted",
                    )
                )
        except (OSError, ValueError):
            pass

    for grub_str in ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"):
        grub_cfg = Path(grub_str)
        if grub_cfg.is_file():
            try:
                gtxt = grub_cfg.read_text(encoding="utf-8", errors="replace")
                has_grub_pw = ("password_pbkdf2" in gtxt) or ("set superusers" in gtxt)
                boot_meta["grub_password_protected"] = has_grub_pw
                if not has_grub_pw:
                    findings.append(
                        Finding(
                            id="hardening:linux:grub-no-password",
                            category="hardening",
                            severity=Severity.LOW,
                            title="GRUB bootloader has no password protection configured",
                            detail=f"Neither password_pbkdf2 nor set superusers found in {grub_str}.",
                            remediation="Configure a GRUB superuser password (grub-mkpasswd-pbkdf2) to protect boot parameters.",
                            source=grub_str,
                        )
                    )
            except OSError:
                pass
            break

    boot_dir = Path("/boot")
    if boot_dir.is_dir():
        try:
            boot_mode_stat = stat.S_IMODE(boot_dir.stat().st_mode)
            if boot_mode_stat & 0o002:
                findings.append(
                    Finding(
                        id="hardening:linux:boot-world-writable",
                        category="hardening",
                        severity=Severity.HIGH,
                        title="/boot directory is world-writable",
                        detail=f"Current permissions: {oct(boot_mode_stat)}",
                        remediation="Run: sudo chmod 755 /boot",
                        source="os.stat",
                    )
                )
        except OSError:
            pass

    if which("systemctl"):
        tres = run_cmd(["systemctl", "get-default"], timeout=5)
        if tres.returncode == 0 and tres.stdout.strip():
            target = tres.stdout.strip()
            boot_meta["default_target"] = target
            if target in {"rescue.target", "emergency.target"}:
                findings.append(
                    Finding(
                        id="hardening:linux:nonstandard-target",
                        category="hardening",
                        severity=Severity.MEDIUM,
                        title=f"Non-standard default systemd target: {target}",
                        detail="System is configured to boot into rescue or emergency mode by default.",
                        remediation="Restore normal default target (e.g., sudo systemctl set-default multi-user.target).",
                        source="systemctl get-default",
                    )
                )

    meta["boot"] = boot_meta

    if which("lsblk"):
        ljson_res = run_cmd(["lsblk", "-J", "-o", "NAME,FSTYPE,PARTTYPE,SIZE,MOUNTPOINT"], timeout=8)
        if ljson_res.returncode == 0 and ljson_res.stdout.strip():
            try:
                ldata = json.loads(ljson_res.stdout)
                part_descriptors: list[str] = []

                def _collect_blk(nodes: list[dict]) -> None:
                    for node in nodes:
                        if not isinstance(node, dict):
                            continue
                        part_descriptors.append(
                            f"{node.get('name') or ''}:{node.get('fstype') or ''}:"
                            f"{node.get('parttype') or ''}:{node.get('size') or ''}:"
                            f"{node.get('mountpoint') or ''}"
                        )
                        children = node.get("children")
                        if isinstance(children, list):
                            _collect_blk(children)

                bdevs = ldata.get("blockdevices")
                if isinstance(bdevs, list):
                    _collect_blk(bdevs)
                if part_descriptors:
                    p_digest = _short_hash(part_descriptors)
                    meta["partitions"] = {"count": len(part_descriptors)}
                    findings.append(
                        Finding(
                            id=f"hardening:linux:partitions-baseline:{p_digest}",
                            category="hardening",
                            severity=Severity.INFO,
                            title=f"Disk partitions baseline ({len(part_descriptors)} block entry(s), hash {p_digest})",
                            detail=", ".join(sorted(part_descriptors)[:8]),
                            remediation="Any partition layout change will appear in --diff.",
                            source="lsblk",
                        )
                    )
            except (json.JSONDecodeError, ValueError, TypeError):
                pass

    # Governance, Domain/MDM detection & PAM password policy
    gov_meta: dict = {}
    if which("realm"):
        tools.append("realm")
        rres = run_cmd(["realm", "list"], timeout=6)
        if rres.returncode == 0 and rres.stdout.strip():
            gov_meta["domain_joined"] = True
            gov_meta["realm_info"] = rres.stdout.strip().splitlines()[0].strip()
        else:
            gov_meta["domain_joined"] = False

    sssd_conf = Path("/etc/sssd/sssd.conf")
    gov_meta["sssd_configured"] = sssd_conf.exists()
    if sssd_conf.exists() and "domain_joined" not in gov_meta:
        gov_meta["domain_joined"] = True

    mgmt_agents = [agent for agent in ("ansible", "salt-minion", "puppet", "fleetd") if which(agent)]
    gov_meta["mgmt_agents"] = mgmt_agents

    pwquality = Path("/etc/security/pwquality.conf")
    if pwquality.is_file():
        try:
            for ln in pwquality.read_text(encoding="utf-8", errors="replace").splitlines():
                st = ln.strip()
                if not st or st.startswith("#"):
                    continue
                m = re.match(r"^\s*minlen\s*=\s*(\d+)", st)
                if m:
                    minlen = int(m.group(1))
                    gov_meta["pam_minlen"] = minlen
                    if minlen < 8:
                        findings.append(
                            Finding(
                                id="hardening:linux:pam-weak-minlen",
                                category="hardening",
                                severity=Severity.LOW,
                                title=f"Weak PAM minimum password length (minlen={minlen})",
                                detail=f"/etc/security/pwquality.conf sets minlen = {minlen} (< 8).",
                                remediation="Set minlen = 12 (or >= 8) in /etc/security/pwquality.conf.",
                                source="/etc/security/pwquality.conf",
                            )
                        )
                    break
        except (OSError, ValueError):
            pass

    login_defs = Path("/etc/login.defs")
    if login_defs.is_file():
        try:
            for ln in login_defs.read_text(encoding="utf-8", errors="replace").splitlines():
                st = ln.strip()
                if not st or st.startswith("#"):
                    continue
                m = re.match(r"^\s*PASS_MAX_DAYS\s+(\d+)", st)
                if m:
                    gov_meta["pass_max_days"] = int(m.group(1))
                    break
        except (OSError, ValueError):
            pass

    meta["governance"] = gov_meta
    findings.append(
        Finding(
            id="hardening:linux:governance-posture",
            category="hardening",
            severity=Severity.INFO,
            title="Linux domain, MDM & password policy posture",
            detail=(
                f"DomainJoined={gov_meta.get('domain_joined', False)}, "
                f"SSSD={gov_meta.get('sssd_configured', False)}, "
                f"Agents={','.join(mgmt_agents) or 'none'}, "
                f"PAM minlen={gov_meta.get('pam_minlen', 'unset')}, "
                f"PASS_MAX_DAYS={gov_meta.get('pass_max_days', 'unset')}"
            ),
            remediation="Informational baseline for identity and policy management.",
            source="linux-governance",
        )
    )

    # Optional OpenSCAP compliance scan
    if cfg.get("run_openscap", False):
        if not which("oscap"):
            findings.append(
                Finding(
                    id="hardening:linux:openscap-missing",
                    category="hardening",
                    severity=Severity.NOT_INSTALLED,
                    title="OpenSCAP (oscap) scanner is not installed",
                    detail="oscap binary was not found on PATH.",
                    remediation="Install OpenSCAP scanner and scap-security-guide package (e.g. apt install libopenscap8 ssg-base ssg-debderived) for CIS/SCAP compliance.",
                    source="oscap",
                )
            )
        else:
            tools.append("oscap")
            ssg_dir = Path("/usr/share/xml/scap/ssg/content")
            datastreams = sorted(ssg_dir.glob("*-ds.xml")) if ssg_dir.is_dir() else []
            if not datastreams:
                findings.append(
                    Finding(
                        id="hardening:linux:openscap-no-datastream",
                        category="hardening",
                        severity=Severity.INFO,
                        title="OpenSCAP SCAP Security Guide datastream not found",
                        detail=f"No *-ds.xml datastream found under {ssg_dir}.",
                        remediation="Install scap-security-guide content (e.g. ssg-base / scap-security-guide) to provide SCAP benchmarks.",
                        source="oscap",
                    )
                )
            else:
                ds_path = datastreams[0]
                profile_id: str | None = None
                info_res = run_cmd(["oscap", "info", "--profiles", str(ds_path)], timeout=10)
                if info_res.returncode == 0 and info_res.stdout:
                    profile_lines = [ln.strip() for ln in info_res.stdout.splitlines() if ":" in ln]
                    for ln in profile_lines:
                        pid = ln.split(":", 1)[0].strip()
                        if "standard" in pid.lower():
                            profile_id = pid
                            break
                    if not profile_id and profile_lines:
                        profile_id = profile_lines[0].split(":", 1)[0].strip()
                eval_cmd = ["oscap", "xccdf", "eval"]
                if profile_id:
                    eval_cmd.extend(["--profile", profile_id])
                eval_cmd.append(str(ds_path))
                oscap_res = run_cmd(eval_cmd, timeout=45)
                parsed = _parse_openscap_output(oscap_res.stdout)
                meta.setdefault("compliance_scanners", {})["openscap"] = {
                    "datastream": ds_path.name,
                    "profile": profile_id or "default",
                    **parsed,
                }
                if oscap_res.timed_out and parsed["pass"] == 0 and parsed["fail"] == 0:
                    findings.append(
                        Finding(
                            id="hardening:linux:openscap-summary",
                            category="hardening",
                            severity=Severity.INFO,
                            title="OpenSCAP compliance audit timed out",
                            detail=f"Datastream: {ds_path.name}, Profile: {profile_id or 'default'}",
                            remediation="Run oscap xccdf eval manually with a narrower profile if needed.",
                            source="oscap",
                        )
                    )
                else:
                    fail_cnt = int(parsed["fail"])
                    pass_cnt = int(parsed["pass"])
                    failed_list = parsed["failed_rules"] if isinstance(parsed["failed_rules"], list) else []
                    detail_parts = [f"Datastream: {ds_path.name}", f"Profile: {profile_id or 'default'}"]
                    if failed_list:
                        detail_parts.append(f"Failed rules (sample): {'; '.join(failed_list)}")
                    findings.append(
                        Finding(
                            id="hardening:linux:openscap-summary",
                            category="hardening",
                            severity=Severity.MEDIUM if fail_cnt > 0 else Severity.INFO,
                            title=f"OpenSCAP compliance audit: {pass_cnt} passed, {fail_cnt} failed",
                            detail=" | ".join(detail_parts),
                            remediation=(
                                "Remediate failed OpenSCAP/CIS rules listed in the finding details."
                                if fail_cnt > 0
                                else "Informational OpenSCAP compliance baseline."
                            ),
                            source="oscap",
                        )
                    )

    # MAC (SELinux / AppArmor) status
    selinux_enforce = ""
    selinux_path = Path("/sys/fs/selinux/enforce")
    if selinux_path.is_file():
        try:
            selinux_enforce = selinux_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pass
    getenforce_out = ""
    if which("getenforce"):
        tools.append("getenforce")
        ge_res = run_cmd(["getenforce"], timeout=4)
        if ge_res.returncode == 0:
            getenforce_out = ge_res.stdout.strip()
    apparmor_enabled = ""
    aa_path = Path("/sys/module/apparmor/parameters/enabled")
    if aa_path.is_file():
        try:
            apparmor_enabled = aa_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pass
    aa_status_out = ""
    if which("aa-status"):
        tools.append("aa-status")
        aa_res = run_cmd(["aa-status"], timeout=4)
        if aa_res.stdout.strip():
            aa_status_out = aa_res.stdout
    mac_res = _parse_linux_mac_status(selinux_enforce, getenforce_out, apparmor_enabled, aa_status_out)
    meta["mac_status"] = mac_res
    if not mac_res["enforcing"]:
        findings.append(
            Finding(
                id="hardening:linux:no-mac-enforcing",
                category="hardening",
                severity=Severity.MEDIUM,
                title=f"No Mandatory Access Control (MAC) enforcing ({mac_res['engine']}: {mac_res['mode']})",
                detail=f"Detected MAC engine={mac_res['engine']}, mode={mac_res['mode']}.",
                remediation="Enable and enforce AppArmor (aa-enforce /etc/apparmor.d/*) or SELinux (setenforce 1 / SELINUX=enforcing).",
                source="MAC",
            )
        )
    elif mac_res["engine"] == "AppArmor":
        proc_confinement: list[tuple[str, str]] = []
        proc_root = Path("/proc")
        if proc_root.is_dir():
            try:
                for pdir in proc_root.iterdir():
                    if not pdir.name.isdigit():
                        continue
                    try:
                        comm = (pdir / "comm").read_text(encoding="utf-8", errors="replace").strip()
                        attr_cur = (pdir / "attr" / "current").read_text(encoding="utf-8", errors="replace").strip()
                        proc_confinement.append((comm, attr_cur))
                    except OSError:
                        continue
            except OSError:
                pass
        aa_cov = _parse_apparmor_coverage(aa_status_out, proc_confinement)
        meta["mac_coverage"] = aa_cov
        if aa_cov["unconfined_services"]:
            findings.append(
                Finding(
                    id="hardening:linux:apparmor-unconfined-services",
                    category="hardening",
                    severity=Severity.LOW,
                    title=f"AppArmor active, but {len(aa_cov['unconfined_services'])} running daemon(s) are unconfined",
                    detail=(
                        f"Unconfined services: {', '.join(aa_cov['unconfined_services'][:10])} "
                        f"(profiles enforce={aa_cov['profiles_enforce']}, complain={aa_cov['profiles_complain']})."
                    ),
                    remediation=(
                        "Install extra community profiles (`sudo apt install apparmor-profiles apparmor-profiles-extra`) "
                        "or create profiles for exposed services, then enforce via `sudo aa-enforce /etc/apparmor.d/<profile>`."
                    ),
                    source="AppArmor",
                )
            )
        if aa_cov["profiles_complain"] > 0 or aa_cov["unconfined_with_profile"] > 0:
            findings.append(
                Finding(
                    id="hardening:linux:apparmor-complain-profiles",
                    category="hardening",
                    severity=Severity.LOW,
                    title=(
                        f"AppArmor has {aa_cov['profiles_complain']} complain profile(s) / "
                        f"{aa_cov['unconfined_with_profile']} unconfined daemon(s) with profile"
                    ),
                    detail=(
                        f"Loaded={aa_cov['profiles_loaded']}, Enforce={aa_cov['profiles_enforce']}, "
                        f"Complain={aa_cov['profiles_complain']}, UnconfinedWithProfile={aa_cov['unconfined_with_profile']}."
                    ),
                    remediation="Switch complain-mode profiles to enforce (`sudo aa-enforce /etc/apparmor.d/<profile>`) and restart unconfined services.",
                    source="AppArmor",
                )
            )
    elif mac_res["engine"] == "SELinux":
        ps_ez_out = ""
        permissive_out = ""
        sebool_out = ""
        if which("ps"):
            pz = run_cmd(["ps", "-eZ"], timeout=5)
            if pz.returncode == 0:
                ps_ez_out = pz.stdout
        if which("semanage"):
            sm = run_cmd(["semanage", "permissive", "-l"], timeout=5)
            if sm.returncode == 0:
                permissive_out = sm.stdout
        if which("getsebool"):
            gb = run_cmd(["getsebool", "-a"], timeout=5)
            if gb.returncode == 0:
                sebool_out = gb.stdout
        se_cov = _parse_selinux_coverage(ps_ez_out, permissive_out, sebool_out)
        meta["mac_coverage"] = se_cov
        gap_parts: list[str] = []
        if se_cov["unconfined_services"]:
            gap_parts.append(f"unconfined_service_t daemons: {', '.join(se_cov['unconfined_services'][:8])}")
        if se_cov["permissive_domains"]:
            gap_parts.append(f"permissive domains: {', '.join(se_cov['permissive_domains'][:8])}")
        if se_cov["risky_booleans"]:
            gap_parts.append(f"risky booleans ON: {', '.join(se_cov['risky_booleans'][:8])}")
        if gap_parts:
            findings.append(
                Finding(
                    id="hardening:linux:selinux-coverage-gaps",
                    category="hardening",
                    severity=Severity.LOW,
                    title="SELinux is Enforcing, but service confinement gaps were detected",
                    detail=" | ".join(gap_parts),
                    remediation=(
                        "Assign proper SELinux types/labels (`restorecon -Rv`) to unconfined daemons, "
                        "re-enforce permissive domains (`semanage permissive -d <domain>`), and disable risky booleans (`setsebool -P <bool> off`)."
                    ),
                    source="SELinux",
                )
            )

    # GTFOBins SUID/SGID binary audit
    if which("find"):
        tools.append("find")
        suid_res = run_cmd(
            ["find", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "-maxdepth", "2", "-perm", "/6000"],
            timeout=8,
        )
        if suid_res.stdout.strip():
            gtfo_suid = _find_gtfobins_suid(suid_res.stdout.splitlines())
            meta["gtfobins_suid"] = gtfo_suid
            if gtfo_suid:
                findings.append(
                    Finding(
                        id="hardening:linux:gtfobins-suid",
                        category="hardening",
                        severity=Severity.HIGH,
                        title=f"{len(gtfo_suid)} GTFOBins binary/binaries with SUID/SGID bit set",
                        detail=", ".join(gtfo_suid),
                        remediation="Remove unnecessary SUID/SGID bits (sudo chmod u-s,g-s <path>) and audit against GTFOBins privilege-escalation risks.",
                        source="find",
                    )
                )

    # Dangerous NOPASSWD sudoers rules
    sudoers_chunks: list[str] = []
    sudoers_main = Path("/etc/sudoers")
    if sudoers_main.is_file():
        try:
            sudoers_chunks.append(sudoers_main.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    sudoers_d = Path("/etc/sudoers.d")
    if sudoers_d.is_dir():
        try:
            for entry in sorted(sudoers_d.iterdir()):
                if entry.name == "README" or entry.name.endswith("~") or not entry.is_file():
                    continue
                try:
                    sudoers_chunks.append(entry.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    continue
        except OSError:
            pass
    if sudoers_chunks:
        nopasswd_hits = _parse_sudoers_nopasswd("\n".join(sudoers_chunks))
        if nopasswd_hits:
            findings.append(
                Finding(
                    id="hardening:linux:sudoers-nopasswd",
                    category="hardening",
                    severity=Severity.MEDIUM,
                    title=f"{len(nopasswd_hits)} dangerous NOPASSWD sudoers rule(s) detected",
                    detail="; ".join(nopasswd_hits),
                    remediation="Restrict NOPASSWD sudoers rules to explicit, non-GTFOBins commands rather than ALL or shell/interpreter binaries.",
                    source="/etc/sudoers",
                )
            )

    # Linux Debloat / Telemetry
    linux_debloat_items: list[str] = []
    for bin_name in ("whoopsie", "apport-bug", "ubuntu-report"):
        if which(bin_name):
            linux_debloat_items.append(bin_name)
    popcon = Path("/etc/popularity-contest.conf")
    if popcon.is_file():
        try:
            popcon_txt = popcon.read_text(encoding="utf-8", errors="replace")
            if re.search(r'^\s*PARTICIPATE\s*=\s*["\']?yes["\']?', popcon_txt, re.IGNORECASE | re.MULTILINE):
                linux_debloat_items.append("popularity-contest (PARTICIPATE=yes)")
        except OSError:
            pass
    meta["debloat"] = {
        "active_items": linux_debloat_items,
        "needs_debloat": bool(linux_debloat_items),
    }
    if linux_debloat_items:
        findings.append(
            Finding(
                id="hardening:linux:debloat-telemetry",
                category="hardening",
                severity=Severity.LOW,
                title=f"Linux telemetry/crash-reporting tools active ({len(linux_debloat_items)})",
                detail=f"Active items: {', '.join(linux_debloat_items)}",
                remediation=(
                    "Disable or remove unwanted crash/telemetry reporters (e.g., whoopsie, apport, ubuntu-report, popularity-contest) "
                    "aligned with privacy.sexy, DevSec Linux Baseline, and Lynis hardening guidance."
                ),
                source="linux-debloat",
            )
        )

    # SSH daemon hardening (/etc/ssh/sshd_config + /etc/ssh/sshd_config.d/*.conf)
    sshd_d_chunks: list[str] = []
    sshd_d_dir = Path("/etc/ssh/sshd_config.d")
    if sshd_d_dir.is_dir():
        try:
            for conf in sorted(sshd_d_dir.glob("*.conf")):
                if conf.is_file():
                    try:
                        sshd_d_chunks.append(conf.read_text(encoding="utf-8", errors="replace"))
                    except OSError:
                        continue
        except OSError:
            pass

    sshd_text_parts: list[str] = []
    included_d = False
    sshd_main = Path("/etc/ssh/sshd_config")
    if sshd_main.is_file():
        try:
            main_txt = sshd_main.read_text(encoding="utf-8", errors="replace")
            for ln in main_txt.splitlines():
                clean_ln = ln.split("#", 1)[0].strip()
                if re.match(r"^Include\s+.*sshd_config\.d", clean_ln, re.IGNORECASE) and not included_d:
                    sshd_text_parts.extend(sshd_d_chunks)
                    included_d = True
                else:
                    sshd_text_parts.append(ln)
        except OSError:
            pass
    if not included_d and sshd_d_chunks:
        sshd_text_parts.extend(sshd_d_chunks)

    if sshd_text_parts:
        sshd_res = _parse_sshd_hardening("\n".join(sshd_text_parts))
        meta["sshd_hardening"] = sshd_res
        if sshd_res.get("permit_root_login") == "yes":
            findings.append(
                Finding(
                    id="hardening:linux:sshd-root-login",
                    category="hardening",
                    severity=Severity.MEDIUM,
                    title="SSH root login is enabled (PermitRootLogin yes)",
                    detail="sshd configuration sets PermitRootLogin yes.",
                    remediation="Set 'PermitRootLogin prohibit-password' or 'no' in /etc/ssh/sshd_config and reload sshd.",
                    source="/etc/ssh/sshd_config",
                )
            )
        if sshd_res.get("password_authentication") == "yes":
            findings.append(
                Finding(
                    id="hardening:linux:sshd-password-auth",
                    category="hardening",
                    severity=Severity.LOW,
                    title="SSH password authentication is enabled (PasswordAuthentication yes)",
                    detail="sshd configuration sets PasswordAuthentication yes.",
                    remediation="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config after configuring SSH keys.",
                    source="/etc/ssh/sshd_config",
                )
            )

    # Mount hardening (/tmp & /dev/shm in /proc/mounts)
    proc_mounts = Path("/proc/mounts")
    if proc_mounts.is_file():
        try:
            mounts_txt = proc_mounts.read_text(encoding="utf-8", errors="replace")
            mount_res = _parse_linux_mount_hardening(mounts_txt)
            meta["mount_hardening"] = mount_res
            for m in mount_res:
                if m["missing"]:
                    slug = m["mount"].strip("/").replace("/", "-")
                    findings.append(
                        Finding(
                            id=f"hardening:linux:mount-opts:{slug}",
                            category="hardening",
                            severity=Severity.LOW,
                            title=f"Mount {m['mount']} is missing hardening options: {', '.join(m['missing'])}",
                            detail=f"Current mount options on {m['mount']}: {','.join(m['options']) or '(none)'}.",
                            remediation=f"Add {', '.join(m['missing'])} to {m['mount']} mount options in /etc/fstab and remount.",
                            source="/proc/mounts",
                        )
                    )
        except OSError:
            pass

    # Optional Linux AD / FreeIPA health audit
    if cfg.get("run_linux_ad_audit", False):
        ipa_bin = which("ipa-healthcheck")
        samba_bin = which("samba-tool")
        if not ipa_bin and not samba_bin:
            findings.append(
                Finding(
                    id="hardening:linux:ad-audit-missing",
                    category="hardening",
                    severity=Severity.NOT_INSTALLED,
                    title="Linux AD/FreeIPA healthcheck tool is not installed",
                    detail="Neither ipa-healthcheck nor samba-tool was found on PATH.",
                    remediation="Install freeipa-healthcheck or samba-tool on Linux domain controllers to audit AD/FreeIPA health.",
                    source="ipa-healthcheck / samba-tool",
                )
            )
        else:
            if ipa_bin:
                ad_tool = "ipa-healthcheck"
                ad_cmd = [ipa_bin, "--output-type", "json"]
            else:
                ad_tool = "samba-tool"
                ad_cmd = [samba_bin, "dbcheck"]  # type: ignore[list-item]
            tools.append(ad_tool)
            ad_res = run_cmd(ad_cmd, timeout=30)
            combined_out = ad_res.stdout if ad_res.stdout.strip() else ad_res.stderr
            if ad_res.timed_out and not combined_out.strip():
                combined_out = "Timed out after 30s"
            parsed_ad = _parse_linux_ad_audit(ad_tool, ad_res.returncode, combined_out)
            meta.setdefault("compliance_scanners", {})["linux_ad"] = parsed_ad
            healthy = bool(parsed_ad["healthy"])
            findings.append(
                Finding(
                    id="hardening:linux:ad-audit-summary",
                    category="hardening",
                    severity=Severity.INFO if healthy else Severity.MEDIUM,
                    title=(
                        f"Linux AD/FreeIPA healthcheck ({ad_tool}) passed"
                        if healthy
                        else f"Linux AD/FreeIPA healthcheck ({ad_tool}) reported {parsed_ad['errors']} error(s)"
                    ),
                    detail=parsed_ad["summary"],
                    remediation=(
                        "Informational Linux AD/FreeIPA healthcheck baseline."
                        if healthy
                        else f"Review and remediate {ad_tool} errors listed in the summary."
                    ),
                    source=ad_tool,
                )
            )

    _check_linux_aide(findings, meta, tools)
    _collect_dlp_posture("linux", findings, meta, tools)
    return findings, " + ".join(tools), meta


def _read_reg_dword(hive, subkey: str, value_name: str) -> int | None:
    import winreg  # type: ignore[import-not-found]

    try:
        with winreg.OpenKey(hive, subkey) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return int(val)
    except (FileNotFoundError, PermissionError, ValueError, TypeError):
        return None


def _reg_key_exists(hive, subkey: str) -> bool:
    import winreg  # type: ignore[import-not-found]

    try:
        with winreg.OpenKey(hive, subkey):
            return True
    except OSError:
        return False


def _count_gpo_policy_keys(hive, root_subkey: str, max_depth: int = 5, max_keys: int = 500) -> int:
    """Count registry subkeys under a Policies root that contain at least one policy value."""
    import winreg  # type: ignore[import-not-found]

    count = 0
    visited = 0

    def _walk(subkey: str, depth: int) -> None:
        nonlocal count, visited
        if depth > max_depth or visited >= max_keys:
            return
        try:
            with winreg.OpenKey(hive, subkey) as key:
                visited += 1
                num_subkeys, num_values, _ = winreg.QueryInfoKey(key)
                if depth > 0 and num_values > 0:
                    count += 1
                for idx in range(num_subkeys):
                    if visited >= max_keys:
                        break
                    try:
                        child = winreg.EnumKey(key, idx)
                        _walk(f"{subkey}\\{child}", depth + 1)
                    except OSError:
                        break
        except OSError:
            return

    _walk(root_subkey, 0)
    return count


_CHECK_WINDOWS_HARDENING_LU_CMD = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled -eq $true } "
    "| Select-Object Name, PasswordRequired, PasswordNeverExpires, @{N='Sid';E={$_.SID.Value}} "
    "| ConvertTo-Json -Compress"
)

_CHECK_WINDOWS_HARDENING_FW_CMD = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$out = @{}; "
    "try { $t = Get-Tpm -ErrorAction Stop; $out.tpm = @{ present = [bool]$t.TpmPresent; ready = [bool]$t.TpmReady } } catch {}; "
    "try { $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard -ErrorAction Stop "
    "| Select-Object -First 1 VirtualizationBasedSecurityStatus, SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus; "
    "if ($dg) { $out.dg = @{ vbs = $dg.VirtualizationBasedSecurityStatus; services = @($dg.SecurityServicesRunning); ci = $dg.CodeIntegrityPolicyEnforcementStatus; umci = $dg.UsermodeCodeIntegrityPolicyEnforcementStatus } } } catch {}; "
    "try { $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop "
    "| Select-Object -First 1 Name, CurrentClockSpeed, MaxClockSpeed; "
    "if ($cpu) { $out.cpu = @{ name = $cpu.Name; current_mhz = $cpu.CurrentClockSpeed; max_mhz = $cpu.MaxClockSpeed } } } catch {}; "
    "$out | ConvertTo-Json -Depth 4 -Compress"
)

_CHECK_WINDOWS_HARDENING_PART_CMD = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "try { Get-Partition -ErrorAction Stop "
    "| Select-Object DiskNumber, PartitionNumber, DriveLetter, Size, Type, IsHidden, IsSystem "
    "| ConvertTo-Json -Compress } catch { '[]' }"
)

_CHECK_WINDOWS_HARDENING_DEF_CMD = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$out = @{}; "
    "try { $p = Get-MpPreference -ErrorAction Stop; "
    "$out.ExclusionPath = @($p.ExclusionPath | Where-Object { $_ }); "
    "$out.ExclusionProcess = @($p.ExclusionProcess | Where-Object { $_ }); "
    "$out.ExclusionExtension = @($p.ExclusionExtension | Where-Object { $_ }); "
    "$out.AttackSurfaceReductionRules_Ids = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $_ }); "
    "$out.AttackSurfaceReductionRules_Actions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [string]$_ }); "
    "$out.EnableControlledFolderAccess = $p.EnableControlledFolderAccess } catch {}; "
    "try { $s = Get-MpComputerStatus -ErrorAction Stop; "
    "$out.IsTamperProtected = $s.IsTamperProtected } catch {}; "
    "$out | ConvertTo-Json -Depth 3 -Compress"
)


def _is_elevated() -> bool:
    """True when running as Administrator on Windows."""
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _check_windows_hardening(cfg: dict | None = None) -> tuple[list[Finding], str, dict]:
    import winreg  # type: ignore[import-not-found]

    cfg = cfg or {}

    findings: list[Finding] = []
    meta: dict = {}

    # Start the independent read-only queries now so they run concurrently with the registry
    # checks below (same args as the later run_cmd calls, which then return immediately).
    _ps = which("powershell") or which("pwsh")
    prefetch: list[tuple[list[str], int]] = []
    if which("manage-bde") and _is_elevated():
        prefetch.append((["manage-bde", "-status", "C:"], 10))
    if _ps:
        for script, tmo in (
            (_CHECK_WINDOWS_HARDENING_LU_CMD, 12),
            (_CHECK_WINDOWS_HARDENING_FW_CMD, 12),
            (_CHECK_WINDOWS_HARDENING_PART_CMD, 12),
            (_CHECK_WINDOWS_HARDENING_DEF_CMD, 10),
        ):
            prefetch.append(([_ps, "-NoProfile", "-NonInteractive", "-Command", script], tmo))
    for tool, args, tmo in (
        ("bcdedit", ["bcdedit", "/enum", "{current}"], 8),
        ("dsregcmd", ["dsregcmd", "/status"], 8),
        ("net", ["net", "accounts"], 8),
        ("auditpol", ["auditpol", "/get", "/category:*"], 6),
    ):
        if which(tool):
            prefetch.append((args, tmo))
    prefetch_cmds(prefetch)

    # 1. UAC
    uac = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    )
    meta["uac_enable_lua"] = uac
    if uac == 0:
        findings.append(
            Finding(
                id="hardening:windows:uac-disabled",
                category="hardening",
                severity=Severity.HIGH,
                title="UAC (User Account Control) is disabled",
                detail="EnableLUA = 0 in registry.",
                remediation="Re-enable UAC (EnableLUA = 1).",
                source="winreg",
            )
        )

    # 2. RDP & NLA
    rdp_deny = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    meta["rdp_disabled"] = (rdp_deny == 1)
    if rdp_deny == 0:
        nla = _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication",
        )
        if nla != 1:
            findings.append(
                Finding(
                    id="hardening:windows:rdp-no-nla",
                    category="hardening",
                    severity=Severity.HIGH,
                    title="RDP enabled without NLA (Network Level Authentication)",
                    detail=f"fDenyTSConnections=0 and UserAuthentication={nla}.",
                    remediation="Enable NLA for RDP (UserAuthentication = 1) or restrict access via VPN.",
                    source="winreg",
                )
            )

    # 3. SMBv1
    smb1 = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    )
    meta["smbv1_enabled"] = (smb1 == 1)
    if smb1 == 1:
        findings.append(
            Finding(
                id="hardening:windows:smbv1-enabled",
                category="hardening",
                severity=Severity.HIGH,
                title="Deprecated SMBv1 protocol is enabled",
                detail="LanmanServer\\Parameters\\SMB1 = 1.",
                remediation="Disable SMBv1 (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).",
                source="winreg",
            )
        )

    # 4. LSA Protection (RunAsPPL)
    lsa_ppl = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPL",
    )
    meta["lsa_run_as_ppl"] = lsa_ppl
    if lsa_ppl not in {1, 2}:
        findings.append(
            Finding(
                id="hardening:windows:lsa-ppl-off",
                category="hardening",
                severity=Severity.INFO,
                title="LSA Protection (RunAsPPL) is not enabled",
                detail="RunAsPPL missing or 0 in Control\\Lsa.",
                remediation="Consider enabling LSA Protection in Windows Security -> Core isolation.",
                source="winreg",
            )
        )

    # 5. UEFI Secure Boot
    sb = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    if sb is not None:
        meta["secure_boot_enabled"] = (sb == 1)
        if sb == 0:
            findings.append(
                Finding(
                    id="hardening:windows:secureboot-off",
                    category="hardening",
                    severity=Severity.MEDIUM,
                    title="UEFI Secure Boot is disabled",
                    detail="UEFISecureBootEnabled = 0 in registry.",
                    remediation="Enable UEFI Secure Boot in your BIOS/UEFI firmware settings.",
                    source="winreg",
                )
            )

    # 6. HVCI / Memory Integrity
    hvci = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    )
    meta["hvci_enabled"] = (hvci == 1)
    if hvci != 1:
        findings.append(
            Finding(
                id="hardening:windows:hvci-off",
                category="hardening",
                severity=Severity.LOW,
                title="Memory Integrity (HVCI) is disabled",
                detail=f"HypervisorEnforcedCodeIntegrity\\Enabled = {hvci}.",
                remediation="Enable Memory Integrity (HVCI) in Windows Security -> Device Security -> Core Isolation.",
                source="winreg",
            )
        )

    # 7. BitLocker on C:
    tools_list = ["winreg"]
    if which("manage-bde") and not _is_elevated():
        # manage-bde needs Administrator rights; unprivileged it only burns ~5s to say so.
        meta["bitlocker_c"] = "Unknown (requires Admin)"
    elif which("manage-bde"):
        tools_list.append("manage-bde")
        bres = run_cmd(["manage-bde", "-status", "C:"], timeout=10)
        bout = (bres.stdout + "\n" + bres.stderr).lower()
        if "protection on" in bout or "protection activ" in bout:
            meta["bitlocker_c"] = "On"
        elif "protection off" in bout or "protection d" in bout:
            meta["bitlocker_c"] = "Off"
            findings.append(
                Finding(
                    id="hardening:windows:bitlocker-off",
                    category="hardening",
                    severity=Severity.MEDIUM,
                    title="BitLocker protection is Off on drive C:",
                    detail="manage-bde -status C: reports Protection Off.",
                    remediation="Enable BitLocker encryption on C: in Windows Settings -> Privacy & security -> Device encryption.",
                    source="manage-bde",
                )
            )
        else:
            meta["bitlocker_c"] = "Unknown (requires Admin)"
    else:
        meta["bitlocker_c"] = "Unavailable"

    # 8. Enabled Guest account, PasswordRequired=False, or PasswordNeverExpires=True
    ps_exe = which("powershell") or which("pwsh")
    if ps_exe:
        lu_cmd = _CHECK_WINDOWS_HARDENING_LU_CMD
        lu_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", lu_cmd], timeout=12)
        if lu_res.returncode == 0 and lu_res.stdout.strip():
            try:
                raw_u = json.loads(lu_res.stdout.strip())
                users = raw_u if isinstance(raw_u, list) else [raw_u]
                tools_list.append("Get-LocalUser")
                guest_on = False
                nopass_users: list[str] = []
                never_exp_users: list[str] = []
                for u in users:
                    if not isinstance(u, dict):
                        continue
                    uname = str(u.get("Name") or "")
                    sid = str(u.get("Sid") or "")
                    if sid.endswith("-501") or uname.lower() in {"guest", "invité"}:
                        guest_on = True
                    if u.get("PasswordRequired") is False and not sid.endswith("-501"):
                        nopass_users.append(uname)
                    if u.get("PasswordNeverExpires") is True and uname:
                        never_exp_users.append(uname)
                meta["guest_account_enabled"] = guest_on
                if guest_on:
                    findings.append(
                        Finding(
                            id="hardening:windows:guest-enabled",
                            category="hardening",
                            severity=Severity.HIGH,
                            title="Windows local Guest account is enabled",
                            detail="Built-in Guest account (SID *-501) is active.",
                            remediation="Disable the local Guest account (Disable-LocalUser -Name Guest).",
                            source="Get-LocalUser",
                        )
                    )
                if nopass_users:
                    findings.append(
                        Finding(
                            id="hardening:windows:nopass-local-users",
                            category="hardening",
                            severity=Severity.HIGH,
                            title=f"Enabled Windows account(s) without password requirement: {', '.join(nopass_users)}",
                            detail="Local account(s) reported PasswordRequired=False.",
                            remediation="Require passwords on all enabled local accounts (net user <name> /passwordreq:yes).",
                            source="Get-LocalUser",
                        )
                    )
                if never_exp_users:
                    findings.append(
                        Finding(
                            id="hardening:win:password-never-expires",
                            category="hardening",
                            severity=Severity.LOW,
                            title=f"Enabled local account(s) set to PasswordNeverExpires: {', '.join(never_exp_users)}",
                            detail="Enabled local user account(s) have PasswordNeverExpires=True.",
                            remediation="Review whether password expiration should be enabled (Set-LocalUser -Name <user> -PasswordNeverExpires $false).",
                            source="Get-LocalUser",
                        )
                    )
            except (json.JSONDecodeError, ValueError):
                pass

    # 9. Boot Configuration Data (bcdedit)
    boot_meta: dict = {}
    if which("bcdedit"):
        bcd_res = run_cmd(["bcdedit", "/enum", "{current}"], timeout=8)
        if bcd_res.returncode == 0 and bcd_res.stdout.strip():
            tools_list.append("bcdedit")
            bcd = _parse_bcdedit_output(bcd_res.stdout)
            boot_meta["bcdedit"] = bcd
            if bcd.get("testsigning") is True:
                findings.append(
                    Finding(
                        id="hardening:win:bcd-testsigning",
                        category="hardening",
                        severity=Severity.HIGH,
                        title="Windows Test Signing (testsigning) is enabled",
                        detail="bcdedit /enum {current} reports testsigning = Yes, permitting self-signed kernel drivers.",
                        remediation="Disable test signing if not actively developing drivers: bcdedit /set testsigning off",
                        source="bcdedit",
                    )
                )
            if bcd.get("nointegritychecks") is True:
                findings.append(
                    Finding(
                        id="hardening:win:bcd-nointegritychecks",
                        category="hardening",
                        severity=Severity.CRITICAL,
                        title="Driver signature enforcement disabled (nointegritychecks)",
                        detail="bcdedit /enum {current} reports nointegritychecks = Yes, bypassing kernel integrity checks.",
                        remediation="Re-enable driver signature enforcement: bcdedit /set nointegritychecks off",
                        source="bcdedit",
                    )
                )
            if bcd.get("debug") is True:
                findings.append(
                    Finding(
                        id="hardening:win:bcd-debug",
                        category="hardening",
                        severity=Severity.MEDIUM,
                        title="Windows kernel debugging (bcdedit debug) is enabled",
                        detail="bcdedit /enum {current} reports debug = Yes.",
                        remediation="Disable kernel debugging unless actively debugging: bcdedit /debug off",
                        source="bcdedit",
                    )
                )

    # 10. TPM 2.0, VBS/Credential Guard, Kernel DMA Protection, CPU clock & Partitions
    dma_allowed_buses = _reg_key_exists(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DmaSecurity\AllowedBuses",
    )
    vbs_reg = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
        "EnableVirtualizationBasedSecurity",
    )
    boot_meta["dma_protection"] = dma_allowed_buses

    if ps_exe:
        fw_cmd = _CHECK_WINDOWS_HARDENING_FW_CMD
        fw_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", fw_cmd], timeout=12)
        if fw_res.returncode == 0 and fw_res.stdout.strip():
            try:
                fw_data = json.loads(fw_res.stdout.strip())
                if isinstance(fw_data, dict):
                    tpm_info = fw_data.get("tpm")
                    if isinstance(tpm_info, dict):
                        tpm_present = bool(tpm_info.get("present"))
                        tpm_ready = bool(tpm_info.get("ready"))
                        boot_meta["tpm_present"] = tpm_present
                        boot_meta["tpm_ready"] = tpm_ready
                        if not tpm_present or not tpm_ready:
                            findings.append(
                                Finding(
                                    id="hardening:win:tpm-not-ready",
                                    category="hardening",
                                    severity=Severity.LOW,
                                    title="TPM 2.0 is absent or not ready",
                                    detail=f"TpmPresent={tpm_present}, TpmReady={tpm_ready}.",
                                    remediation="Enable and initialize TPM 2.0 in UEFI firmware and tpm.msc.",
                                    source="Get-Tpm",
                                )
                            )

                    dg_info = fw_data.get("dg")
                    if isinstance(dg_info, dict):
                        boot_meta["vbs_status"] = dg_info.get("vbs")
                        svcs = dg_info.get("services") or []
                        if not isinstance(svcs, list):
                            svcs = [svcs]
                        boot_meta["credential_guard"] = 1 in svcs
                        meta.setdefault("defender_hardening", {})["wdac_status"] = _normalize_wdac_status(
                            dg_info.get("ci"),
                            dg_info.get("umci"),
                        )
                    elif vbs_reg is not None:
                        boot_meta["vbs_status"] = vbs_reg
                        boot_meta["credential_guard"] = None

                    cpu_info = fw_data.get("cpu")
                    if isinstance(cpu_info, dict):
                        boot_meta["cpu_clock_info"] = cpu_info
            except (json.JSONDecodeError, ValueError, TypeError):
                pass

        part_cmd = _CHECK_WINDOWS_HARDENING_PART_CMD
        part_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", part_cmd], timeout=12)
        if part_res.returncode == 0 and part_res.stdout.strip():
            try:
                raw_parts = json.loads(part_res.stdout.strip())
                parts = raw_parts if isinstance(raw_parts, list) else ([raw_parts] if isinstance(raw_parts, dict) else [])
                parts = [p for p in parts if isinstance(p, dict)]
                if parts:
                    hidden_count = sum(1 for p in parts if bool(p.get("IsHidden")))
                    has_efi = any(
                        "system" in str(p.get("Type") or "").lower() or bool(p.get("IsSystem"))
                        for p in parts
                    )
                    has_recovery = any("recovery" in str(p.get("Type") or "").lower() for p in parts)
                    meta["partitions"] = {
                        "count": len(parts),
                        "hidden_count": hidden_count,
                        "has_efi": has_efi,
                        "has_recovery": has_recovery,
                    }
                    descriptors = [
                        f"{p.get('DiskNumber', '')}:{p.get('PartitionNumber', '')}:"
                        f"{p.get('Type', '')}:{p.get('Size', '')}:{bool(p.get('IsHidden'))}"
                        for p in parts
                    ]
                    p_digest = _short_hash(descriptors)
                    findings.append(
                        Finding(
                            id=f"hardening:win:partitions-baseline:{p_digest}",
                            category="hardening",
                            severity=Severity.INFO,
                            title=f"Disk partitions baseline ({len(parts)} partition(s), {hidden_count} hidden, hash {p_digest})",
                            detail=f"EFI={has_efi}, Recovery={has_recovery}",
                            remediation="Any partition layout change will appear in --diff.",
                            source="Get-Partition",
                        )
                    )
            except (json.JSONDecodeError, ValueError, TypeError):
                pass

    if "vbs_status" not in boot_meta and vbs_reg is not None:
        boot_meta["vbs_status"] = vbs_reg
    boot_meta.setdefault("credential_guard", None)
    meta["boot"] = boot_meta
    findings.append(
        Finding(
            id="hardening:win:boot-firmware-posture",
            category="hardening",
            severity=Severity.INFO,
            title="Boot & firmware security posture",
            detail=(
                f"SecureBoot={meta.get('secure_boot_enabled', 'Unknown')}, "
                f"TPM(present={boot_meta.get('tpm_present', 'N/A')}, ready={boot_meta.get('tpm_ready', 'N/A')}), "
                f"VBS={boot_meta.get('vbs_status', 'Unknown')}, "
                f"CredentialGuard={boot_meta.get('credential_guard', 'Unknown')}, "
                f"DMAProtection={boot_meta.get('dma_protection', False)}"
            ),
            remediation="Informational baseline for firmware, boot integrity, and virtualization security.",
            source="PowerShell + winreg",
        )
    )

    # 11. Governance: dsregcmd, GPO policies, Family Safety & net accounts
    gov_meta: dict = {}
    if which("dsregcmd"):
        dres = run_cmd(["dsregcmd", "/status"], timeout=8)
        if dres.returncode == 0 and dres.stdout.strip():
            tools_list.append("dsregcmd")
            gov_meta.update(_parse_dsregcmd_output(dres.stdout))

    gpo_count = _count_gpo_policy_keys(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies")
    gov_meta["gpo_policy_keys"] = gpo_count

    wpc_start = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\WpcMonSvc",
        "Start",
    )
    pc_users_exists = _reg_key_exists(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Parental Controls\Users",
    )
    if pc_users_exists or wpc_start == 2:
        parental_status = "Configured"
    elif wpc_start == 3:
        parental_status = "Available (Manual)"
    elif wpc_start == 4:
        parental_status = "Disabled"
    else:
        parental_status = "Not present"
    gov_meta["parental_controls"] = parental_status

    if which("net"):
        nres = run_cmd(["net", "accounts"], timeout=8)
        if nres.returncode == 0 and nres.stdout.strip():
            tools_list.append("net accounts")
            na = _parse_net_accounts(nres.stdout)
            gov_meta["password_policy"] = na
            if na.get("min_password_len") == 0:
                findings.append(
                    Finding(
                        id="hardening:win:min-password-len-zero",
                        category="hardening",
                        severity=Severity.LOW,
                        title="Windows minimum password length is 0",
                        detail="net accounts reports minimum password length = 0, allowing weak or empty local passwords.",
                        remediation="Configure a minimum password length (e.g., net accounts /minpwlen:8 or Local Security Policy).",
                        source="net accounts",
                    )
                )

    gov_meta.setdefault("domain_joined", bool(gov_meta.get("DomainJoined")))
    meta["governance"] = gov_meta
    join_modes = [
        label
        for key, label in (
            ("DomainJoined", "AD Domain"),
            ("AzureAdJoined", "Entra ID"),
            ("EnterpriseJoined", "Enterprise"),
            ("WorkplaceJoined", "Workplace"),
        )
        if gov_meta.get(key) is True
    ]
    join_str = "+".join(join_modes) if join_modes else "Workgroup"
    mdm_str = str(gov_meta.get("MDMUrl") or "None")
    findings.append(
        Finding(
            id="hardening:win:governance-posture",
            category="hardening",
            severity=Severity.INFO,
            title="Windows domain, MDM, GPO & Family Safety posture",
            detail=(
                f"Join={join_str}, MDM={mdm_str}, "
                f"GPO policy keys={gpo_count}, FamilySafety={parental_status}"
            ),
            remediation="Informational baseline for device management and policy governance.",
            source="dsregcmd + winreg",
        )
    )

    # 12. Optional HardeningKitty compliance audit
    if cfg.get("run_hardeningkitty", False):
        hk_available = False
        if ps_exe:
            hk_chk = run_cmd(
                [
                    ps_exe,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "if (Get-Module -ListAvailable -Name HardeningKitty) { 'INSTALLED' }",
                ],
                timeout=15,
            )
            hk_available = hk_chk.returncode == 0 and "INSTALLED" in hk_chk.stdout
        if not hk_available:
            findings.append(
                Finding(
                    id="hardening:win:hardeningkitty-missing",
                    category="hardening",
                    severity=Severity.NOT_INSTALLED,
                    title="HardeningKitty PowerShell module is not installed",
                    detail="Get-Module -ListAvailable HardeningKitty returned no module.",
                    remediation="Install HardeningKitty PowerShell module (https://github.com/scipag/HardeningKitty) to run Microsoft/CIS baseline compliance checks.",
                    source="PowerShell",
                )
            )
        else:
            tools_list.append("HardeningKitty")
            hk_cmd = (
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
                "Import-Module HardeningKitty -ErrorAction Stop; "
                "Invoke-HardeningKitty -Mode Audit -SkipMachineInformation"
            )
            hk_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", hk_cmd], timeout=45)
            hk_counts = _parse_hardeningkitty_output(hk_res.stdout)
            meta.setdefault("compliance_scanners", {})["hardeningkitty"] = hk_counts
            if hk_res.timed_out and hk_counts["total"] == 0:
                findings.append(
                    Finding(
                        id="hardening:win:hardeningkitty-summary",
                        category="hardening",
                        severity=Severity.INFO,
                        title="HardeningKitty compliance audit timed out",
                        detail="Invoke-HardeningKitty exceeded the 45s timeout without summary output.",
                        remediation="Run Invoke-HardeningKitty -Mode Audit manually if a full baseline report is required.",
                        source="HardeningKitty",
                    )
                )
            else:
                has_med_high = hk_counts["high"] > 0 or hk_counts["medium"] > 0
                findings.append(
                    Finding(
                        id="hardening:win:hardeningkitty-summary",
                        category="hardening",
                        severity=Severity.MEDIUM if has_med_high else Severity.INFO,
                        title=(
                            f"HardeningKitty audit: {hk_counts['passed']} passed, "
                            f"{hk_counts['low']} low, {hk_counts['medium']} medium, {hk_counts['high']} high"
                        ),
                        detail=(
                            f"Total checks parsed: {hk_counts['total']} "
                            f"(Passed={hk_counts['passed']}, Low={hk_counts['low']}, "
                            f"Medium={hk_counts['medium']}, High={hk_counts['high']})."
                        ),
                        remediation=(
                            "Review Medium and High HardeningKitty findings and align system settings with the Microsoft/CIS baseline."
                            if has_med_high
                            else "Informational HardeningKitty compliance baseline."
                        ),
                        source="HardeningKitty",
                    )
                )

    # 13. Optional PingCastle AD healthcheck (Active Directory domain-joined hosts ONLY)
    if cfg.get("run_pingcastle", False):
        if not bool((meta.get("governance") or {}).get("domain_joined")):
            findings.append(
                Finding(
                    id="hardening:win:pingcastle-skipped-workgroup",
                    category="hardening",
                    severity=Severity.INFO,
                    title="PingCastle skipped on standalone Workgroup PC",
                    detail="PingCastle audits Active Directory domains and requires a domain-joined host.",
                    remediation="No action required on standalone hosts; run PingCastle from an AD domain-joined host.",
                    source="PingCastle",
                )
            )
        else:
            pc_exe = which("PingCastle") or which("PingCastle.exe")
            if not pc_exe:
                findings.append(
                    Finding(
                        id="hardening:win:pingcastle-missing",
                        category="hardening",
                        severity=Severity.NOT_INSTALLED,
                        title="PingCastle is not installed",
                        detail="PingCastle.exe was not found on PATH.",
                        remediation="Place PingCastle.exe on PATH to enable Active Directory domain health checks.",
                        source="PingCastle",
                    )
                )
            else:
                tools_list.append("PingCastle")
                with tempfile.TemporaryDirectory() as tmp_dir:
                    pc_res = run_cmd([pc_exe, "--healthcheck", "--no-enum-limit"], timeout=45, cwd=tmp_dir)
                    pc_summary = _parse_pingcastle_summary(pc_res.stdout, report_dir=tmp_dir)
                meta.setdefault("compliance_scanners", {})["pingcastle"] = pc_summary
                score = pc_summary.get("global_score")
                if score is not None and score >= 75:
                    pc_sev = Severity.HIGH
                elif score is not None and score >= 30:
                    pc_sev = Severity.MEDIUM
                else:
                    pc_sev = Severity.INFO
                findings.append(
                    Finding(
                        id="hardening:win:pingcastle-summary",
                        category="hardening",
                        severity=pc_sev,
                        title=(
                            f"PingCastle AD healthcheck global risk score: {score}"
                            if score is not None
                            else "PingCastle AD healthcheck completed (score unavailable)"
                        ),
                        detail=(
                            f"GlobalScore={pc_summary.get('global_score')}, "
                            f"StaleObjects={pc_summary.get('stale_objects')}, "
                            f"PrivilegedAccounts={pc_summary.get('privileged_accounts')}, "
                            f"Trusts={pc_summary.get('trusts')}"
                        ),
                        remediation=(
                            "Prioritize PingCastle high-risk Active Directory remediation items (stale objects, privileged groups, trusts)."
                            if (score is not None and score >= 30)
                            else "Informational PingCastle Active Directory healthcheck baseline."
                        ),
                        source="PingCastle",
                    )
                )

    # 14. Debloat & Telemetry (winreg)
    debloat_res = _evaluate_win_debloat(
        {
            "allow_telemetry": _read_reg_dword(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry",
            ),
            "diagtrack_start": _read_reg_dword(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\DiagTrack",
                "Start",
            ),
            "advertising_id": _read_reg_dword(
                winreg.HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
                "Enabled",
            ),
            "disable_consumer_features": _read_reg_dword(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
                "DisableWindowsConsumerFeatures",
            ),
        }
    )
    meta["debloat"] = debloat_res
    if debloat_res["needs_debloat"]:
        findings.append(
            Finding(
                id="hardening:win:debloat-telemetry",
                category="hardening",
                severity=Severity.LOW,
                title=f"Windows telemetry & bloatware settings active ({debloat_res['active_count']} item(s))",
                detail="; ".join(debloat_res["active_items"]),
                remediation=(
                    "Restrict telemetry (AllowTelemetry=0), disable DiagTrack (Start=4), disable Advertising ID, "
                    "and set DisableWindowsConsumerFeatures=1 via Group Policy or privacy.sexy / WinUtil baselines."
                ),
                source="winreg",
            )
        )

    # 15. Microsoft Defender Anti-Evasion (Exclusions, Tamper Protection, ASR)
    if ps_exe:
        def_cmd = _CHECK_WINDOWS_HARDENING_DEF_CMD
        def_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", def_cmd], timeout=10)
        if def_res.returncode == 0 and def_res.stdout.strip():
            try:
                raw_def = json.loads(def_res.stdout.strip())
            except (json.JSONDecodeError, ValueError, TypeError):
                raw_def = None
            if isinstance(raw_def, dict) and raw_def:
                tools_list.append("Get-MpPreference")
                def_prefs = _parse_defender_evasion_prefs(raw_def)
                exclusions = def_prefs["exclusions"]
                def_allowlist = cfg.get("defender_exclusions_allowlist", [])
                unapproved_excl, approved_excl = _filter_defender_exclusions(exclusions, def_allowlist)
                def_prefs["unapproved_exclusions"] = unapproved_excl
                def_prefs["allowlisted_exclusions"] = approved_excl
                meta.setdefault("defender_hardening", {}).update(def_prefs)
                if unapproved_excl:
                    excl_preview = ", ".join(unapproved_excl[:8])
                    if len(unapproved_excl) > 8:
                        excl_preview += f" (+{len(unapproved_excl) - 8} more)"
                    detail_txt = f"Exclusions: {excl_preview}"
                    if approved_excl:
                        detail_txt += f"\nAllowlisted in config.json: {len(approved_excl)}"
                    findings.append(
                        Finding(
                            id="hardening:win:defender-exclusions",
                            category="hardening",
                            severity=Severity.MEDIUM,
                            title=f"Microsoft Defender has {len(unapproved_excl)} {'unapproved ' if approved_excl else 'active '}exclusion(s)",
                            detail=detail_txt,
                            remediation="Audit Defender ExclusionPath, ExclusionProcess, and ExclusionExtension entries, remove unnecessary exclusions, or add trusted paths to hardening.defender_exclusions_allowlist in config.json.",
                            source="Get-MpPreference",
                        )
                    )
                if def_prefs["tamper_protected"] is False:
                    findings.append(
                        Finding(
                            id="hardening:win:defender-tamper-off",
                            category="hardening",
                            severity=Severity.HIGH,
                            title="Microsoft Defender Tamper Protection is disabled",
                            detail="Get-MpComputerStatus reports IsTamperProtected = False.",
                            remediation="Enable Tamper Protection in Windows Security -> Virus & threat protection settings.",
                            source="Get-MpComputerStatus",
                        )
                    )
                if def_prefs["asr_rules_count"] == 0:
                    findings.append(
                        Finding(
                            id="hardening:win:defender-asr-missing",
                            category="hardening",
                            severity=Severity.LOW,
                            title="No Microsoft Defender Attack Surface Reduction (ASR) rules configured",
                            detail="AttackSurfaceReductionRules_Ids is empty (0 of 8 critical ASR rules active).",
                            remediation=(
                                "Enable key ASR rules in Block mode via PowerShell (Admin), e.g.: "
                                "Add-MpPreference -AttackSurfaceReductionRules_Ids "
                                "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2,5beb7efe-fd9a-4556-801d-275e5ffc04cc,e6db77e5-3df2-4cf1-b95a-636979351e5b "
                                "-AttackSurfaceReductionRules_Actions Enabled,Enabled,Enabled"
                            ),
                            source="Get-MpPreference",
                        )
                    )
                elif def_prefs["asr_block_count"] == 0 or def_prefs["asr_missing_critical"] or def_prefs["asr_audit_critical"]:
                    missing_c = def_prefs["asr_missing_critical"]
                    audit_c = def_prefs["asr_audit_critical"]
                    summary_parts = [
                        f"Configured={def_prefs['asr_rules_count']} (Block={def_prefs['asr_block_count']}, Audit={def_prefs['asr_audit_count']}, Disabled={def_prefs['asr_disabled_count']})"
                    ]
                    if missing_c:
                        summary_parts.append(f"Missing critical ({len(missing_c)}): {', '.join(missing_c[:4])}")
                    if audit_c:
                        summary_parts.append(f"Audit-only critical ({len(audit_c)}): {', '.join(audit_c[:4])}")
                    findings.append(
                        Finding(
                            id="hardening:win:defender-asr-partial",
                            category="hardening",
                            severity=Severity.LOW,
                            title=f"Microsoft Defender ASR coverage is partial (Block={def_prefs['asr_block_count']}, Audit={def_prefs['asr_audit_count']})",
                            detail=" | ".join(summary_parts),
                            remediation="Promote Audit rules and add missing critical ASR rules in Block mode using `Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled`.",
                            source="Get-MpPreference",
                        )
                    )
                if def_prefs["controlled_folder_access"] == "Audit":
                    findings.append(
                        Finding(
                            id="hardening:win:defender-cfa-audit",
                            category="hardening",
                            severity=Severity.LOW,
                            title="Defender Controlled Folder Access is in Audit mode (not blocking)",
                            detail="EnableControlledFolderAccess is set to AuditMode (2) rather than Enabled (1).",
                            remediation="Switch to blocking mode via `Set-MpPreference -EnableControlledFolderAccess Enabled` once legitimate apps are allowlisted.",
                            source="Get-MpPreference",
                        )
                    )

        ep_res = run_cmd(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", "Get-ProcessMitigation -System | ConvertTo-Json -Depth 3 -Compress"],
            timeout=10,
        )
        if ep_res.returncode == 0 and ep_res.stdout.strip():
            ep_info = _parse_win_exploit_protection(ep_res.stdout)
            if ep_info["checked"]:
                tools_list.append("Get-ProcessMitigation")
                meta["exploit_protection"] = ep_info
                if ep_info["disabled_controls"]:
                    findings.append(
                        Finding(
                            id="hardening:win:exploit-protection-gaps",
                            category="hardening",
                            severity=Severity.LOW,
                            title=f"Windows System Exploit Protection explicitly disables: {', '.join(ep_info['disabled_controls'])}",
                            detail="Get-ProcessMitigation -System reports disabled memory/control-flow mitigations.",
                            remediation="Re-enable system mitigations via Windows Security -> Exploit protection or `Set-ProcessMitigation -System -Enable DEP,CFG,SEHOP`.",
                            source="Get-ProcessMitigation",
                        )
                    )

    # 16. PowerShell Script Block Logging (Event 4104)
    ps_sbl = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    )
    meta["ps_scriptblock_logging"] = (ps_sbl == 1)
    if ps_sbl != 1:
        findings.append(
            Finding(
                id="hardening:win:ps-scriptblock-logging-off",
                category="hardening",
                severity=Severity.LOW,
                title="PowerShell Script Block Logging (Event 4104) is not enabled",
                detail=f"ScriptBlockLogging\\EnableScriptBlockLogging = {ps_sbl} (expected 1).",
                remediation=(
                    "Enable 'Turn on PowerShell Script Block Logging' via Group Policy "
                    "(HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging = 1)."
                ),
                source="winreg",
            )
        )

    # 17. LAN/AD Lateral-Movement Hardening
    lan_reg = {
        "smb_require_sig": _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "RequireSecuritySignature",
        ),
        "llmnr_enable_multicast": _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast",
        ),
        "ntlm_compat_level": _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            "LmCompatibilityLevel",
        ),
    }
    lan_gaps = _evaluate_win_lan_hardening(lan_reg)
    meta["lan_hardening"] = {**lan_reg, "gaps": [g["id"] for g in lan_gaps]}
    for gap in lan_gaps:
        findings.append(
            Finding(
                id=gap["id"],
                category="hardening",
                severity=Severity.LOW,
                title=gap["title"],
                detail=gap["detail"],
                remediation=gap["remediation"],
                source="winreg",
            )
        )

    # 18. Windows Advanced Audit Policy (auditpol) Readiness
    if which("auditpol"):
        ap_res = run_cmd(["auditpol", "/get", "/category:*"], timeout=6)
        if ap_res.returncode == 0 and ap_res.stdout.strip():
            ap = _parse_auditpol_output(ap_res.stdout)
            if ap["checked"]:
                tools_list.append("auditpol")
                meta["auditpol"] = ap
                if ap["disabled_count"] >= 2:
                    findings.append(
                        Finding(
                            id="hardening:win:auditpol-gaps",
                            category="hardening",
                            severity=Severity.LOW,
                            title=f"Windows Advanced Audit Policy has {ap['disabled_count']} key SOC subcategory(s) disabled",
                            detail=f"Disabled subcategories: {', '.join(ap['disabled'])}. Events 4688/5447/5157 stay empty until enabled.",
                            remediation='Enable advanced auditing via Group Policy or: auditpol /set /subcategory:"Filtering Platform Policy Change" /success:enable /failure:enable',
                            source="auditpol",
                        )
                    )

    # 19. Windows Automatic Updates (wuauserv / NoAutoUpdate GPO)
    wuauserv_start = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\wuauserv",
        "Start",
    )
    no_auto_update = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "NoAutoUpdate",
    )
    auto_updates_enabled = not (wuauserv_start == 4 or no_auto_update == 1)
    meta["auto_updates_enabled"] = auto_updates_enabled
    if not auto_updates_enabled:
        disabled_flags: list[str] = []
        if wuauserv_start == 4:
            disabled_flags.append("wuauserv Start=4")
        if no_auto_update == 1:
            disabled_flags.append("NoAutoUpdate=1")
        findings.append(
            Finding(
                id="hardening:win:auto-updates-disabled",
                category="hardening",
                severity=Severity.LOW,
                title="Windows automatic updates are disabled",
                detail=f"Automatic updates disabled by: {', '.join(disabled_flags)}.",
                remediation="Re-enable the Windows Update service (wuauserv) and remove NoAutoUpdate=1 Group Policy restriction.",
                source="winreg",
            )
        )

    _collect_dlp_posture("windows", findings, meta, tools_list)
    return findings, " + ".join(tools_list), meta


def _check_macos_hardening() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = ["stat"]
    meta: dict = {}

    if which("fdesetup"):
        tools.append("fdesetup")
        res = run_cmd(["fdesetup", "status"], timeout=10)
        out = (res.stdout + " " + res.stderr).lower()
        if "filevault is off" in out:
            meta["filevault_enabled"] = False
            findings.append(
                Finding(
                    id="hardening:macos:filevault-off",
                    category="hardening",
                    severity=Severity.HIGH,
                    title="FileVault disk encryption is disabled",
                    detail=(res.stdout or res.stderr).strip(),
                    remediation="Enable FileVault in System Settings -> Privacy & Security -> FileVault.",
                    source="fdesetup",
                )
            )
        elif "filevault is on" in out:
            meta["filevault_enabled"] = True

    if which("csrutil"):
        tools.append("csrutil")
        res = run_cmd(["csrutil", "status"], timeout=10)
        out = (res.stdout + " " + res.stderr).lower()
        if "disabled" in out:
            meta["sip_enabled"] = False
            findings.append(
                Finding(
                    id="hardening:macos:sip-disabled",
                    category="hardening",
                    severity=Severity.CRITICAL,
                    title="System Integrity Protection (SIP) is disabled",
                    detail=(res.stdout or res.stderr).strip(),
                    remediation="Boot into macOS Recovery and run csrutil enable to restore System Integrity Protection.",
                    source="csrutil",
                )
            )
        elif "enabled" in out:
            meta["sip_enabled"] = True

    if which("spctl"):
        tools.append("spctl")
        res = run_cmd(["spctl", "--status"], timeout=10)
        out = (res.stdout + " " + res.stderr).lower()
        if "assessments disabled" in out:
            meta["gatekeeper_enabled"] = False
            findings.append(
                Finding(
                    id="hardening:macos:gatekeeper-disabled",
                    category="hardening",
                    severity=Severity.HIGH,
                    title="macOS Gatekeeper is disabled",
                    detail=(res.stdout or res.stderr).strip(),
                    remediation="Enable Gatekeeper with sudo spctl --master-enable or in System Settings -> Privacy & Security.",
                    source="spctl",
                )
            )
        elif "assessments enabled" in out:
            meta["gatekeeper_enabled"] = True

    for path_str in ("/etc/ssh/sshd_config", "/etc/sudoers"):
        p = Path(path_str)
        if p.exists():
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
                if mode & 0o002:
                    findings.append(
                        Finding(
                            id=f"hardening:macos:perm:{p.name}",
                            category="hardening",
                            severity=Severity.HIGH,
                            title=f"{path_str} is world-writable ({oct(mode)})",
                            detail=f"Permissions {oct(mode)} allow unprivileged modifications.",
                            remediation=f"Restrict permissions on {path_str} (chmod 600 or 440).",
                            source=path_str,
                        )
                    )
            except OSError:
                pass

    # Debloat / Analytics & Automatic Software Updates
    macos_debloat_items: list[str] = []
    if which("defaults"):
        tools.append("defaults")
        diag_res = run_cmd(
            [
                "defaults",
                "read",
                "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory",
                "AutoSubmit",
            ],
            timeout=4,
        )
        if diag_res.returncode == 0 and diag_res.stdout.strip() == "1":
            macos_debloat_items.append("DiagnosticMessagesHistory AutoSubmit=1")

        upd_res = run_cmd(
            [
                "defaults",
                "read",
                "/Library/Preferences/com.apple.SoftwareUpdate",
                "AutomaticCheckEnabled",
            ],
            timeout=4,
        )
        upd_val = upd_res.stdout.strip()
        if upd_val == "0":
            meta["auto_updates_enabled"] = False
            findings.append(
                Finding(
                    id="hardening:macos:auto-updates-disabled",
                    category="hardening",
                    severity=Severity.LOW,
                    title="macOS automatic software update checks are disabled",
                    detail="AutomaticCheckEnabled = 0 in /Library/Preferences/com.apple.SoftwareUpdate.",
                    remediation="Enable automatic updates in System Settings -> General -> Software Update.",
                    source="defaults",
                )
            )
        elif upd_val == "1":
            meta["auto_updates_enabled"] = True
    meta["debloat"] = {
        "active_items": macos_debloat_items,
        "needs_debloat": bool(macos_debloat_items),
    }
    if macos_debloat_items:
        findings.append(
            Finding(
                id="hardening:macos:debloat-telemetry",
                category="hardening",
                severity=Severity.LOW,
                title="macOS diagnostic & analytics auto-submission is enabled",
                detail=f"Active items: {', '.join(macos_debloat_items)}",
                remediation=(
                    "Disable Share Mac Analytics / CrashReporter AutoSubmit and harden according to "
                    "mSCP, Objective-See (LuLu/KnockKnock/BlockBlock), and privacy.sexy guidance."
                ),
                source="defaults",
            )
        )

    _collect_dlp_posture("macos", findings, meta, tools)
    return findings, " + ".join(tools), meta


def run_check(config: dict) -> CheckResult:
    """Audit baseline local OS hardening settings."""
    h_cfg = config.get("hardening", {})
    if os.name == "nt":
        findings, tool_used, meta = _check_windows_hardening(h_cfg)
    elif sys.platform == "darwin":
        findings, tool_used, meta = _check_macos_hardening()
    else:
        findings, tool_used, meta = _check_linux_hardening(h_cfg)

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    if findings:
        summary = f"{len(findings)} hardening finding(s)"
    else:
        summary = "Local hardening checks passed"

    return CheckResult(
        name="hardening",
        category="hardening",
        status=status,
        summary=summary,
        tool_used=tool_used,
        available=True,
        findings=findings,
        metadata=meta,
    )
