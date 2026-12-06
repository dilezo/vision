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
import xml.etree.ElementTree as ET
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which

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


def _check_windows_hardening(cfg: dict | None = None) -> tuple[list[Finding], str, dict]:
    import winreg  # type: ignore[import-not-found]

    cfg = cfg or {}

    findings: list[Finding] = []
    meta: dict = {}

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
    if which("manage-bde"):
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
        lu_cmd = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled -eq $true } "
            "| Select-Object Name, PasswordRequired, PasswordNeverExpires, @{N='Sid';E={$_.SID.Value}} "
            "| ConvertTo-Json -Compress"
        )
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
        fw_cmd = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$out = @{}; "
            "try { $t = Get-Tpm -ErrorAction Stop; $out.tpm = @{ present = [bool]$t.TpmPresent; ready = [bool]$t.TpmReady } } catch {}; "
            "try { $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard -ErrorAction Stop "
            "| Select-Object -First 1 VirtualizationBasedSecurityStatus, SecurityServicesRunning; "
            "if ($dg) { $out.dg = @{ vbs = $dg.VirtualizationBasedSecurityStatus; services = @($dg.SecurityServicesRunning) } } } catch {}; "
            "try { $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop "
            "| Select-Object -First 1 Name, CurrentClockSpeed, MaxClockSpeed; "
            "if ($cpu) { $out.cpu = @{ name = $cpu.Name; current_mhz = $cpu.CurrentClockSpeed; max_mhz = $cpu.MaxClockSpeed } } } catch {}; "
            "$out | ConvertTo-Json -Depth 4 -Compress"
        )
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
                    elif vbs_reg is not None:
                        boot_meta["vbs_status"] = vbs_reg
                        boot_meta["credential_guard"] = None

                    cpu_info = fw_data.get("cpu")
                    if isinstance(cpu_info, dict):
                        boot_meta["cpu_clock_info"] = cpu_info
            except (json.JSONDecodeError, ValueError, TypeError):
                pass

        part_cmd = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "try { Get-Partition -ErrorAction Stop "
            "| Select-Object DiskNumber, PartitionNumber, DriveLetter, Size, Type, IsHidden, IsSystem "
            "| ConvertTo-Json -Compress } catch { '[]' }"
        )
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
                    old_cwd = os.getcwd()
                    try:
                        os.chdir(tmp_dir)
                        pc_res = run_cmd([pc_exe, "--healthcheck", "--no-enum-limit"], timeout=45)
                    finally:
                        os.chdir(old_cwd)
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
