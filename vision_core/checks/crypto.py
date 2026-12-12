"""Cryptographic exposure check: TLS 1.3, PQC (X25519MLKEM768), cert expiry, and SSH."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import ssl
import stat
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _openssl_version_tuple() -> tuple[int, int, int] | None:
    if not which("openssl"):
        return None
    res = run_cmd(["openssl", "version"], timeout=5)
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", res.stdout)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _classify_kex_list(kex_list: list[str]) -> str:
    clean = [k.strip().lower() for k in kex_list if k.strip()]
    if not clean:
        return "UNKNOWN"
    pqc_count = sum(1 for k in clean if ("mlkem768" in k or "sntrup761" in k))
    if pqc_count == 0:
        return "CLASSICAL"
    if pqc_count == len(clean):
        return "HYBRID ENFORCED"
    return "HYBRID"


def _check_tls_with_openssl(
    host: str,
    port: int,
    expect_pqc: bool,
    warn_days: int,
    crit_days: int,
    ossl_ver: tuple[int, int, int] | None,
    starttls: str = "",
) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    proto_label = f"TLS ({starttls})" if starttls else "TLS"
    base_cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host]
    if starttls:
        base_cmd.extend(["-starttls", starttls])

    res = run_cmd(base_cmd + ["-tls1_3"], timeout=10)
    output = res.stdout + "\n" + res.stderr
    if res.timed_out or ("CONNECTED" not in output and "BEGIN CERTIFICATE" not in output):
        # Fallback check without forcing -tls1_3 to see if host only speaks older TLS
        res_any = run_cmd(base_cmd, timeout=10)
        any_out = res_any.stdout + "\n" + res_any.stderr
        if "CONNECTED" not in any_out:
            findings.append(
                Finding(
                    id=f"crypto:tls:{host}:{port}:unreachable",
                    category="crypto",
                    severity=Severity.HIGH,
                    title=f"TLS target unreachable: {host}:{port}",
                    detail=(res_any.stderr or res_any.stdout).strip()[:200],
                    remediation="Verify network connectivity and confirm the service listens over TLS.",
                    source="openssl s_client",
                )
            )
            return findings, {"target": f"{host}:{port}", "protocol": proto_label, "mode": "UNREACHABLE"}
        findings.append(
            Finding(
                id=f"crypto:tls:{host}:{port}:no-tls13",
                category="crypto",
                severity=Severity.HIGH,
                title=f"TLS 1.3 not negotiated on {host}:{port}",
                detail="Connection fails with -tls1_3 but succeeds on an older protocol version.",
                remediation="Enable TLSv1.3 in your web server / reverse proxy configuration.",
                source="openssl s_client",
            )
        )
        return findings, {"target": f"{host}:{port}", "protocol": proto_label, "mode": "CLASSICAL"}

    supports_mlkem = ossl_ver is not None and ossl_ver >= (3, 5, 0)
    has_pqc = bool(re.search(r"(MLKEM|X25519MLKEM768|kyber)", output, re.IGNORECASE))
    if not supports_mlkem:
        pqc_mode = "UNKNOWN (OpenSSL < 3.5)"
    elif has_pqc:
        # Probe classical-only X25519 to distinguish HYBRID (fallback) vs HYBRID ENFORCED
        res_cls = run_cmd(base_cmd + ["-tls1_3", "-groups", "X25519"], timeout=8)
        out_cls = res_cls.stdout + "\n" + res_cls.stderr
        cls_ok = ("CONNECTED" in out_cls) and ("Cipher is (NONE)" not in out_cls) and ("handshake failure" not in out_cls.lower())
        pqc_mode = "HYBRID" if cls_ok else "HYBRID ENFORCED"
    else:
        pqc_mode = "CLASSICAL"

    if expect_pqc:
        if supports_mlkem and not has_pqc:
            findings.append(
                Finding(
                    id=f"crypto:pqc:{host}:{port}:missing",
                    category="crypto",
                    severity=Severity.HIGH,
                    title=f"PQC regression on {host}:{port} (X25519MLKEM768 missing)",
                    detail="Local OpenSSL >= 3.5 did not negotiate an ML-KEM key exchange group with target.",
                    remediation="Check target TLS configuration (ssl_ecdh_curve / server OpenSSL version).",
                    source="openssl s_client",
                )
            )
        elif not supports_mlkem:
            ver_txt = ".".join(map(str, ossl_ver)) if ossl_ver else "unknown"
            findings.append(
                Finding(
                    id=f"crypto:pqc:{host}:{port}:local-openssl-old",
                    category="crypto",
                    severity=Severity.INFO,
                    title=f"Cannot verify PQC locally for {host}:{port}",
                    detail=f"Local OpenSSL {ver_txt} (< 3.5.0) does not support X25519MLKEM768.",
                    remediation="Install OpenSSL >= 3.5 on the probe host to verify ML-KEM PQC.",
                    source="openssl version",
                )
            )

    if not starttls:
        findings.extend(_check_cert_expiry_stdlib(host, port, warn_days, crit_days))
    return findings, {"target": f"{host}:{port}", "protocol": proto_label, "mode": pqc_mode}


def _check_cert_expiry_stdlib(host: str, port: int, warn_days: int, crit_days: int) -> list[Finding]:
    findings: list[Finding] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version() or ""
                if proto and proto not in {"TLSv1.3", "TLSv1.2"}:
                    findings.append(
                        Finding(
                            id=f"crypto:tls:{host}:{port}:weak-proto",
                            category="crypto",
                            severity=Severity.HIGH,
                            title=f"Deprecated TLS protocol ({proto}) on {host}:{port}",
                            detail=f"Negotiated: {proto}",
                            remediation="Disable TLS 1.0/1.1 and enable TLS 1.3.",
                            source="python ssl",
                        )
                    )
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter") if cert else None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                    if days_left <= crit_days:
                        findings.append(
                            Finding(
                                id=f"crypto:cert:{host}:{port}:crit",
                                category="crypto",
                                severity=Severity.CRITICAL,
                                title=f"Certificate {host}:{port} expires in {days_left} day(s)",
                                detail=f"Expires: {exp.strftime('%Y-%m-%d %H:%M UTC')}",
                                remediation="Renew the certificate immediately (Certbot / ACME).",
                                source="python ssl",
                            )
                        )
                    elif days_left <= warn_days:
                        findings.append(
                            Finding(
                                id=f"crypto:cert:{host}:{port}:warn",
                                category="crypto",
                                severity=Severity.HIGH,
                                title=f"Certificate {host}:{port} expiring soon ({days_left}d)",
                                detail=f"Expires: {exp.strftime('%Y-%m-%d %H:%M UTC')}",
                                remediation="Check Certbot / ACME automatic renewal.",
                                source="python ssl",
                            )
                        )
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            Finding(
                id=f"crypto:cert:{host}:{port}:invalid",
                category="crypto",
                severity=Severity.HIGH,
                title=f"Invalid TLS certificate on {host}:{port}",
                detail=str(exc)[:200],
                remediation="Verify the certificate trust chain and SAN entries.",
                source="python ssl",
            )
        )
    except OSError as exc:
        findings.append(
            Finding(
                id=f"crypto:tls:{host}:{port}:connect-err",
                category="crypto",
                severity=Severity.HIGH,
                title=f"TLS connection failed to {host}:{port}",
                detail=str(exc)[:200],
                remediation="Verify that the target service is running and reachable.",
                source="python ssl",
            )
        )
    return findings


def _check_ssh_local() -> tuple[list[Finding], str, dict | None]:
    findings: list[Finding] = []
    ssh_pqc: dict | None = None

    if which("ssh-audit"):
        res = run_cmd(["ssh-audit", "-j", "localhost"], timeout=15)
        if res.stdout.strip():
            try:
                data = json.loads(res.stdout)
                cves = data.get("cves", [])
                if cves:
                    findings.append(
                        Finding(
                            id="crypto:ssh:cves",
                            category="crypto",
                            severity=Severity.HIGH,
                            title=f"{len(cves)} CVE(s) detected on local SSH server",
                            detail=", ".join(str(c.get("name", c)) for c in cves[:5]),
                            remediation="Upgrade OpenSSH.",
                            source="ssh-audit",
                        )
                    )
                kex = [k.get("algorithm", "") for k in data.get("kex", []) if isinstance(k, dict)]
                if kex:
                    mode = _classify_kex_list(kex)
                    ssh_pqc = {"target": "localhost:22 (sshd)", "protocol": "SSH", "mode": mode}
                if kex and not any("mlkem768" in a or "sntrup761" in a for a in kex):
                    findings.append(
                        Finding(
                            id="crypto:ssh:no-pqc-kex",
                            category="crypto",
                            severity=Severity.INFO,
                            title="SSH without hybrid PQC key exchange (mlkem768/sntrup761)",
                            detail=f"Detected KEX: {', '.join(kex[:4])}",
                            remediation="Upgrade to OpenSSH >= 9.9/10.0 for mlkem768x25519-sha256.",
                            source="ssh-audit",
                        )
                    )
                return findings, "ssh-audit", ssh_pqc
            except json.JSONDecodeError:
                pass

    # Fallback: check sshd -T on Linux for server KEX posture
    if os.name != "nt" and which("sshd"):
        tres = run_cmd(["sshd", "-T"], timeout=5)
        if tres.returncode == 0:
            for ln in tres.stdout.splitlines():
                if ln.lower().startswith("kexalgorithms "):
                    kex = ln.split(None, 1)[1].split(",")
                    ssh_pqc = {"target": "localhost (sshd)", "protocol": "SSH", "mode": _classify_kex_list(kex)}
                    break

    # Cross-platform fallback: ssh -G localhost gives effective local OpenSSH client KEX posture
    if ssh_pqc is None and which("ssh"):
        gres = run_cmd(["ssh", "-G", "localhost"], timeout=5)
        if gres.returncode == 0:
            for ln in gres.stdout.splitlines():
                if ln.lower().startswith("kexalgorithms "):
                    kex = ln.split(None, 1)[1].split(",")
                    ssh_pqc = {"target": "local OpenSSH", "protocol": "SSH", "mode": _classify_kex_list(kex)}
                    break

    # Fallback lightweight inspection of sshd_config on Linux
    sshd_cfg = Path("/etc/ssh/sshd_config")
    if os.name != "nt" and sshd_cfg.is_file():
        try:
            content = sshd_cfg.read_text(encoding="utf-8", errors="replace")
            if re.search(r"^\s*PermitRootLogin\s+yes\b", content, re.MULTILINE | re.IGNORECASE):
                findings.append(
                    Finding(
                        id="crypto:ssh:root-login",
                        category="crypto",
                        severity=Severity.HIGH,
                        title="SSH allows PermitRootLogin yes",
                        detail="/etc/ssh/sshd_config contains PermitRootLogin yes.",
                        remediation="Set PermitRootLogin to prohibit-password or no.",
                        source="sshd_config",
                    )
                )
            if re.search(r"^\s*PasswordAuthentication\s+yes\b", content, re.MULTILINE | re.IGNORECASE):
                findings.append(
                    Finding(
                        id="crypto:ssh:password-auth",
                        category="crypto",
                        severity=Severity.MEDIUM,
                        title="SSH allows password authentication",
                        detail="/etc/ssh/sshd_config contains PasswordAuthentication yes.",
                        remediation="Enforce SSH key-based authentication only.",
                        source="sshd_config",
                    )
                )
            if re.search(r"^\s*PermitEmptyPasswords\s+yes\b", content, re.MULTILINE | re.IGNORECASE):
                findings.append(
                    Finding(
                        id="crypto:ssh:empty-passwords",
                        category="crypto",
                        severity=Severity.CRITICAL,
                        title="SSH allows PermitEmptyPasswords yes",
                        detail="/etc/ssh/sshd_config permits SSH logins with empty passwords.",
                        remediation="Set PermitEmptyPasswords no in /etc/ssh/sshd_config and reload sshd.",
                        source="sshd_config",
                    )
                )
            return findings, "sshd_config", ssh_pqc
        except OSError:
            pass

    return findings, "none", ssh_pqc


def _check_local_certs(crypto_cfg: dict, warn_days: int, crit_days: int) -> tuple[list[Finding], str, int]:
    findings: list[Finding] = []
    checked = 0

    if os.name == "nt":
        ps_exe = which("powershell") or which("pwsh")
        if not ps_exe:
            return findings, "none", 0
        ps_cmd = (
            "Get-ChildItem Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | "
            "Where-Object { $_.NotAfter -ne $null } | "
            "Select-Object Subject, Thumbprint, @{Name='NotAfter';Expression={$_.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}} "
            "| ConvertTo-Json -Compress"
        )
        res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd], timeout=12)
        if res.returncode == 0 and res.stdout.strip():
            try:
                raw = json.loads(res.stdout.strip())
                items = raw if isinstance(raw, list) else [raw]
                now = datetime.now(timezone.utc)
                for item in items:
                    na = item.get("NotAfter")
                    if not na:
                        continue
                    checked += 1
                    exp = datetime.strptime(na, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    days_left = (exp - now).days
                    subj = str(item.get("Subject", "Cert"))[:80]
                    thumb = str(item.get("Thumbprint", ""))[:10]
                    if -30 <= days_left <= crit_days:
                        findings.append(
                            Finding(
                                id=f"crypto:local-cert:{thumb}:crit",
                                category="crypto",
                                severity=Severity.CRITICAL,
                                title=f"Local cert '{subj}' expires in {days_left}d",
                                detail=f"Store Cert:\\LocalMachine\\My | Expires: {na}",
                                remediation="Renew or remove the obsolete certificate.",
                                source="Cert:\\LocalMachine\\My",
                            )
                        )
                    elif crit_days < days_left <= warn_days:
                        findings.append(
                            Finding(
                                id=f"crypto:local-cert:{thumb}:warn",
                                category="crypto",
                                severity=Severity.HIGH,
                                title=f"Local cert '{subj}' expiring soon ({days_left}d)",
                                detail=f"Store Cert:\\LocalMachine\\My | Expires: {na}",
                                remediation="Schedule certificate renewal.",
                                source="Cert:\\LocalMachine\\My",
                            )
                        )
                return findings, "Cert:\\LocalMachine\\My", checked
            except (json.JSONDecodeError, ValueError):
                pass
        return findings, "none", 0

    # Linux local certificate files (e.g., /etc/letsencrypt/live)
    if not which("openssl"):
        return findings, "none", 0

    local_paths = crypto_cfg.get("local_cert_paths", ["/etc/letsencrypt/live"])
    cert_files: list[Path] = []
    for base in local_paths:
        bp = Path(base)
        if not bp.is_dir():
            continue
        try:
            for entry in sorted(bp.iterdir()):
                if entry.is_dir() and (entry / "cert.pem").is_file():
                    cert_files.append(entry / "cert.pem")
                elif entry.is_file() and entry.suffix.lower() in {".pem", ".crt"}:
                    cert_files.append(entry)
        except OSError:
            continue

    now = datetime.now(timezone.utc)
    for cf in cert_files:
        res = run_cmd(["openssl", "x509", "-enddate", "-noout", "-in", str(cf)], timeout=5)
        if res.returncode != 0:
            continue
        match = re.search(r"notAfter=(.+)", res.stdout)
        if not match:
            continue
        checked += 1
        try:
            exp = datetime.strptime(match.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        days_left = (exp - now).days
        label = cf.parent.name if cf.name == "cert.pem" else cf.name
        safe_label = re.sub(r"[^a-zA-Z0-9._-]+", "_", label)
        if -30 <= days_left <= crit_days:
            findings.append(
                Finding(
                    id=f"crypto:local-cert:{safe_label}:crit",
                    category="crypto",
                    severity=Severity.CRITICAL,
                    title=f"Local cert '{label}' expires in {days_left}d",
                    detail=f"File: {cf} | Expires: {exp.strftime('%Y-%m-%d %H:%M UTC')}",
                    remediation="Check certbot renew or ACME renewal timer.",
                    source="openssl x509",
                )
            )
        elif crit_days < days_left <= warn_days:
            findings.append(
                Finding(
                    id=f"crypto:local-cert:{safe_label}:warn",
                    category="crypto",
                    severity=Severity.HIGH,
                    title=f"Local cert '{label}' expiring soon ({days_left}d)",
                    detail=f"File: {cf} | Expires: {exp.strftime('%Y-%m-%d %H:%M UTC')}",
                    remediation="Verify certbot timer / automatic renewal.",
                    source="openssl x509",
                )
            )

    return findings, ("local-x509" if checked else "none"), checked


def _check_openssh_version() -> tuple[list[Finding], str | None, dict]:
    findings: list[Finding] = []
    meta: dict = {"sshd_installed": bool(which("sshd"))}
    if not which("ssh"):
        return findings, None, meta

    res = run_cmd(["ssh", "-V"], timeout=5)
    raw = (res.stderr or res.stdout or "").strip().splitlines()[0] if (res.stderr or res.stdout or "").strip() else ""
    if not raw:
        return findings, None, meta

    meta["ssh_version"] = raw
    m = re.search(r"OpenSSH(?:_for_Windows)?_(\d+)\.(\d+)", raw)
    if m:
        maj, min_v = int(m.group(1)), int(m.group(2))
        meta["ssh_major_minor"] = f"{maj}.{min_v}"
        if (maj, min_v) < (9, 8):
            findings.append(
                Finding(
                    id="crypto:ssh:outdated",
                    category="crypto",
                    severity=Severity.MEDIUM,
                    title=f"OpenSSH {maj}.{min_v} is outdated (< 9.8)",
                    detail=raw,
                    remediation="Update OpenSSH (Linux: apt/dnf upgrade; macOS: brew install openssh; Windows: winget install Microsoft.OpenSSH.Beta or Windows Update) for recent security fixes and PQC support.",
                    source="ssh -V",
                )
            )
        elif (maj, min_v) < (9, 9):
            findings.append(
                Finding(
                    id="crypto:ssh:pre-mlkem",
                    category="crypto",
                    severity=Severity.INFO,
                    title=f"OpenSSH {maj}.{min_v} lacks ML-KEM PQC key exchange (< 9.9)",
                    detail=raw,
                    remediation="Upgrade to OpenSSH >= 9.9 for mlkem768x25519-sha256 support.",
                    source="ssh -V",
                )
            )
    return findings, "ssh -V", meta


def _inspect_private_key_text(text: str) -> tuple[str, bool] | None:
    """Detect PEM/PKCS#8/OpenSSH private key headers and whether the key is encrypted."""
    if not text or "PRIVATE KEY-----" not in text:
        return None

    if "-----BEGIN ENCRYPTED PRIVATE KEY-----" in text:
        return "PKCS#8 PEM", True
    if "-----BEGIN PRIVATE KEY-----" in text:
        return "PKCS#8 PEM", False

    m_legacy = re.search(r"-----BEGIN (RSA|EC|DSA) PRIVATE KEY-----", text)
    if m_legacy:
        alg = m_legacy.group(1)
        head = text[:500]
        is_enc = ("ENCRYPTED" in head) or ("DEK-Info:" in head)
        return f"{alg} PEM", is_enc

    if "-----BEGIN OPENSSH PRIVATE KEY-----" in text:
        try:
            m_osh = re.search(
                r"-----BEGIN OPENSSH PRIVATE KEY-----(.+?)-----END OPENSSH PRIVATE KEY-----",
                text,
                re.DOTALL,
            )
            if m_osh:
                b64 = re.sub(r"\s+", "", m_osh.group(1))
                raw = base64.b64decode(b64)
                if raw.startswith(b"openssh-key-v1\x00") and len(raw) >= 19:
                    cipher_len = struct.unpack(">I", raw[15:19])[0]
                    cipher = raw[19 : 19 + cipher_len]
                    return "OpenSSH Key", (cipher != b"none")
        except Exception:
            pass
        return "OpenSSH Key", ("ENCRYPTED" in text[:400])

    return None


def _check_local_private_keys(crypto_cfg: dict) -> tuple[list[Finding], list[dict]]:
    """Audit local SSH & PEM private keys for unencrypted storage and loose permissions (never reads secret data into output)."""
    findings: list[Finding] = []
    keys_meta: list[dict] = []
    candidates: list[tuple[Path, str]] = []

    skip_names = {"config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2"}
    skip_suffixes = {".pub", ".crt", ".cer", ".der", ".p7b", ".p7c", ".crl"}

    try:
        home = Path.home()
    except RuntimeError:
        home = None

    if home is not None:
        ssh_dir = home / ".ssh"
        if ssh_dir.is_dir():
            try:
                for p in sorted(ssh_dir.iterdir()):
                    if p.is_file() and p.name.lower() not in skip_names and p.suffix.lower() not in skip_suffixes:
                        candidates.append((p, "ssh"))
            except OSError:
                pass
        for folder in (home, home / "Downloads", home / "Desktop"):
            if folder.is_dir():
                try:
                    for p in sorted(folder.iterdir()):
                        if p.is_file() and p.suffix.lower() in {".pem", ".key"}:
                            candidates.append((p, "loose"))
                except OSError:
                    pass

    for extra_dir in crypto_cfg.get("local_key_paths", []) or []:
        if not extra_dir:
            continue
        dp = Path(extra_dir)
        if dp.is_file():
            candidates.append((dp, "configured"))
        elif dp.is_dir():
            try:
                for p in sorted(dp.iterdir()):
                    if p.is_file() and (p.suffix.lower() in {".pem", ".key", ""} and p.name.lower() not in skip_names):
                        candidates.append((p, "configured"))
            except OSError:
                pass

    if os.name != "nt":
        for srv_dir in (Path("/etc/letsencrypt/live"), Path("/etc/ssl/private")):
            if srv_dir.is_dir():
                try:
                    for p in sorted(srv_dir.rglob("*")):
                        if p.is_file() and (p.suffix.lower() in {".pem", ".key"} or srv_dir.name == "private"):
                            candidates.append((p, "server-tls"))
                except OSError:
                    pass

    seen: set[Path] = set()
    for p, kind in candidates:
        if len(keys_meta) >= 100:
            break
        try:
            resolved = p.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            st = p.stat()
            if not p.is_file() or st.st_size == 0 or st.st_size > 65536:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        inspected = _inspect_private_key_text(text)
        if not inspected:
            continue
        key_type, is_encrypted = inspected
        safe_id = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(resolved)).strip("_")[:48] or "key"

        if os.name != "nt":
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                findings.append(
                    Finding(
                        id=f"crypto:key:perms:{safe_id}",
                        category="crypto",
                        severity=Severity.HIGH,
                        title=f"Private key '{p.name}' has overly permissive mode ({oct(mode)})",
                        detail=f"Path: {p} | Readable/writable by group or others.",
                        remediation=f'Restrict private key permissions immediately: chmod 600 "{p}"',
                        source="os.stat",
                    )
                )

        if kind == "server-tls":
            status = "Server TLS"
        elif is_encrypted:
            status = "Encrypted"
        else:
            status = "Unencrypted"
            if kind == "loose":
                sev = Severity.HIGH
                remed = f"Move '{p.name}' out of {p.parent.name}, encrypt it with a passphrase, or delete it if no longer needed."
            elif kind == "ssh":
                sev = Severity.MEDIUM
                remed = f'Protect SSH private key with a passphrase: ssh-keygen -p -f "{p}"'
            else:
                sev = Severity.MEDIUM
                remed = f'Encrypt private key with a passphrase (ssh-keygen -p -f "{p}" or openssl pkcs8 -topk8) or restrict access.'
            findings.append(
                Finding(
                    id=f"crypto:key:unencrypted:{safe_id}",
                    category="crypto",
                    severity=sev,
                    title=f"Unencrypted {key_type} private key found: {p.name}",
                    detail=f"Path: {p} ({key_type}, no passphrase detected).",
                    remediation=remed,
                    source="local-keys",
                )
            )

        keys_meta.append({"name": p.name, "path": str(p), "key_type": key_type, "status": status})

    return findings, keys_meta


def _evaluate_os_tls_policy(
    win_schannel: dict | None = None,
    linux_policy: str = "",
    openssl_cnf: str = "",
) -> dict:
    """Evaluate OS-wide TLS/crypto policy posture for Windows Schannel or Linux crypto-policies/OpenSSL."""
    if win_schannel is not None:
        legacy_enabled = [
            proto
            for proto in ("SSL 3.0", "TLS 1.0", "TLS 1.1")
            if win_schannel.get(proto) == 1
        ]
        fips_enabled = bool(win_schannel.get("fips") == 1)
        fips_txt = "enabled" if fips_enabled else "disabled"
        if legacy_enabled:
            summary = f"Windows Schannel: legacy protocol(s) enabled ({', '.join(legacy_enabled)}); FIPS={fips_txt}"
        else:
            summary = f"Windows Schannel: no legacy protocols explicitly enabled; FIPS={fips_txt}"
        return {
            "legacy_enabled": legacy_enabled,
            "fips_enabled": fips_enabled,
            "policy_name": "Windows Schannel",
            "summary": summary,
        }

    policy_clean = (linux_policy or "").strip()
    min_protocol = ""
    m_min = re.search(r"^\s*MinProtocol\s*=\s*([^\s#;]+)", openssl_cnf or "", re.MULTILINE | re.IGNORECASE)
    if m_min:
        min_protocol = m_min.group(1).strip()

    legacy_enabled = []
    if policy_clean.upper() == "LEGACY":
        legacy_enabled.append("LEGACY")
    if min_protocol.lower() in {"sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}:
        legacy_enabled.append(f"OpenSSL MinProtocol={min_protocol}")

    fips_enabled = "FIPS" in policy_clean.upper()
    policy_name = policy_clean or f"OpenSSL MinProtocol={min_protocol or 'default'}"
    fips_txt = "enabled" if fips_enabled else "disabled"
    if legacy_enabled:
        summary = f"Policy {policy_name}: legacy TLS enabled ({', '.join(legacy_enabled)}); FIPS={fips_txt}"
    else:
        summary = f"Policy {policy_name}; FIPS={fips_txt}"
    return {
        "legacy_enabled": legacy_enabled,
        "fips_enabled": fips_enabled,
        "policy_name": policy_name,
        "summary": summary,
    }


def _collect_os_tls_policy() -> tuple[dict, str]:
    """Read OS TLS/crypto policy configuration from Windows Schannel or Linux files."""
    if os.name == "nt":
        win_schannel: dict[str, int | None] = {}
        try:
            import winreg  # type: ignore[import-not-found]

            for proto in ("SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"):
                subkey = rf"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\{proto}\Server"
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                        val, _ = winreg.QueryValueEx(key, "Enabled")
                        win_schannel[proto] = int(val) if isinstance(val, int) and not isinstance(val, bool) else None
                except (OSError, ValueError, TypeError):
                    win_schannel[proto] = None

            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy",
                ) as key:
                    val, _ = winreg.QueryValueEx(key, "Enabled")
                    win_schannel["fips"] = int(val) if isinstance(val, int) and not isinstance(val, bool) else None
            except (OSError, ValueError, TypeError):
                win_schannel["fips"] = None
        except ImportError:
            pass
        return _evaluate_os_tls_policy(win_schannel=win_schannel), "winreg"

    if sys.platform.startswith("linux"):
        linux_policy = ""
        openssl_cnf = ""
        try:
            pol_path = Path("/etc/crypto-policies/state/current")
            if pol_path.is_file():
                linux_policy = pol_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        try:
            cnf_path = Path("/etc/ssl/openssl.cnf")
            if cnf_path.is_file():
                openssl_cnf = cnf_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        return _evaluate_os_tls_policy(linux_policy=linux_policy, openssl_cnf=openssl_cnf), "os-tls-policy"

    policy_name = "macOS Security.framework" if sys.platform == "darwin" else "OS Default"
    return {
        "legacy_enabled": [],
        "fips_enabled": False,
        "policy_name": policy_name,
        "summary": f"{policy_name}: system TLS defaults",
    }, "os-tls-policy"


def _collect_gpg_secret_keys_count() -> int | None:
    """Count local GPG secret keys non-interactively, or return None if gpg is unavailable."""
    if not which("gpg"):
        return None
    res = run_cmd(["gpg", "--batch", "--no-tty", "--list-secret-keys", "--with-colons"], timeout=4)
    if res.timed_out or res.returncode != 0:
        return None
    return sum(1 for line in res.stdout.splitlines() if line.startswith("sec:"))


_MITM_ROOT_CA_RE = re.compile(
    r"(fiddler|portswigger|burp|charles\s*proxy|mitmproxy|owasp\s*zap|mkcert|superfish|edellroot|privdog)",
    re.IGNORECASE,
)


def _audit_windows_root_ca_items(items: list[dict]) -> dict:
    """Compute a deterministic hash over LocalMachine Root CA thumbprints and flag dev/MITM CAs."""
    thumbprints: list[str] = []
    mitm_subjects: list[str] = []
    seen_subjects: set[str] = set()

    for item in items:
        if not isinstance(item, dict):
            continue
        thumb = str(item.get("Thumbprint") or "").strip().upper()
        subj = str(item.get("Subject") or "").strip()
        issuer = str(item.get("Issuer") or "").strip()
        if thumb:
            thumbprints.append(thumb)
        combined = f"{subj} {issuer}".strip()
        if combined and _MITM_ROOT_CA_RE.search(combined):
            label = subj or issuer
            if label and label not in seen_subjects:
                seen_subjects.add(label)
                mitm_subjects.append(label[:90])

    payload = "\n".join(sorted(set(thumbprints))).encode("utf-8", errors="replace")
    digest = hashlib.sha256(payload).hexdigest()[:8]
    return {
        "total_count": len(items),
        "baseline_hash": digest,
        "mitm_subjects": mitm_subjects,
    }


def _check_windows_root_ca() -> tuple[list[Finding], dict]:
    """Audit Cert:\\LocalMachine\\Root on Windows for MITM proxy CAs and baseline drift."""
    findings: list[Finding] = []
    meta: dict = {"total_count": 0, "baseline_hash": "", "mitm_subjects": []}
    if os.name != "nt":
        return findings, meta

    ps_exe = which("powershell") or which("pwsh")
    if not ps_exe:
        return findings, meta

    ps_cmd = (
        "Get-ChildItem Cert:\\LocalMachine\\Root -ErrorAction SilentlyContinue | "
        "Select-Object Subject, Issuer, Thumbprint | ConvertTo-Json -Compress"
    )
    res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd], timeout=12)
    if res.returncode != 0 or not res.stdout.strip():
        return findings, meta

    try:
        raw = json.loads(res.stdout.strip())
    except json.JSONDecodeError:
        return findings, meta

    items = raw if isinstance(raw, list) else [raw]
    meta = _audit_windows_root_ca_items(items)
    if meta["mitm_subjects"]:
        findings.append(
            Finding(
                id="crypto:win:root-ca-mitm",
                category="crypto",
                severity=Severity.LOW,
                title=f"Local interception/dev Root CA(s) installed ({len(meta['mitm_subjects'])})",
                detail="Matching Cert:\\LocalMachine\\Root subjects: " + "; ".join(meta["mitm_subjects"][:6]),
                remediation="Verify these proxy/debugging Root CAs are intentional; remove unused or untrusted ones in certlm.msc.",
                source="Cert:\\LocalMachine\\Root",
            )
        )
    findings.append(
        Finding(
            id=f"crypto:win:root-ca-baseline:{meta['baseline_hash']}",
            category="crypto",
            severity=Severity.INFO,
            title=f"Windows Root CA store baseline ({meta['total_count']} cert(s), hash {meta['baseline_hash']})",
            detail=f"LocalMachine\\Root trusted CA store ({meta['total_count']} entries, hash {meta['baseline_hash']}).",
            remediation="Inspect unexpected root CA additions reported by --diff.",
            source="Cert:\\LocalMachine\\Root",
        )
    )
    return findings, meta


def run_check(config: dict) -> CheckResult:
    """Audit configured TLS targets (TLS 1.3, PQC, cert expiry) and local SSH posture."""
    crypto_cfg = config.get("crypto", {})
    targets = crypto_cfg.get("tls_targets", [])
    warn_days = int(crypto_cfg.get("cert_expiry_warn_days", 15))
    crit_days = int(crypto_cfg.get("cert_expiry_crit_days", 7))

    ossl_ver = _openssl_version_tuple()
    findings: list[Finding] = []
    tools: list[str] = []
    pqc_posture: list[dict] = []

    if targets:
        tools.append("openssl" if ossl_ver else "python-ssl")
        for target in targets:
            host = target.get("host", "")
            port = int(target.get("port", 443))
            expect_pqc = bool(target.get("expect_pqc", False))
            starttls = str(target.get("starttls", "") or "").strip()
            if not host:
                continue
            if ossl_ver:
                tf, pe = _check_tls_with_openssl(host, port, expect_pqc, warn_days, crit_days, ossl_ver, starttls=starttls)
                findings.extend(tf)
                pqc_posture.append(pe)
            else:
                if not starttls:
                    findings.extend(_check_cert_expiry_stdlib(host, port, warn_days, crit_days))
                pqc_posture.append({"target": f"{host}:{port}", "protocol": "TLS", "mode": "UNKNOWN (no OpenSSL CLI)"})
                if expect_pqc:
                    findings.append(
                        Finding(
                            id=f"crypto:pqc:{host}:{port}:no-openssl",
                            category="crypto",
                            severity=Severity.INFO,
                            title=f"PQC verification skipped for {host}:{port}",
                            detail="openssl binary missing on this host (stdlib ssl used for cert/TLS).",
                            remediation="Install OpenSSL >= 3.5 to verify X25519MLKEM768.",
                            source="crypto",
                        )
                    )

    ssh_ver_meta: dict = {}
    if crypto_cfg.get("audit_ssh_local", True):
        ssh_ver_findings, ssh_ver_tool, ssh_ver_meta = _check_openssh_version()
        findings.extend(ssh_ver_findings)
        if ssh_ver_tool:
            tools.append(ssh_ver_tool)

        ssh_findings, ssh_tool, ssh_pqc = _check_ssh_local()
        findings.extend(ssh_findings)
        if ssh_tool != "none":
            tools.append(ssh_tool)
        if ssh_pqc:
            pqc_posture.append(ssh_pqc)

    local_findings, local_tool, local_count = _check_local_certs(crypto_cfg, warn_days, crit_days)
    findings.extend(local_findings)
    if local_tool != "none":
        tools.append(local_tool)

    key_findings, keys_meta = _check_local_private_keys(crypto_cfg)
    findings.extend(key_findings)
    if keys_meta:
        tools.append("local-keys")
    unencrypted_keys = sum(1 for k in keys_meta if k["status"] == "Unencrypted")

    tls_policy, tls_tool = _collect_os_tls_policy()
    if tls_tool:
        tools.append(tls_tool)
    legacy_protos = tls_policy.get("legacy_enabled") or []
    if legacy_protos:
        legacy_txt = ", ".join(legacy_protos)
        if os.name == "nt":
            findings.append(
                Finding(
                    id="crypto:win:legacy-tls-enabled",
                    category="crypto",
                    severity=Severity.MEDIUM,
                    title=f"Windows Schannel explicitly enables legacy protocol(s): {legacy_txt}",
                    detail=tls_policy["summary"],
                    remediation=(
                        "Disable legacy SSL 3.0 / TLS 1.0 / TLS 1.1 Server protocols under "
                        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols."
                    ),
                    source="winreg",
                )
            )
        elif sys.platform.startswith("linux"):
            findings.append(
                Finding(
                    id="crypto:linux:legacy-crypto-policy",
                    category="crypto",
                    severity=Severity.MEDIUM,
                    title=f"Legacy Linux TLS/crypto policy detected: {legacy_txt}",
                    detail=tls_policy["summary"],
                    remediation=(
                        "Set system crypto policy to DEFAULT or FUTURE (update-crypto-policies --set DEFAULT) "
                        "and enforce MinProtocol = TLSv1.2 or higher in /etc/ssl/openssl.cnf."
                    ),
                    source="os-tls-policy",
                )
            )

    gpg_secret_keys_count = _collect_gpg_secret_keys_count()
    if gpg_secret_keys_count is not None:
        tools.append("gpg")

    root_ca_findings, root_ca_meta = _check_windows_root_ca()
    findings.extend(root_ca_findings)
    if root_ca_meta.get("total_count", 0) > 0:
        tools.append("Cert:\\LocalMachine\\Root")

    fips_txt = "enabled" if tls_policy.get("fips_enabled") else "disabled"
    gpg_txt = (
        f"{gpg_secret_keys_count} GPG secret key(s)"
        if gpg_secret_keys_count is not None
        else "gpg not available"
    )
    findings.append(
        Finding(
            id="crypto:os-tls-posture",
            category="crypto",
            severity=Severity.INFO,
            title=f"OS TLS policy: {tls_policy['policy_name']} (FIPS: {fips_txt}, {gpg_txt})",
            detail=(
                f"{tls_policy['summary']} | Legacy enabled: {', '.join(legacy_protos) or 'none'} "
                f"| GPG secret keys: {gpg_secret_keys_count if gpg_secret_keys_count is not None else 'unavailable'}"
            ),
            remediation="Informational baseline of OS-wide TLS/crypto policy and local GPG secret key inventory.",
            source=tls_tool or "os-tls-policy",
        )
    )

    if not targets and not tools and not findings:
        return CheckResult(
            name="crypto",
            category="crypto",
            status=Severity.OK,
            summary="No TLS targets configured and no local certs or SSH found",
            tool_used="python-ssl",
            available=True,
            findings=[],
            metadata={
                "tls_targets_count": 0,
                "local_certs_checked": local_count,
                "local_private_keys": keys_meta,
                "unencrypted_keys_count": unencrypted_keys,
                "python_ssl_version": ssl.OPENSSL_VERSION,
                "pqc_posture": pqc_posture,
                "tls_policy": tls_policy,
                "gpg_secret_keys_count": gpg_secret_keys_count,
                "windows_root_ca": root_ca_meta,
                **ssh_ver_meta,
            },
        )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    parts = []
    if ssh_ver_meta.get("ssh_major_minor"):
        parts.append(f"OpenSSH {ssh_ver_meta['ssh_major_minor']}")
    if targets:
        parts.append(f"{len(targets)} TLS target(s)")
    if local_count:
        parts.append(f"{local_count} local cert(s)")
    if keys_meta:
        parts.append(f"{len(keys_meta)} key(s)")
    if not parts:
        parts.append(f"OS TLS: {tls_policy['policy_name']}")
    summary = f"{' | '.join(parts)} | {len(findings)} finding(s)"

    return CheckResult(
        name="crypto",
        category="crypto",
        status=status,
        summary=summary,
        tool_used=" + ".join(tools) or "python-ssl",
        available=True,
        findings=findings,
        metadata={
            "tls_targets_count": len(targets),
            "local_certs_checked": local_count,
            "local_private_keys": keys_meta,
            "unencrypted_keys_count": unencrypted_keys,
            "openssl_version": ".".join(map(str, ossl_ver)) if ossl_ver else None,
            "python_ssl_version": ssl.OPENSSL_VERSION,
            "pqc_posture": pqc_posture,
            "tls_policy": tls_policy,
            "gpg_secret_keys_count": gpg_secret_keys_count,
            "windows_root_ca": root_ca_meta,
            **ssh_ver_meta,
        },
    )
