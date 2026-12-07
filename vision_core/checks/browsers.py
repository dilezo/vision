"""Local browser extensions, forced policies, and system/PAC proxy audit (100% local, read-only)."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import sys
from pathlib import Path
from typing import Any

from vision_core.models import CheckResult, Finding, Severity

_HIGH_RISK_PERMS: frozenset[str] = frozenset(
    {
        "<all_urls>",
        "*://*/*",
        "http://*/*",
        "https://*/*",
        "nativeMessaging",
        "debugger",
        "proxy",
        "webRequestBlocking",
    }
)

_CRITICAL_POLICY_KEYS: tuple[str, ...] = (
    "ExtensionInstallForcelist",
    "ProxyServer",
    "ProxyPacUrl",
)

_MSG_TOKEN_RE = re.compile(r"^__MSG_(.+)__$")
_SCHEME_CRED_RE = re.compile(r"(://)[^/@\s]+:[^\s/]*@")
_BARE_CRED_RE = re.compile(r"(^|[\s;=])([^/:\s;=]+):([^\s/;=]*)@")


def _safe_slug(value: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "-", value.lower()).strip("-") or "browser"


def _short_hash(items: list[str]) -> str:
    payload = "\n".join(sorted(items)).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:8]


def _redact_proxy_url(value: str) -> str:
    """Redact user:pass@ credentials from proxy URLs or host strings."""
    redacted = _SCHEME_CRED_RE.sub(r"\1***:***@", value)
    redacted = _BARE_CRED_RE.sub(r"\1***:***@", redacted)
    return redacted


def _sanitize_json_value(value: Any) -> Any:
    """Convert arbitrary registry/plist values into JSON-serializable primitives."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _redact_proxy_url(value)
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_json_value(v) for k, v in value.items()}
    return str(value)


def _is_high_risk_perm(perm: str) -> bool:
    cleaned = perm.strip()
    return cleaned in _HIGH_RISK_PERMS


def _load_extension_threat_intel(path: Path) -> set[str]:
    """Load an offline browser extension threat-intel blocklist (JSON list/dict or text/CSV)."""
    try:
        intel_path = Path(path)
        if not intel_path.is_file():
            return set()
        raw = intel_path.read_text(encoding="utf-8", errors="replace")
    except (OSError, TypeError, ValueError):
        return set()

    if not raw.strip():
        return set()

    try:
        parsed = json.loads(raw)
        ids: set[str] = set()
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, str) and item.strip():
                    ids.add(item.strip().lower())
            return ids
        if isinstance(parsed, dict):
            mal_ids = parsed.get("malicious_ids")
            if isinstance(mal_ids, list):
                for item in mal_ids:
                    if isinstance(item, str) and item.strip():
                        ids.add(item.strip().lower())
                return ids
            for key, val in parsed.items():
                if val is False:
                    continue
                cleaned = str(key).strip().lower()
                if cleaned:
                    ids.add(cleaned)
            return ids
    except (json.JSONDecodeError, ValueError):
        if intel_path.suffix.lower() == ".json":
            return set()

    ids = set()
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        token = stripped.split(",", 1)[0].split("#", 1)[0].strip().strip('"').strip("'").strip().lower()
        if token:
            ids.add(token)
    return ids


def _resolve_locale_name(raw_name: str, ext_id: str, locale_messages: dict | None) -> str:
    if not raw_name:
        return ext_id
    match = _MSG_TOKEN_RE.match(raw_name)
    if not match:
        return raw_name
    if not isinstance(locale_messages, dict):
        return ext_id

    msg_key = match.group(1)
    entry = locale_messages.get(msg_key)
    if entry is None:
        key_lower = msg_key.lower()
        for k, v in locale_messages.items():
            if isinstance(k, str) and k.lower() == key_lower:
                entry = v
                break

    if isinstance(entry, dict):
        resolved = str(entry.get("message") or "").strip()
        return resolved or ext_id
    if isinstance(entry, str):
        resolved = entry.strip()
        return resolved or ext_id
    return ext_id


def _parse_chromium_manifest(
    manifest_data: dict,
    ext_id: str,
    locale_messages: dict | None = None,
) -> dict:
    """Parse a Chromium extension manifest.json into a normalized extension record."""
    if not isinstance(manifest_data, dict):
        return {
            "id": ext_id,
            "name": ext_id,
            "version": "unknown",
            "permissions": [],
            "risky_perms": [],
            "high_risk": False,
        }

    raw_name = str(manifest_data.get("name") or "").strip()
    name = _resolve_locale_name(raw_name, ext_id, locale_messages)
    version = str(manifest_data.get("version") or "unknown").strip() or "unknown"

    perms: list[str] = []
    seen_p: set[str] = set()
    for field_name in ("permissions", "host_permissions"):
        raw_list = manifest_data.get(field_name)
        if isinstance(raw_list, list):
            for item in raw_list:
                if isinstance(item, str) and item not in seen_p:
                    seen_p.add(item)
                    perms.append(item)

    risky_perms = [p for p in perms if _is_high_risk_perm(p)]
    return {
        "id": ext_id,
        "name": name,
        "version": version,
        "permissions": perms,
        "risky_perms": risky_perms,
        "high_risk": bool(risky_perms),
    }


def _parse_firefox_extensions(data: dict) -> list[dict]:
    """Parse Firefox extensions.json keeping enabled user extensions."""
    if not isinstance(data, dict):
        return []
    addons = data.get("addons")
    if not isinstance(addons, list):
        return []

    results: list[dict] = []
    for addon in addons:
        if not isinstance(addon, dict):
            continue
        if addon.get("active") is not True:
            continue
        if addon.get("type") != "extension":
            continue
        if addon.get("location") in {"app-builtin", "app-system-defaults"}:
            continue

        ext_id = str(addon.get("id") or "").strip()
        if not ext_id:
            continue

        default_locale = addon.get("defaultLocale")
        name = ""
        if isinstance(default_locale, dict):
            name = str(default_locale.get("name") or "").strip()
        if not name:
            name = str(addon.get("name") or ext_id).strip() or ext_id

        version = str(addon.get("version") or "unknown").strip() or "unknown"

        user_perms = addon.get("userPermissions")
        perms: list[str] = []
        seen_p: set[str] = set()
        if isinstance(user_perms, dict):
            for key in ("permissions", "origins"):
                raw_list = user_perms.get(key)
                if isinstance(raw_list, list):
                    for item in raw_list:
                        if isinstance(item, str) and item not in seen_p:
                            seen_p.add(item)
                            perms.append(item)

        risky_perms = [p for p in perms if _is_high_risk_perm(p)]
        results.append(
            {
                "browser": "Firefox",
                "id": ext_id,
                "name": name,
                "version": version,
                "permissions": perms,
                "risky_perms": risky_perms,
                "high_risk": bool(risky_perms),
            }
        )
    return results


def _is_policy_value_set(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, (list, dict, tuple, set)):
        return len(val) > 0
    return True


def _evaluate_forced_policies(policies_by_browser: dict[str, dict]) -> list[dict]:
    """Identify browsers with critical forced policies (ExtensionInstallForcelist, ProxyServer, ProxyPacUrl)."""
    if not isinstance(policies_by_browser, dict):
        return []

    hits: list[dict] = []
    for browser in sorted(policies_by_browser):
        policy_dict = policies_by_browser[browser]
        if not isinstance(policy_dict, dict):
            continue

        critical_keys: list[str] = []
        details: dict[str, Any] = {}
        for key in _CRITICAL_POLICY_KEYS:
            val = policy_dict.get(key)
            if _is_policy_value_set(val):
                critical_keys.append(key)
                details[key] = _sanitize_json_value(val)

        if critical_keys:
            hits.append(
                {
                    "browser": browser,
                    "slug": _safe_slug(browser),
                    "critical_keys": critical_keys,
                    "details": details,
                }
            )
    return hits


def _version_sort_key(ver_name: str) -> tuple[list[int], str]:
    nums = [int(n) for n in re.findall(r"\d+", ver_name)]
    return nums, ver_name


def _read_json_dict(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _load_chromium_locale(ver_dir: Path) -> dict | None:
    for loc in ("en", "en_US"):
        msg_path = ver_dir / "_locales" / loc / "messages.json"
        if msg_path.is_file():
            data = _read_json_dict(msg_path)
            if data is not None:
                return data
    return None


def _chromium_browser_dirs() -> list[tuple[str, Path]]:
    candidates: list[tuple[str, Path]] = []
    if os.name == "nt":
        localappdata = os.environ.get("LOCALAPPDATA", "").strip()
        if not localappdata:
            try:
                localappdata = str(Path.home() / "AppData" / "Local")
            except RuntimeError:
                localappdata = ""
        if localappdata:
            base = Path(localappdata)
            candidates = [
                ("Chrome", base / "Google" / "Chrome" / "User Data"),
                ("Edge", base / "Microsoft" / "Edge" / "User Data"),
                ("Brave", base / "BraveSoftware" / "Brave-Browser" / "User Data"),
            ]
    elif sys.platform == "darwin":
        try:
            base = Path.home() / "Library" / "Application Support"
            candidates = [
                ("Chrome", base / "Google" / "Chrome"),
                ("Edge", base / "Microsoft Edge"),
                ("Brave", base / "BraveSoftware" / "Brave-Browser"),
            ]
        except RuntimeError:
            candidates = []
    else:
        try:
            base = Path.home() / ".config"
            candidates = [
                ("Chrome", base / "google-chrome"),
                ("Chromium", base / "chromium"),
                ("Edge", base / "microsoft-edge"),
                ("Brave", base / "BraveSoftware" / "Brave-Browser"),
            ]
        except RuntimeError:
            candidates = []
    return candidates


def _scan_chromium_profiles(seen: set[tuple[str, str]]) -> tuple[set[str], list[dict]]:
    browsers_found: set[str] = set()
    extensions: list[dict] = []

    for browser_name, user_data_dir in _chromium_browser_dirs():
        try:
            if not user_data_dir.is_dir():
                continue
        except OSError:
            continue

        browsers_found.add(browser_name)
        profile_dirs: list[Path] = []
        default_dir = user_data_dir / "Default"
        try:
            if default_dir.is_dir():
                profile_dirs.append(default_dir)
            profile_dirs.extend(sorted(p for p in user_data_dir.glob("Profile *") if p.is_dir()))
        except OSError:
            continue

        for profile_dir in profile_dirs:
            ext_root = profile_dir / "Extensions"
            try:
                if not ext_root.is_dir():
                    continue
                ext_dirs = sorted(p for p in ext_root.iterdir() if p.is_dir())
            except OSError:
                continue

            for ext_dir in ext_dirs:
                ext_id = ext_dir.name
                dedup_key = (browser_name, ext_id)
                if dedup_key in seen:
                    continue

                try:
                    ver_dirs = [
                        v for v in ext_dir.iterdir() if v.is_dir() and (v / "manifest.json").is_file()
                    ]
                except OSError:
                    continue

                if not ver_dirs:
                    continue

                latest_ver_dir = max(ver_dirs, key=lambda p: _version_sort_key(p.name))
                manifest = _read_json_dict(latest_ver_dir / "manifest.json")
                if manifest is None:
                    continue

                raw_name = str(manifest.get("name") or "").strip()
                locale_messages = _load_chromium_locale(latest_ver_dir) if raw_name.startswith("__MSG_") else None
                parsed = _parse_chromium_manifest(manifest, ext_id, locale_messages)
                seen.add(dedup_key)
                extensions.append(
                    {
                        "browser": browser_name,
                        "id": parsed["id"],
                        "name": parsed["name"],
                        "version": parsed["version"],
                        "high_risk": parsed["high_risk"],
                        "risky_perms": parsed["risky_perms"],
                    }
                )

    return browsers_found, extensions


def _firefox_profiles_root() -> Path | None:
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if not appdata:
            try:
                appdata = str(Path.home() / "AppData" / "Roaming")
            except RuntimeError:
                return None
        return Path(appdata) / "Mozilla" / "Firefox" / "Profiles"
    if sys.platform == "darwin":
        try:
            return Path.home() / "Library" / "Application Support" / "Firefox" / "Profiles"
        except RuntimeError:
            return None
    try:
        return Path.home() / ".mozilla" / "firefox"
    except RuntimeError:
        return None


def _scan_firefox_profiles(seen: set[tuple[str, str]]) -> tuple[bool, list[dict]]:
    root = _firefox_profiles_root()
    if root is None:
        return False, []
    try:
        if not root.is_dir():
            return False, []
        ext_files = sorted(root.glob("*/extensions.json"))
    except OSError:
        return False, []

    extensions: list[dict] = []
    for ext_file in ext_files:
        data = _read_json_dict(ext_file)
        if data is None:
            continue
        for ext in _parse_firefox_extensions(data):
            dedup_key = (ext["browser"], ext["id"])
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            extensions.append(
                {
                    "browser": ext["browser"],
                    "id": ext["id"],
                    "name": ext["name"],
                    "version": ext["version"],
                    "high_risk": ext["high_risk"],
                    "risky_perms": ext["risky_perms"],
                }
            )
    return True, extensions


def _merge_policy_dict(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    for k, v in incoming.items():
        if k == "ExtensionInstallForcelist" and isinstance(v, list):
            existing = target.get(k)
            if isinstance(existing, list):
                merged = list(existing)
                for item in v:
                    if item not in merged:
                        merged.append(item)
                target[k] = merged
            else:
                target[k] = list(v)
        else:
            target[k] = v


def _scan_windows_policies() -> dict[str, dict[str, Any]]:
    import winreg  # type: ignore[import-not-found]

    targets = [
        ("Chrome", r"Software\Policies\Google\Chrome"),
        ("Edge", r"Software\Policies\Microsoft\Edge"),
        ("Brave", r"Software\Policies\BraveSoftware\Brave"),
        ("Firefox", r"Software\Policies\Mozilla\Firefox"),
    ]
    policies: dict[str, dict[str, Any]] = {}

    for browser, subkey in targets:
        browser_pol: dict[str, Any] = {}
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    _, num_values, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_values):
                        try:
                            name, val, _ = winreg.EnumValue(key, idx)
                            if name:
                                browser_pol[str(name)] = _sanitize_json_value(val)
                        except OSError:
                            continue
            except OSError:
                pass

            forcelist_subkey = subkey + r"\ExtensionInstallForcelist"
            try:
                with winreg.OpenKey(hive, forcelist_subkey) as fkey:
                    _, num_values, _ = winreg.QueryInfoKey(fkey)
                    items: list[str] = []
                    for idx in range(num_values):
                        try:
                            _, val, _ = winreg.EnumValue(fkey, idx)
                            sval = str(val).strip()
                            if sval:
                                items.append(sval)
                        except OSError:
                            continue
                    if items:
                        _merge_policy_dict(browser_pol, {"ExtensionInstallForcelist": items})
            except OSError:
                pass

        if browser_pol:
            policies[browser] = browser_pol

    return policies


def _scan_macos_policies() -> dict[str, dict[str, Any]]:
    targets = [
        ("Chrome", Path("/Library/Managed Preferences/com.google.Chrome.plist")),
        ("Edge", Path("/Library/Managed Preferences/com.microsoft.Edge.plist")),
    ]
    policies: dict[str, dict[str, Any]] = {}
    for browser, plist_path in targets:
        try:
            if not plist_path.is_file():
                continue
            raw = plistlib.loads(plist_path.read_bytes())
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
        if isinstance(raw, dict) and raw:
            policies[browser] = _sanitize_json_value(raw)
    return policies


def _scan_linux_policies() -> dict[str, dict[str, Any]]:
    dir_targets = [
        ("Chrome", Path("/etc/opt/chrome/policies/managed")),
        ("Chromium", Path("/etc/chromium/policies/managed")),
        ("Edge", Path("/etc/opt/edge/policies/managed")),
    ]
    policies: dict[str, dict[str, Any]] = {}

    for browser, pol_dir in dir_targets:
        try:
            if not pol_dir.is_dir():
                continue
            files = sorted(pol_dir.glob("*.json"))
        except OSError:
            continue
        browser_pol: dict[str, Any] = {}
        for jf in files:
            data = _read_json_dict(jf)
            if data:
                _merge_policy_dict(browser_pol, _sanitize_json_value(data))
        if browser_pol:
            policies[browser] = browser_pol

    ff_path = Path("/etc/firefox/policies/policies.json")
    try:
        if ff_path.is_file():
            ff_data = _read_json_dict(ff_path)
            if ff_data:
                inner = ff_data.get("policies")
                ff_pol = inner if isinstance(inner, dict) else ff_data
                if ff_pol:
                    policies["Firefox"] = _sanitize_json_value(ff_pol)
    except OSError:
        pass

    return policies


def _scan_browser_policies() -> dict[str, dict[str, Any]]:
    if os.name == "nt":
        return _scan_windows_policies()
    if sys.platform == "darwin":
        return _scan_macos_policies()
    return _scan_linux_policies()


def _scan_system_proxy() -> dict[str, Any]:
    entries: list[str] = []

    if os.name == "nt":
        try:
            import winreg  # type: ignore[import-not-found]

            inet_key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, inet_key) as key:
                proxy_enable = 0
                try:
                    val, _ = winreg.QueryValueEx(key, "ProxyEnable")
                    proxy_enable = int(val)
                except (OSError, ValueError, TypeError):
                    proxy_enable = 0

                if proxy_enable == 1:
                    try:
                        srv, _ = winreg.QueryValueEx(key, "ProxyServer")
                        srv_str = str(srv).strip()
                        if srv_str:
                            entries.append(f"WinINET ProxyServer={_redact_proxy_url(srv_str)}")
                    except OSError:
                        pass

                try:
                    pac, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                    pac_str = str(pac).strip()
                    if pac_str:
                        entries.append(f"WinINET AutoConfigURL={_redact_proxy_url(pac_str)}")
                except OSError:
                    pass
        except OSError:
            pass

    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        raw = os.environ.get(var) or os.environ.get(var.lower()) or ""
        cleaned = raw.strip()
        if cleaned:
            entries.append(f"env:{var}={_redact_proxy_url(cleaned)}")

    return {
        "active": bool(entries),
        "summary": "; ".join(entries) if entries else "None",
        "entries": entries,
    }


def run_check(config: dict) -> CheckResult:
    """Audit installed browser extensions, forced browser policies, and active system/PAC proxies."""
    browsers_cfg = config.get("browsers", {})
    if not browsers_cfg.get("enabled", True):
        return CheckResult(
            name="browsers",
            category="browsers",
            status=Severity.OK,
            summary="Browser security supervision disabled in config.json",
            tool_used="disabled",
            available=False,
            findings=[],
            metadata={},
        )

    seen_exts: set[tuple[str, str]] = set()
    browsers_found, chromium_exts = _scan_chromium_profiles(seen_exts)
    ff_found, ff_exts = _scan_firefox_profiles(seen_exts)
    if ff_found:
        browsers_found.add("Firefox")

    all_exts = chromium_exts + ff_exts
    all_exts.sort(key=lambda e: (0 if e["high_risk"] else 1, e["browser"].lower(), e["name"].lower(), e["id"]))

    threat_intel_raw = str(browsers_cfg.get("threat_intel_file") or "").strip()
    blocklist = _load_extension_threat_intel(Path(threat_intel_raw)) if threat_intel_raw else set()
    malicious_hits = [e for e in all_exts if e["id"].lower() in blocklist] if blocklist else []

    policies_by_browser = _scan_browser_policies()
    critical_policies = _evaluate_forced_policies(policies_by_browser)
    proxy_info = _scan_system_proxy()

    findings: list[Finding] = []

    baseline_items = [f"{e['browser']}:{e['id']}:{e['version']}" for e in all_exts]
    digest = _short_hash(baseline_items)
    baseline_preview = ", ".join(f"{e['browser']}:{e['name']}@{e['version']}" for e in all_exts[:12])
    if len(all_exts) > 12:
        baseline_preview += f", ... (+{len(all_exts) - 12} more)"
    findings.append(
        Finding(
            id=f"browsers:extensions-baseline:{digest}",
            category="browsers",
            severity=Severity.INFO,
            title=f"Browser extensions baseline ({len(all_exts)} extension(s), hash {digest})",
            detail=baseline_preview or "No browser extensions detected.",
            remediation="Inspect diff alerts if an unexpected browser extension is installed.",
            source="browser-profiles",
        )
    )

    if malicious_hits:
        mal_lines = [
            f"{e['browser']} | {e['name']} ({e['id']}) @{e['version']}"
            for e in malicious_hits
        ]
        findings.append(
            Finding(
                id="browsers:malicious-extension",
                category="browsers",
                severity=Severity.CRITICAL,
                title=f"{len(malicious_hits)} extension(s) matched local threat-intelligence blocklist",
                detail="\n".join(mal_lines),
                remediation="Immediately remove listed browser extensions and audit browser/account sessions.",
                source="threat-intel",
            )
        )

    high_risk = [e for e in all_exts if e["high_risk"]]
    if high_risk:
        detail_lines = [
            f"{e['browser']} | {e['name']} ({e['id']}) | {', '.join(e['risky_perms'])}"
            for e in high_risk[:10]
        ]
        if len(high_risk) > 10:
            detail_lines.append(f"... and {len(high_risk) - 10} more")
        findings.append(
            Finding(
                id="browsers:high-risk-extensions",
                category="browsers",
                severity=Severity.LOW,
                title=f"{len(high_risk)} browser extension(s) with high-risk permissions",
                detail="\n".join(detail_lines),
                remediation="Review listed extensions and remove any that are unused or untrusted.",
                source="browser-profiles",
            )
        )

    for pol in critical_policies:
        detail_parts = [f"{k}: {json.dumps(v, ensure_ascii=False)}" for k, v in pol["details"].items()]
        findings.append(
            Finding(
                id=f"browsers:forced-policy:{pol['slug']}",
                category="browsers",
                severity=Severity.MEDIUM,
                title=f"Forced policy active on {pol['browser']}: {', '.join(pol['critical_keys'])}",
                detail="\n".join(detail_parts),
                remediation=(
                    "Verify that this browser policy is intentionally managed by your organization; "
                    "unwanted ExtensionInstallForcelist or Proxy settings can indicate adware/malware."
                ),
                source="browser-policies",
            )
        )

    if proxy_info["active"]:
        findings.append(
            Finding(
                id="browsers:active-proxy",
                category="browsers",
                severity=Severity.LOW,
                title="Active system proxy or PAC configuration detected",
                detail="\n".join(proxy_info["entries"]),
                remediation="Confirm the configured system proxy or PAC URL is expected and authorized.",
                source="system-proxy",
            )
        )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    browsers_sorted = sorted(browsers_found)
    proxy_label = "active proxy" if proxy_info["active"] else "no active proxy"
    summary = (
        f"{len(browsers_sorted)} browser(s), {len(all_exts)} extension(s) "
        f"({len(high_risk)} high-risk), {len(critical_policies)} forced policy(s), {proxy_label}"
    )

    return CheckResult(
        name="browsers",
        category="browsers",
        status=status,
        summary=summary,
        tool_used="browser-profiles+policies+proxy",
        available=True,
        findings=findings,
        metadata={
            "browsers_found": browsers_sorted,
            "extensions": all_exts,
            "extensions_count": len(all_exts),
            "high_risk_count": len(high_risk),
            "forced_policies": policies_by_browser,
            "forced_policies_count": len(critical_policies),
            "active_proxy": bool(proxy_info["active"]),
            "proxy_summary": proxy_info["summary"],
            "threat_intel_loaded": bool(blocklist),
            "malicious_extensions_count": len(malicious_hits),
        },
    )
