"""Configuration loader with safe defaults and deep-merge support."""

from __future__ import annotations

import copy
import json
import socket
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "hostname": "",
    "state_dir": "state",
    "report_dir": "reports",
    "ignore_finding_ids": [],
    "history": {
        "enabled": True,
        "max_entries": 90,
    },
    "network": {
        "exposed_ports_whitelist": [80, 443],
        "outbound_ports_whitelist": [53, 80, 123, 443],
    },
    "crypto": {
        "tls_targets": [],
        "local_cert_paths": ["/etc/letsencrypt/live"],
        "local_key_paths": [],
        "cert_expiry_warn_days": 15,
        "cert_expiry_crit_days": 7,
        "audit_ssh_local": True,
    },
    "cve": {
        "severities": ["HIGH", "CRITICAL"],
        "ignore_unfixed": True,
        "scan_rootfs": False,
        "scan_docker_images": True,
        "check_kev": False,
        "kev_cache_path": "state/cisa_kev.json",
        "check_certfr": False,
        "certfr_cache_path": "state/certfr_alerts.json",
    },
    "updates": {
        "windows_hotfix_max_age_days": 45,
        "check_winget": True,
    },
    "system": {
        "disk_warn_percent": 85,
        "disk_crit_percent": 95,
        "ram_warn_percent": 90,
        "inode_warn_percent": 85,
        "inode_crit_percent": 95,
    },
    "hardening": {
        "defender_exclusions_allowlist": [],
        "run_lynis": False,
        "run_trivy_config": False,
        "run_hardeningkitty": False,
        "run_openscap": False,
        "run_pingcastle": False,
        "run_linux_ad_audit": False,
    },
    "persistence": {
        "enabled": True,
        "run_autorunsc": False,
    },
    "backups": {
        "targets": [],
        "restic_repos": [],
        "borg_repos": [],
    },
    "appsec": {
        "paths": [],
        "enable_sca": True,
        "enable_secrets": True,
        "enable_iac": True,
        "enable_sast": False,
    },
    "ai": {
        "enabled": True,
        "run_external_scanners": True,
        "agent_scan_allow_mcp_servers": False,
        "extra_mcp_configs": [],
        "extra_skill_paths": [],
    },
    "browsers": {
        "enabled": True,
        "threat_intel_file": "",
    },
    "runtime": {
        "unsigned_allowlist": [],
        "sigma_rules_path": "",
        "run_rootkit_checks": False,
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override values into a copy of base."""
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def load_config(config_path: str | None = None, base_dir: Path | None = None) -> dict[str, Any]:
    """Load configuration from explicit path or default config.json if present."""
    root = base_dir or Path.cwd()
    cfg = copy.deepcopy(DEFAULT_CONFIG)

    candidate: Path | None = None
    if config_path:
        candidate = Path(config_path)
    else:
        default_file = root / "config.json"
        if default_file.is_file():
            candidate = default_file

    if candidate and candidate.is_file():
        with candidate.open("r", encoding="utf-8") as fh:
            user_cfg = json.load(fh)
        if isinstance(user_cfg, dict):
            cfg = _deep_merge(cfg, user_cfg)

    if not cfg.get("hostname"):
        cfg["hostname"] = socket.gethostname()

    return cfg
