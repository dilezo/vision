"""Offline Sigma-inspired rule engine using pure Python stdlib and JSON rules."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_SIGMA_RULES: list[dict[str, Any]] = [
    {
        "id": "win-shadow-delete",
        "title": "Volume shadow copy deletion (vssadmin/wmic/wbadmin)",
        "level": "critical",
        "logsource": "any",
        "contains_all": [],
        "contains_any": [
            "vssadmin delete shadows",
            "vssadmin.exe delete shadows",
            "shadowcopy delete",
            "wbadmin delete catalog",
            "bcdedit /set {default} recoveryenabled no",
        ],
        "mitre": ["T1490", "D3-BA"],
    },
    {
        "id": "win-eventlog-clear",
        "title": "Security/System event log clearing via wevtutil/Clear-EventLog",
        "level": "high",
        "logsource": "any",
        "contains_all": [],
        "contains_any": [
            "wevtutil cl ",
            "wevtutil.exe cl ",
            "clear-eventlog ",
        ],
        "mitre": ["T1070.001", "D3-FEV"],
    },
    {
        "id": "linux-log-tamper",
        "title": "Shell history or log tampering (history -c / shred /var/log)",
        "level": "high",
        "logsource": "cmdline",
        "contains_all": [],
        "contains_any": [
            "shred /var/log",
            "rm -rf /var/log",
            "ln -sf /dev/null ~/.bash_history",
        ],
        "mitre": ["T1070.003", "D3-FEV"],
    },
    {
        "id": "cross-certutil-decode",
        "title": "Base64 payload decoding via certutil",
        "level": "high",
        "logsource": "cmdline",
        "contains_all": ["certutil", "-decode"],
        "contains_any": [],
        "mitre": ["T1140", "D3-PSA"],
    },
]

_LEVEL_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "informational": 0,
    "info": 0,
}

_REDACT_KV_RE = re.compile(
    r"(password|passwd|pwd|token|secret|api[_-]?key)(\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_REDACT_FLAG_RE = re.compile(
    r"(--?(?:password|passwd|pwd|token|secret|api[_-]?key)\s+)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_REDACT_BEARER_RE = re.compile(r"(Bearer\s+)(?:\"[^\"]*\"|'[^']*'|\S+)", re.IGNORECASE)


def redact_and_truncate(text: str, limit: int = 180) -> str:
    """Redact credentials, tokens, and Bearer secrets from text and cap its length."""
    cleaned = re.sub(r"[\r\n\x00]+", " ", text).strip()
    redacted = _REDACT_KV_RE.sub(r"\1\2***", cleaned)
    redacted = _REDACT_FLAG_RE.sub(r"\1***", redacted)
    redacted = _REDACT_BEARER_RE.sub(r"\1***", redacted)
    if len(redacted) > limit:
        return redacted[: limit - 3].rstrip() + "..."
    return redacted


def _normalize_term_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [str(item) for item in value if item is not None and str(item)]
    return []


def _normalize_rule(raw: object) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    rule_id = str(raw.get("id") or "").strip()
    if not rule_id:
        return None
    contains_all = _normalize_term_list(raw.get("contains_all"))
    contains_any = _normalize_term_list(raw.get("contains_any"))
    if not contains_all and not contains_any:
        return None

    title = str(raw.get("title") or rule_id).strip()
    level = str(raw.get("level") or "medium").strip().lower()
    if level not in _LEVEL_RANK:
        level = "medium"
    logsource = str(raw.get("logsource") or "any").strip().lower() or "any"
    raw_mitre = raw.get("mitre")
    mitre = [str(m).strip() for m in raw_mitre if m is not None and str(m).strip()] if isinstance(raw_mitre, list) else []

    return {
        "id": rule_id,
        "title": title,
        "level": level,
        "logsource": logsource,
        "contains_all": contains_all,
        "contains_any": contains_any,
        "mitre": mitre,
    }


def load_sigma_rules(custom_path: str | None = None) -> list[dict[str, Any]]:
    """Load built-in Sigma rules plus an optional user JSON rule file."""
    rules: list[dict[str, Any]] = [copy.deepcopy(r) for r in DEFAULT_SIGMA_RULES]
    if not custom_path or not str(custom_path).strip():
        return rules

    path = Path(str(custom_path).strip())
    try:
        if not path.is_file():
            return rules
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return rules

    if isinstance(data, dict):
        raw_items = data.get("rules")
    elif isinstance(data, list):
        raw_items = data
    else:
        raw_items = None

    if not isinstance(raw_items, list):
        return rules

    for item in raw_items:
        norm = _normalize_rule(item)
        if norm is not None:
            rules.append(norm)

    return rules


def evaluate_sigma_rules(events: list[dict[str, Any]], rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Evaluate normalized events against Sigma rules with self-exclusion, redaction, and deduplication."""
    if not events or not rules:
        return []

    normalized_rules: list[tuple[dict[str, Any], list[str], list[str]]] = []
    for raw_rule in rules:
        norm = _normalize_rule(raw_rule)
        if norm is None:
            continue
        all_terms = [t.lower() for t in norm["contains_all"] if t]
        any_terms = [t.lower() for t in norm["contains_any"] if t]
        normalized_rules.append((norm, all_terms, any_terms))

    if not normalized_rules:
        return []

    hits: list[dict[str, Any]] = []
    matched_ids: set[str] = set()

    for ev in events:
        if not isinstance(ev, dict):
            continue
        raw_text = ev.get("text")
        if raw_text is None:
            continue
        text = str(raw_text)
        if not text.strip():
            continue
        text_low = text.lower()
        if "vision.py" in text_low or "vision_core" in text_low:
            continue

        ev_logsource = str(ev.get("logsource") or "").strip().lower()
        source_detail = str(ev.get("source_detail") or "").strip()

        for rule, all_terms, any_terms in normalized_rules:
            rule_id = rule["id"]
            if rule_id in matched_ids:
                continue
            rule_ls = rule["logsource"]
            if rule_ls != "any" and rule_ls != ev_logsource:
                continue
            if all_terms and not all(term in text_low for term in all_terms):
                continue
            if any_terms and not any(term in text_low for term in any_terms):
                continue

            matched_ids.add(rule_id)
            display_raw = f"{source_detail}: {text}" if source_detail else text
            hits.append(
                {
                    "id": rule_id,
                    "title": rule["title"],
                    "level": rule["level"],
                    "logsource": ev_logsource or rule_ls,
                    "source_detail": source_detail,
                    "matched_text": redact_and_truncate(display_raw, limit=180),
                    "mitre": list(rule["mitre"]),
                }
            )

    hits.sort(key=lambda item: -_LEVEL_RANK.get(str(item.get("level") or "").lower(), 0))
    return hits[:10]
