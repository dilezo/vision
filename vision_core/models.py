"""Core data models for Vision security and exposure reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


class Severity:
    """Normalized severity levels ordered from highest to lowest impact."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    NOT_INSTALLED = "NOT INSTALLED"
    OK = "OK"

    ORDER = {
        CRITICAL: 5,
        HIGH: 4,
        MEDIUM: 3,
        LOW: 2,
        INFO: 1,
        NOT_INSTALLED: 1,
        OK: 0,
    }

    @classmethod
    def rank(cls, value: str) -> int:
        """Return numeric rank for sorting and max-severity aggregation."""
        return cls.ORDER.get(value, 0)

    @classmethod
    def highest(cls, severities: list[str], default: str = OK) -> str:
        """Return the highest actionable severity in a list, ignoring INFO so pure-INFO checks roll up to OK."""
        effective = [s for s in severities if s != cls.INFO]
        if not effective:
            return default
        return max(effective, key=cls.rank)


@dataclass
class Finding:
    """Single actionable or informational observation with a deterministic ID."""

    id: str
    category: str
    severity: str
    title: str
    detail: str
    remediation: str = ""
    source: str = ""
    mitre: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a plain dictionary."""
        return asdict(self)


@dataclass
class CheckResult:
    """Result returned by an individual supervision check module."""

    name: str
    category: str
    status: str
    summary: str
    tool_used: str
    available: bool
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize check result including nested findings."""
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


@dataclass
class Report:
    """Full machine supervision report produced by a Vision run."""

    version: str
    timestamp: str
    hostname: str
    os_name: str
    os_version: str
    platform: str
    checks: list[CheckResult] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize report to a JSON-compatible dictionary."""
        return {
            "version": self.version,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "platform": self.platform,
            "summary": self.summary,
            "checks": [c.to_dict() for c in self.checks],
        }
