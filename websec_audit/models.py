"""Data structures shared by the fetcher, the checks and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, value: str) -> Severity:
        return cls[value.upper()]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    evidence: str
    remediation: str
    cwe: int | None = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.name.lower(),
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": f"CWE-{self.cwe}" if self.cwe else None,
        }


@dataclass
class TLSInfo:
    protocol: str | None = None
    cipher: str | None = None
    not_after: datetime | None = None
    error: str | None = None


@dataclass
class Snapshot:
    """Everything observed about a target. Checks only ever read this object."""

    url: str
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    redirects: list[str] = field(default_factory=list)
    tls: TLSInfo | None = None
    http_final_url: str | None = None
    has_security_txt: bool | None = None

    def get(self, name: str) -> str | None:
        """Return a header value. Repeated headers are joined as in RFC 9110."""
        values = self.get_all(name)
        return ", ".join(values) if values else None

    def get_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def is_https(self) -> bool:
        return self.url.lower().startswith("https://")
