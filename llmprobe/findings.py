"""Common finding model shared by the API scanner and the static analyzer."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Optional

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str          # e.g. "OWASP-LLM01: Prompt Injection" or "CWE-95"
    location: str          # endpoint (API) or file path (SAST)
    evidence: str
    remediation: str
    line: Optional[int] = None
    snippet: str = ""
    status: str = "open"   # open | new | existing | fixed  (set by baseline diff)
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity {self.severity!r}")

    @property
    def fingerprint(self) -> str:
        """Stable ID that survives line-number shifts, used for remediation tracking."""
        key = "|".join([self.rule_id, self.location, " ".join(self.snippet.split())])
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d)
        d.pop("fingerprint", None)
        return cls(**d)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.location, f.line or 0, f.rule_id))


def at_or_above(findings: list[Finding], threshold: str) -> list[Finding]:
    t = SEVERITY_RANK[threshold]
    return [f for f in findings if SEVERITY_RANK[f.severity] >= t and f.status != "fixed"]
