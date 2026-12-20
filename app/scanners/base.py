"""Base Finding schema and ScannerPlugin protocol for TRINETRA.ai collectors."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

ScanProfile = Literal["passive", "active"]


@dataclass
class Finding:
    """Normalized security finding emitted by any passive or active collector."""

    id: str
    title: str
    category: str
    severity: str
    route: str
    evidence_summary: str
    raw_evidence: dict[str, Any] = field(default_factory=dict)
    remediation: list[str] = field(default_factory=list)
    verification_check: str = ""
    url: str = ""
    reachable: bool = True
    http_status: int | str = "-"
    confidence: str = ""
    triage_ms: float | None = None
    json_valid: bool = True
    reasoning: str = ""
    exploit_analysis: str = ""
    headers: dict[str, Any] = field(default_factory=dict)
    missing_security_headers: list[str] = field(default_factory=list)
    error: str = ""
    corroborated: bool = False
    model_commentary: dict[str, Any] | None = None

    def to_report_dict(self) -> dict[str, Any]:
        """Convert normalized Finding into the unified report_generator payload."""
        raw_ev = self.raw_evidence if isinstance(self.raw_evidence, dict) else {}
        out: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "url": self.url or str(raw_ev.get("url") or "-"),
            "reachable": self.reachable,
            "http_status": self.http_status,
            "headers": self.headers or raw_ev.get("headers") or {},
            "raw_headers": raw_ev.get("raw_headers") or {},
            "raw_html": raw_ev.get("raw_html") or "",
            "evidence": raw_ev.get("evidence") or ({"summary": self.evidence_summary} if self.evidence_summary else {}),
            "evidence_summary": self.evidence_summary,
            "raw_evidence": raw_ev,
            "missing_security_headers": self.missing_security_headers,
            "body_preview": self.evidence_summary,
            "route": self.route,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "triage_ms": self.triage_ms,
            "json_valid": self.json_valid,
            "reasoning": self.reasoning or self.title,
            "exploit_analysis": self.exploit_analysis,
            "remediation": list(self.remediation),
            "verification_check": self.verification_check,
            "error": self.error,
            "corroborated": self.corroborated,
        }
        if self.model_commentary is not None:
            out["model_commentary"] = dict(self.model_commentary)
        return out


@runtime_checkable
class ScannerPlugin(Protocol):
    """Protocol implemented by all passive and opt-in active scanner collectors."""

    name: str
    profile: ScanProfile

    def collect(self, target_url: str, context: dict[str, Any] | None = None) -> list[Finding]:
        """Collect normalized Finding objects for `target_url`."""
        ...
