"""Opt-in external CLI adapter (Nuclei / OWASP ZAP JSON importer) guarded by env flag."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any

from app.scanners.base import Finding, ScanProfile

ACTIVE_SCANNER_ENV_FLAG = "TRINETRA_ENABLE_ACTIVE_SCANNERS"
ALLOWED_CLI_TOOLS = ("nuclei", "zap-cli")

_SEV_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
}


def is_active_scanner_enabled() -> bool:
    """Return True only when TRINETRA_ENABLE_ACTIVE_SCANNERS=1."""
    return os.getenv(ACTIVE_SCANNER_ENV_FLAG, "0").strip() == "1"


def parse_nuclei_jsonl(raw_jsonl: str) -> list[Finding]:
    """Normalize Nuclei JSONL lines into TRINETRA.ai Finding objects."""
    findings: list[Finding] = []
    for idx, line in enumerate(str(raw_jsonl or "").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        sev = _SEV_MAP.get(str(info.get("severity") or "info").lower(), "info")
        title = str(info.get("name") or row.get("template-id") or f"Nuclei Finding {idx}")
        matched_at = str(row.get("matched-at") or row.get("host") or "-")
        rem = info.get("remediation")
        remediation = [str(rem)] if rem else ["Apply vendor patch or harden configuration flagged by template."]
        findings.append(
            Finding(
                id=f"NUC-{idx:02d}",
                title=title,
                category="Misconfiguration",
                severity=sev,
                route="scanner_active",
                evidence_summary=f"Template {row.get('template-id', 'unknown')} matched at {matched_at}",
                raw_evidence=row,
                remediation=remediation,
                verification_check=f"Re-run template {row.get('template-id', 'nuclei')} after remediation to confirm non-match.",
                url=matched_at,
                confidence="high",
                reasoning=str(info.get("description") or title),
            )
        )
    return findings


def parse_zap_json(raw_json: str | dict[str, Any]) -> list[Finding]:
    """Normalize OWASP ZAP JSON alert report into TRINETRA.ai Finding objects."""
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []
    idx = 0
    for site in data.get("site") or []:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or site.get("name") or "-")
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            idx += 1
            risk_raw = str(alert.get("riskdesc") or "Info").split()[0].lower()
            sev = _SEV_MAP.get(risk_raw, "info")
            title = str(alert.get("alert") or alert.get("name") or f"ZAP Alert {idx}")
            solution = str(alert.get("solution") or "").strip()
            instances = alert.get("instances") or []
            first_uri = str(instances[0].get("uri")) if instances and isinstance(instances[0], dict) else site_name
            findings.append(
                Finding(
                    id=f"ZAP-{idx:02d}",
                    title=title,
                    category="Misconfiguration",
                    severity=sev,
                    route="scanner_active",
                    evidence_summary=f"ZAP alert '{title}' on {first_uri}",
                    raw_evidence=alert,
                    remediation=[solution] if solution else ["Follow OWASP ZAP remediation guidance for this alert."],
                    verification_check=f"Re-verify {first_uri} cleanly passes ZAP passive/active check for {title}.",
                    url=first_uri,
                    confidence=str(alert.get("confidence") or "medium").lower(),
                    reasoning=str(alert.get("desc") or title),
                )
            )
    return findings


class ExternalCliAdapter:
    """Subprocess adapter stub for Nuclei / OWASP ZAP; strictly gated behind opt-in flag."""

    name: str = "external_cli"
    profile: ScanProfile = "active"

    def collect(self, target_url: str, context: dict[str, Any] | None = None) -> list[Finding]:
        if not is_active_scanner_enabled():
            return []

        ctx = context or {}
        if ctx.get("nuclei_jsonl"):
            return parse_nuclei_jsonl(str(ctx["nuclei_jsonl"]))
        if ctx.get("zap_json"):
            return parse_zap_json(ctx["zap_json"])

        tool = str(ctx.get("external_tool") or "").strip().lower()
        if tool not in ALLOWED_CLI_TOOLS:
            return []

        exe = shutil.which(tool)
        if not exe:
            return []

        if tool == "nuclei":
            cmd = [exe, "-u", target_url, "-jsonl", "-silent"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
            return parse_nuclei_jsonl(proc.stdout)

        # zap-cli stub: expects pre-configured daemon; returns empty if daemon unreachable
        cmd = [exe, "alerts", "-l", "Low", "-f", "json"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        try:
            return parse_zap_json(proc.stdout)
        except json.JSONDecodeError:
            return []
