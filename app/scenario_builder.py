"""Structured Expected Scenario Builder for TRINETRA.ai triage findings.

Produces defensive, conceptual risk scenarios (attack path summary, preconditions,
affected asset, potential impact, and OWASP/MITRE/DPDP tags) without generating
actionable exploit payloads.
"""

from __future__ import annotations

import re
from typing import Any

CATEGORY_TEMPLATES: dict[str, dict[str, Any]] = {
    "BOLA/IDOR": {
        "attack_path": "An authenticated caller substitutes a foreign object identifier in the API request to retrieve or alter another user's record.",
        "preconditions": [
            "Valid low-privilege user session or bearer token.",
            "Predictable or enumerable object identifier without server-side ownership validation.",
        ],
        "potential_impact": "Unauthorized cross-tenant/cross-user data disclosure or state modification.",
        "owasp_tags": ["OWASP-API1:2023"],
        "mitre_tags": ["TA0009 Collection", "TA0006 Credential Access"],
    },
    "BFLA": {
        "attack_path": "A standard user invokes an administrative or internal-only API route due to missing function-level role enforcement.",
        "preconditions": [
            "Authenticated non-privileged session.",
            "Missing role/scope check at the endpoint handler or API gateway.",
        ],
        "potential_impact": "Privilege escalation, unauthorized administrative actions, or bulk data export.",
        "owasp_tags": ["OWASP-API5:2023"],
        "mitre_tags": ["TA0004 Privilege Escalation"],
    },
    "BOPLA/Mass_Assignment": {
        "attack_path": "Client-supplied protected properties (such as role flags or account balances) are bound directly into server models.",
        "preconditions": [
            "Write endpoint (POST/PUT/PATCH) deserializing unallowlisted JSON fields into persistence models.",
        ],
        "potential_impact": "Unauthorized privilege elevation or business-logic integrity bypass.",
        "owasp_tags": ["OWASP-API3:2023"],
        "mitre_tags": ["TA0004 Privilege Escalation", "TA0040 Impact"],
    },
    "Broken_Auth": {
        "attack_path": "Weak token verification (e.g., unsigned algorithms, accepted expired tokens, or missing auth middleware) permits impersonation.",
        "preconditions": [
            "Authentication validation flaw on protected API routes.",
        ],
        "potential_impact": "Account takeover and unauthorized access to protected user resources.",
        "owasp_tags": ["OWASP-API2:2023"],
        "mitre_tags": ["TA0001 Initial Access", "TA0006 Credential Access"],
    },
    "Injection_Candidate": {
        "attack_path": "Untrusted input reaches an interpreter or query builder without parameterization, triggering anomalous parser/DB behavior.",
        "preconditions": [
            "Dynamic query or template concatenation using user-controlled input.",
        ],
        "potential_impact": "Data integrity compromise, unauthorized query execution, or service disruption.",
        "owasp_tags": ["OWASP-API8:2023"],
        "mitre_tags": ["TA0002 Execution"],
    },
    "Misconfiguration": {
        "attack_path": "Permissive security headers, debug output, or unmasked PII fields expose sensitive internal or personal data.",
        "preconditions": [
            "Verbose error handling, overly broad CORS policy, or missing field projection.",
        ],
        "potential_impact": "Sensitive information exposure and regulatory compliance risk (DPDP/GDPR).",
        "owasp_tags": ["OWASP-API8:2023"],
        "mitre_tags": ["TA0007 Discovery", "TA0009 Collection"],
    },
    "Benign/No_Issue": {
        "attack_path": "No viable exploit path identified; observed controls enforced expected access or validation boundaries.",
        "preconditions": ["Normal authorized API interaction or properly denied probe."],
        "potential_impact": "None observed; continue routine monitoring.",
        "owasp_tags": [],
        "mitre_tags": [],
    },
}


def build_expected_scenario(
    http_summary: str,
    triage_output: dict[str, Any],
    rule_hits: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a structured defensive expected_scenario object for the audit trail."""
    category = triage_output.get("category", "Benign/No_Issue")
    template = CATEGORY_TEMPLATES.get(category, CATEGORY_TEMPLATES["Benign/No_Issue"])

    path_match = re.search(r"PATH:\s*([^\s\n]+)", http_summary, flags=re.IGNORECASE)
    affected_asset = path_match.group(1) if path_match else "/api/unknown"

    dpdp_tags: list[str] = []
    if re.search(r"(?:aadhaar|pan_number|ssn|email|phone|dob|patient|pii)", http_summary, flags=re.IGNORECASE):
        dpdp_tags.extend(["DPDP-Data-Minimization", "GDPR-Art5"])

    extra_tags: list[str] = []
    for hit in rule_hits or []:
        extra_tags.extend(hit.get("tags", []))

    return {
        "category": category,
        "severity_hint": triage_output.get("severity_hint", "info"),
        "affected_asset": affected_asset,
        "attack_path": template["attack_path"],
        "preconditions": template["preconditions"],
        "potential_impact": template["potential_impact"],
        "owasp_tags": sorted(set(template["owasp_tags"] + [t for t in extra_tags if "OWASP" in t])),
        "mitre_tags": template["mitre_tags"],
        "dpdp_tags": sorted(set(dpdp_tags)),
        "needs_human_review": True,
    }
