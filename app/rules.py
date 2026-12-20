"""Deterministic HTTP/API security rule checks for OWASP API Security Top 10 and DPDP PII leaks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

ALLOWED_CATEGORIES = (
    "BOLA/IDOR",
    "BFLA",
    "BOPLA/Mass_Assignment",
    "Broken_Auth",
    "Injection_Candidate",
    "Misconfiguration",
    "Benign/No_Issue",
)


@dataclass
class RuleFinding:
    rule_id: str
    category: str
    severity_hint: str
    confidence: str
    reason: str
    tags: list[str] = field(default_factory=list)


def _extract_user_and_owner_ids(text: str) -> tuple[str | None, list[str]]:
    """Extract sanitized caller user_id and resource owner_user_id/account_id mentions."""
    caller_match = re.search(
        r"(?:auth|token|caller|session|jwt)[^\n]{0,80}?(?:user_id|sub|uid)\s*[=:]\s*([A-Za-z0-9_-]+)",
        text,
        flags=re.IGNORECASE,
    )
    caller_id = caller_match.group(1) if caller_match else None

    owner_matches = re.findall(
        r"(?:owner_user_id|owner_id|account_owner|target_user_id|patient_id)\s*[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_-]+)",
        text,
        flags=re.IGNORECASE,
    )
    return caller_id, owner_matches


def _is_denied_status(text: str) -> bool:
    return bool(re.search(r"STATUS:\s*(?:401|403|404|422|429)\b", text, flags=re.IGNORECASE))


def _is_success_status(text: str) -> bool:
    return bool(re.search(r"STATUS:\s*20[0124]\b", text, flags=re.IGNORECASE))


def run_deterministic_checks(http_summary: str) -> dict[str, Any]:
    """Run deterministic, zero-network OWASP API + DPDP rule checks on a sanitized HTTP summary."""
    findings: list[RuleFinding] = []
    denied = _is_denied_status(http_summary)
    succeeded = _is_success_status(http_summary)

    # 1. BOLA / IDOR: Authenticated caller accesses a different owner's resource with 2xx
    caller_id, owner_ids = _extract_user_and_owner_ids(http_summary)
    if succeeded and caller_id and owner_ids:
        mismatched = [oid for oid in owner_ids if oid != caller_id]
        if mismatched:
            findings.append(
                RuleFinding(
                    rule_id="DET-API1-BOLA-OWNER-MISMATCH",
                    category="BOLA/IDOR",
                    severity_hint="high",
                    confidence="high",
                    reason=f"Caller user_id={caller_id} received 2xx response containing resource owned by {mismatched[0]}.",
                    tags=["OWASP-API1:2023", "BOLA", "IDOR"],
                )
            )

    # 2. BFLA: Non-admin / standard role calling admin/internal endpoint with 2xx
    admin_route = re.search(
        r"PATH:\s*/[^\s]*(?:/admin/|/internal/|/roles|/permissions|/users/export|/audit/purge)",
        http_summary,
        flags=re.IGNORECASE,
    )
    non_admin_role = re.search(r"role\s*[=:]\s*(?:user|customer|guest|viewer|member)\b", http_summary, flags=re.IGNORECASE)
    if succeeded and admin_route and non_admin_role:
        findings.append(
            RuleFinding(
                rule_id="DET-API5-BFLA-PRIVILEGED-ROUTE",
                category="BFLA",
                severity_hint="critical",
                confidence="high",
                reason="Standard user role invoked administrative endpoint and received a 2xx response.",
                tags=["OWASP-API5:2023", "BFLA"],
            )
        )

    # 3. BOPLA / Mass Assignment: Sensitive privilege/balance fields accepted in client write body
    write_method = re.search(r"METHOD:\s*(?:POST|PUT|PATCH)\b", http_summary, flags=re.IGNORECASE)
    sensitive_write = re.search(
        r"REQUEST_BODY:[^\n]*(?:\"role\"\s*:\s*\"admin\"|\"is_admin\"\s*:\s*true|\"is_verified\"\s*:\s*true|\"balance\"\s*:|\"discount_pct\"\s*:\s*100)",
        http_summary,
        flags=re.IGNORECASE,
    )
    if succeeded and write_method and sensitive_write:
        findings.append(
            RuleFinding(
                rule_id="DET-API3-BOPLA-MASS-ASSIGNMENT",
                category="BOPLA/Mass_Assignment",
                severity_hint="high",
                confidence="high",
                reason="Write request supplied privileged/protected attributes that appear accepted in a 2xx response.",
                tags=["OWASP-API3:2023", "BOPLA", "Mass_Assignment"],
            )
        )

    # 4. Broken Auth: alg=none, missing auth on protected route, or leaked password/reset token
    weak_jwt = re.search(r"(?:alg\s*[:=]\s*\"?none\"?|AUTH:\s*none\b|unsigned_jwt|expired_token_accepted)", http_summary, flags=re.IGNORECASE)
    protected_path = re.search(r"PATH:\s*/api/[^\s]*(?:profile|account|wallet|billing|settings|token|session)", http_summary, flags=re.IGNORECASE)
    if succeeded and (weak_jwt and (protected_path or "alg" in http_summary.lower())):
        findings.append(
            RuleFinding(
                rule_id="DET-API2-BROKEN-AUTH",
                category="Broken_Auth",
                severity_hint="critical",
                confidence="high",
                reason="Protected endpoint succeeded with missing, unsigned (alg=none), or invalid authentication context.",
                tags=["OWASP-API2:2023", "Broken_Auth"],
            )
        )

    # 5. Injection Candidate: SQL/NoSQL/Command/SSTI error signatures or structural injection markers
    inj_pattern = re.search(
        r"(?:SQL syntax|unterminated quoted string|pg_query|mysql_fetch|\$ne\b|\$gt\b|UNION\s+SELECT|;\s*cat\s+/etc/passwd|\{\{7\*7\}\}|49\s+from\s+template)",
        http_summary,
        flags=re.IGNORECASE,
    )
    if inj_pattern and not denied:
        findings.append(
            RuleFinding(
                rule_id="DET-API8-INJECTION-INDICATOR",
                category="Injection_Candidate",
                severity_hint="high",
                confidence="medium",
                reason="Request/response contains database syntax error or query operator injection indicator.",
                tags=["OWASP-API8:2023", "Injection_Candidate"],
            )
        )

    # 6. Misconfiguration / DPDP PII Leak: CORS wildcard+credentials, stack traces, or unmasked PII dump
    cors_misconfig = re.search(
        r"Access-Control-Allow-Origin:\s*\*[^\n]*Access-Control-Allow-Credentials:\s*true",
        http_summary,
        flags=re.IGNORECASE | re.DOTALL,
    )
    debug_trace = re.search(r"(?:Traceback \(most recent call last\)|at [A-Za-z0-9_.]+\(.*?:\d+\)|\"debug_env\"\s*:)", http_summary)
    pii_dump = re.search(
        r"(?:aadhaar|pan_number|ssn|password_hash|private_key)\s*[\"']?\s*:",
        http_summary,
        flags=re.IGNORECASE,
    )
    if (cors_misconfig or debug_trace or (succeeded and pii_dump)) and not denied:
        tags = ["OWASP-API8:2023", "Misconfiguration"]
        if pii_dump:
            tags.extend(["DPDP", "PII_EXPOSURE"])
        findings.append(
            RuleFinding(
                rule_id="DET-API8-MISCONFIG-OR-PII",
                category="Misconfiguration",
                severity_hint="medium" if not pii_dump else "high",
                confidence="high" if (cors_misconfig or pii_dump) else "medium",
                reason="Response exposes excessive sensitive PII, debug stack trace, or permissive CORS credentials.",
                tags=tags,
            )
        )

    top_finding = findings[0] if findings else None
    return {
        "rule_hits": [
            {
                "rule_id": f.rule_id,
                "category": f.category,
                "severity_hint": f.severity_hint,
                "confidence": f.confidence,
                "reason": f.reason,
                "tags": f.tags,
            }
            for f in findings
        ],
        "recommended_category": top_finding.category if top_finding else "Benign/No_Issue",
        "denied_by_server": denied,
    }


PUBLIC_STATIC_PATHS = frozenset({"/", "/login.php", "/robots.txt", "/favicon.ico"})

_DATE_PATH_SEGMENT_RE = re.compile(
    r"/(?:19|20)\d{2}/(?:0?[1-9]|1[0-2])(?:/(?:0?[1-9]|[12]\d|3[01]))?(?=/|$)"
)
_NUMERIC_SEGMENT_RE = re.compile(r"(?:^|/)\d+(?:/|$)")
_UUID_SEGMENT_RE = re.compile(
    r"(?:^|/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/|$)",
    flags=re.IGNORECASE,
)
_ID_QUERY_PARAM_RE = re.compile(
    r"(?:^|&)(?:[a-z0-9_]*_)?(?:id|uid|uuid|account|order|user|record|invoice|doc|profile|item)=[^&\s]+",
    flags=re.IGNORECASE,
)

SENSITIVE_LEAK_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|SQL syntax|SQLState=|pg_query|mysql_fetch|sqlite3\."
    r"|password_hash|private_key|aadhaar|pan_number|ssn|AKIA[0-9A-Z]{16}|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY"
    r"|\"debug_env\"\s*:)",
    flags=re.IGNORECASE,
)


def extract_status_code(text: str) -> int | None:
    """Extract numeric HTTP status code from a sanitized HTTP summary."""
    match = re.search(r"STATUS:\s*(\d{3})\b", text, flags=re.IGNORECASE)
    return int(match.group(1)) if match else None


def _extract_method_and_path(text: str) -> tuple[str | None, str | None]:
    method_m = re.search(r"METHOD:\s*([A-Z]+)\b", text, flags=re.IGNORECASE)
    path_m = re.search(r"PATH:\s*([^\s\n]+)", text, flags=re.IGNORECASE)
    method = method_m.group(1).upper() if method_m else None
    raw_path = path_m.group(1) if path_m else None
    clean_path = raw_path.split("?", 1)[0] if raw_path else None
    return method, clean_path


def has_object_identifier(text_or_url: str) -> bool:
    """Return True if the PATH or URL contains a numeric/UUID segment or an ID-like query param."""
    text = str(text_or_url or "")
    path_m = re.search(r"PATH:\s*([^\s\n]+)", text, flags=re.IGNORECASE)
    if path_m:
        raw_target = path_m.group(1)
    else:
        url_m = re.search(r"https?://[^/\s]+([^\s]*)", text, flags=re.IGNORECASE)
        raw_target = url_m.group(1) if url_m else text.strip()
    path_part, _, query_part = raw_target.partition("?")
    sanitized_path = _DATE_PATH_SEGMENT_RE.sub("/", path_part)
    return bool(
        _NUMERIC_SEGMENT_RE.search(sanitized_path)
        or _UUID_SEGMENT_RE.search(sanitized_path)
        or (query_part and _ID_QUERY_PARAM_RE.search(query_part))
    )


def cap_uncorroborated_severity(severity: str, rule_hits: list[Any] | None) -> str:
    """Cap LLM-assigned high/critical severity to medium when no deterministic rule corroborates it."""
    sev = str(severity or "medium").strip().lower()
    if not rule_hits and sev in ("high", "critical"):
        return "medium"
    return sev


def evaluate_tier1_gate(
    http_summary: str,
    det_result: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Evaluate Tier 1 deterministic fast-path gate.

    Returns a structured triage dict if confident (`tier1_rules`), or None when
    the request is ambiguous and must be escalated to Tier 2 (`qwen05b_gguf`).
    """
    det = det_result if det_result is not None else run_deterministic_checks(http_summary)
    hits = det.get("rule_hits", [])
    status_code = extract_status_code(http_summary)
    method, clean_path = _extract_method_and_path(http_summary)
    caller_id, owner_ids = _extract_user_and_owner_ids(http_summary)
    admin_route = re.search(
        r"PATH:\s*/[^\s]*(?:/admin/|/internal/|/roles|/permissions|/users/export|/audit/purge)",
        http_summary,
        flags=re.IGNORECASE,
    )

    # 1. Server properly denied probe/request (401/403/404) -> immediate benign fast-path
    if status_code in {401, 403, 404} and not hits:
        return {
            "category": "Benign/No_Issue",
            "severity_hint": "info",
            "confidence": "high",
            "reasoning": f"Tier 1 fast-path: server enforced boundary with HTTP {status_code}; no vulnerability impact observed.",
            "verification_step": "Confirm audit telemetry logged the denied request; no remediation required.",
            "needs_human_review": True,
            "tier1_rule": f"TIER1-DENIED-{status_code}",
        }

    # 2. Header-level Misconfiguration checks on 200 OK HTML/text responses before benign exit
    is_public_text_ct = bool(
        re.search(r"content-type\s*:\s*text/(?:html|plain)\b", http_summary, flags=re.IGNORECASE)
    )
    is_html_ct = bool(re.search(r"content-type\s*:\s*text/html\b", http_summary, flags=re.IGNORECASE))
    has_cors_creds_wildcard = bool(
        re.search(
            r"Access-Control-Allow-Origin:\s*\*[^\n]*Access-Control-Allow-Credentials:\s*true",
            http_summary,
            flags=re.IGNORECASE | re.DOTALL,
        )
    )
    if (
        method == "GET"
        and status_code == 200
        and is_public_text_ct
        and not hits
        and not has_cors_creds_wildcard
        and not SENSITIVE_LEAK_RE.search(http_summary)
    ):
        disclosed_headers = re.findall(
            r"(x-powered-by\s*:\s*[^|\n]+|server\s*:\s*[A-Za-z0-9_.-]+/\d+(?:\.\d+)*)",
            http_summary,
            flags=re.IGNORECASE,
        )
        has_headers_block = bool(re.search(r"RESPONSE_HEADERS\s*:", http_summary, flags=re.IGNORECASE))
        missing_hardening: list[str] = []
        if is_html_ct and has_headers_block:
            if not re.search(r"content-security-policy\s*:", http_summary, flags=re.IGNORECASE):
                missing_hardening.append("Content-Security-Policy")
            if not re.search(r"x-content-type-options\s*:", http_summary, flags=re.IGNORECASE):
                missing_hardening.append("X-Content-Type-Options")
            if (
                re.search(r"strict-transport-security", http_summary, flags=re.IGNORECASE)
                and not re.search(r"RESPONSE_HEADERS:[^\n]*strict-transport-security\s*:", http_summary, flags=re.IGNORECASE)
            ) or (
                "https://" in http_summary.lower()
                and not re.search(r"strict-transport-security\s*:", http_summary, flags=re.IGNORECASE)
            ):
                missing_hardening.append("Strict-Transport-Security")

        if disclosed_headers or missing_hardening:
            reasons: list[str] = []
            steps: list[str] = []
            if disclosed_headers:
                cleaned_hdrs = ", ".join(h.strip() for h in disclosed_headers)
                reasons.append(f"Technology/version disclosure header exposed ({cleaned_hdrs})")
                steps.append("Remove X-Powered-By and suppress Server version tokens")
            if missing_hardening:
                reasons.append(f"Missing recommended security hardening headers ({', '.join(missing_hardening)})")
                steps.append(f"Add {', '.join(missing_hardening)} response headers")
            return {
                "category": "Misconfiguration",
                "severity_hint": "low",
                "confidence": "high",
                "reasoning": "; ".join(reasons) + ".",
                "verification_step": "; ".join(steps) + ".",
                "needs_human_review": True,
                "tier1_rule": "TIER1-HEADER-MISCONFIG",
            }

        if clean_path in PUBLIC_STATIC_PATHS:
            return {
                "category": "Benign/No_Issue",
                "severity_hint": "info",
                "confidence": "high",
                "reasoning": f"Tier 1 fast-path: public static/HTML GET {clean_path} returned 200 OK with no sensitive leaks.",
                "verification_step": "No action required; routine public page response.",
                "needs_human_review": True,
                "tier1_rule": "TIER1-PUBLIC-STATIC-HTML",
            }

    # 2. Clean caller_id == owner_id with no privileged/admin escalation or rule hits
    if (
        status_code is not None
        and 200 <= status_code < 300
        and caller_id
        and owner_ids
        and all(oid == caller_id for oid in owner_ids)
        and not admin_route
        and not hits
    ):
        return {
            "category": "Benign/No_Issue",
            "severity_hint": "info",
            "confidence": "high",
            "reasoning": f"Tier 1 fast-path: caller user_id={caller_id} matches resource owner with no privilege escalation.",
            "verification_step": "No action needed; normal authorized owner access.",
            "needs_human_review": True,
            "tier1_rule": "TIER1-OWNER-MATCH",
        }

    # 3. Unambiguous high-confidence deterministic vulnerability rule match
    unique_categories = {h["category"] for h in hits}
    if len(unique_categories) == 1 and hits[0].get("confidence") == "high":
        top = hits[0]
        return {
            "category": top["category"],
            "severity_hint": top["severity_hint"],
            "confidence": "high",
            "reasoning": f"Tier 1 fast-path ({top['rule_id']}): {top['reason']}",
            "verification_step": f"Verify deterministic finding {top['rule_id']} in staging and confirm remediation.",
            "needs_human_review": True,
            "tier1_rule": top["rule_id"],
        }

    # 4. Safe non-ID GET 2xx with no deterministic hits -> Tier 1 benign fast-path (avoid BOLA false positives)
    if (
        method == "GET"
        and status_code is not None
        and 200 <= status_code < 300
        and not hits
        and not admin_route
        and not has_object_identifier(http_summary)
    ):
        return {
            "category": "Benign/No_Issue",
            "severity_hint": "info",
            "confidence": "medium",
            "reasoning": (
                f"Tier 1 fast-path: GET {clean_path or '/'} returned {status_code} OK "
                "with no deterministic hits and no object identifier in path or query."
            ),
            "verification_step": "No object identifier or header/rule defect detected; confirm intended public/non-ID behavior.",
            "needs_human_review": True,
            "tier1_rule": "TIER1-NO-OBJECT-ID",
        }

    # Otherwise ambiguous -> escalate to Tier 2 LLM
    return None

