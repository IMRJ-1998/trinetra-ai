"""Passive Set-Cookie security flag and Access-Control-* CORS inspection collector."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import httpx

from app import scope
from app.scanners.base import Finding, ScanProfile
from app.scanners.http_passive import audited_http_get


def _redact_cookie_header(raw_cookie: str) -> tuple[str, dict[str, bool]]:
    """Extract cookie name (never value) and security flag booleans."""
    parts = [p.strip() for p in str(raw_cookie or "").split(";") if p.strip()]
    name_part = parts[0].split("=", 1)[0].strip() if parts else "cookie"
    flags_lower = {p.lower().split("=", 1)[0].strip(): p for p in parts[1:]}
    samesite_val = ""
    if "samesite" in flags_lower and "=" in flags_lower["samesite"]:
        samesite_val = flags_lower["samesite"].split("=", 1)[1].strip().lower()
    return name_part, {
        "httponly": "httponly" in flags_lower,
        "secure": "secure" in flags_lower,
        "samesite": bool(samesite_val) or ("samesite" in flags_lower),
        "samesite_none": samesite_val == "none",
    }


class CookieCorsScanner:
    """Checks Set-Cookie flags and Access-Control-* wildcard/origin reflection."""

    name: str = "cookie_cors"
    profile: ScanProfile = "passive"

    def collect(self, target_url: str, context: dict[str, Any] | None = None) -> list[Finding]:
        ctx = context or {}
        probe_res = ctx.get("probe_res") or {}
        parsed = urlparse(target_url)
        is_https = (parsed.scheme or "").lower() == "https"
        http_status = probe_res.get("status_code", "-")

        raw_headers = {
            str(k).lower(): str(v)
            for k, v in (probe_res.get("raw_headers") or probe_res.get("headers") or {}).items()
        }
        set_cookies: list[str] = list(probe_res.get("set_cookies") or [])
        if not set_cookies and raw_headers.get("set-cookie"):
            set_cookies = [raw_headers["set-cookie"]]

        findings: list[Finding] = []

        # 1. Set-Cookie hygiene check (cookie value redacted)
        cookie_issues: list[str] = []
        for raw_c in set_cookies:
            cname, flags = _redact_cookie_header(raw_c)
            missing: list[str] = []
            if not flags["httponly"]:
                missing.append("HttpOnly")
            if is_https and not flags["secure"]:
                missing.append("Secure")
            if not flags["samesite"] or (flags["samesite_none"] and not flags["secure"]):
                missing.append("SameSite=Lax/Strict")
            if missing:
                cookie_issues.append(f"{cname} missing {', '.join(missing)}")

        if cookie_issues:
            findings.append(
                Finding(
                    id="COOKIE-01",
                    title="Session/Cookie Security Flags Missing",
                    category="Misconfiguration",
                    severity="low",
                    route="scanner_passive",
                    evidence_summary="; ".join(cookie_issues[:4]),
                    raw_evidence={"url": target_url, "cookie_issues": cookie_issues},
                    remediation=[
                        "Set HttpOnly, Secure, and SameSite=Lax (or Strict) attributes on sensitive cookies.",
                    ],
                    verification_check="Inspect Set-Cookie response headers to confirm HttpOnly, Secure, and SameSite flags.",
                    url=target_url,
                    http_status=http_status,
                    confidence="high",
                    reasoning=f"Cookie attributes incomplete: {'; '.join(cookie_issues[:3])}.",
                )
            )

        # 2. CORS wildcard/credential and optional safe Origin reflection check
        acao = raw_headers.get("access-control-allow-origin", "").strip()
        acac = raw_headers.get("access-control-allow-credentials", "").strip().lower()

        test_origin = "https://trinetra-cors-check.invalid"
        reflected_acao = str(ctx.get("cors_probe_acao") or "").strip()
        reflected_acac = str(ctx.get("cors_probe_acac") or "").strip().lower()
        if (
            not reflected_acao
            and ctx.get("cors_probe", False)
            and ctx.get("allow_network", True)
            and target_url.lower().startswith(("http://", "https://"))
            and scope.check_url(target_url).allowed
        ):
            try:
                with httpx.Client(timeout=3.0, follow_redirects=False, verify=False) as client:
                    c_resp = audited_http_get(
                        client,
                        target_url,
                        headers={
                            "User-Agent": "TRINETRA-CORSCheck/1.0 (read-only)",
                            "Origin": test_origin,
                        },
                    )
                    if c_resp.status_code in (301, 302, 303, 307, 308) and c_resp.headers.get("location"):
                        scope.check_redirect(target_url, str(c_resp.headers["location"]), 1)
                reflected_acao = str(c_resp.headers.get("access-control-allow-origin") or "").strip()
                reflected_acac = str(c_resp.headers.get("access-control-allow-credentials") or "").strip().lower()
            except httpx.HTTPError:
                pass

        if acao == "*" and acac == "true":
            findings.append(
                Finding(
                    id="CORS-01",
                    title="Overly Permissive CORS (Wildcard with Credentials)",
                    category="Misconfiguration",
                    severity="high",
                    route="scanner_passive",
                    evidence_summary="Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true.",
                    raw_evidence={"url": target_url, "acao": acao, "acac": acac},
                    remediation=["Replace wildcard '*' with an explicit trusted origin allowlist."],
                    verification_check="Confirm untrusted Origin requests do not receive ACAO + ACAC=true.",
                    url=target_url,
                    http_status=http_status,
                    confidence="high",
                    reasoning="Wildcard CORS origin combined with Allow-Credentials: true weakens cross-origin isolation.",
                )
            )
        elif reflected_acao == test_origin:
            sev = "high" if reflected_acac == "true" else "medium"
            findings.append(
                Finding(
                    id="CORS-02",
                    title="Arbitrary Origin Reflection in CORS Policy",
                    category="Misconfiguration",
                    severity=sev,
                    route="scanner_passive",
                    evidence_summary=(
                        f"Sent Origin: {test_origin} -> reflected ACAO: {reflected_acao}"
                        + (" with ACAC: true" if reflected_acac == "true" else "")
                    ),
                    raw_evidence={
                        "url": target_url,
                        "sent_origin": test_origin,
                        "acao": reflected_acao,
                        "acac": reflected_acac,
                    },
                    remediation=[
                        "Validate Origin against a strict static allowlist instead of reflecting arbitrary request Origins.",
                    ],
                    verification_check="Send untrusted Origin header and verify Access-Control-Allow-Origin is omitted.",
                    url=target_url,
                    http_status=http_status,
                    confidence="high",
                    reasoning="Server echoed an arbitrary untrusted Origin header in Access-Control-Allow-Origin.",
                )
            )

        return findings
