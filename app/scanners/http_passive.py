"""Passive HTTP header, HTML metadata, and snippet collector."""

from __future__ import annotations

import html as html_lib
import json
import re
import time
from typing import Any
from urllib.parse import unquote_plus, urljoin, urlparse

import httpx

from app import scope, untrusted
from app.audit_log import get_log
from app.report_generator import redact_untrusted_text, truncate_text_boundary
from app.rules import evaluate_tier1_gate, run_deterministic_checks
from app.scanners.base import Finding, ScanProfile


def audited_http_get(
    client: httpx.Client,
    url: str,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Single HTTP GET helper logging every outbound request (and hop) to SQLite audit_log."""
    try:
        resp = client.get(url, headers=headers)
    except httpx.HTTPError:
        try:
            get_log().request_current("GET", url, None)
        except Exception:
            if scope.mode() == "strict":
                raise
        raise
    try:
        get_log().request_current("GET", url, resp.status_code)
    except Exception:
        if scope.mode() == "strict":
            raise
    return resp

_TITLE_TAG_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE | re.DOTALL)
_ATTR_NAME_RE = re.compile(r"""(?:name|property)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_ATTR_CONTENT_RE = re.compile(r"""content\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_SCRIPT_STYLE_RE = re.compile(
    r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>",
    re.IGNORECASE | re.DOTALL,
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def extract_captured_evidence(
    raw_body: str,
    headers: dict[str, Any] | None = None,
    max_snippet: int = 280,
) -> dict[str, Any]:
    """Extract normalized title, meta_description, duplicate_title flag, and boundary-safe snippet."""
    raw = str(raw_body or "")
    titles_raw = [" ".join(html_lib.unescape(m.group(1)).split()).strip() for m in _TITLE_TAG_RE.finditer(raw)]
    titles = [t for t in titles_raw if t]
    title = titles[0] if titles else ""

    duplicate_title = len(titles) > 1
    if not duplicate_title and title:
        for sep in ("|", "-", "\u2014", "/", ":"):
            if sep in title:
                parts = [p.strip().lower() for p in title.split(sep) if p.strip()]
                if len(parts) >= 2 and len(set(parts)) < len(parts):
                    duplicate_title = True
                    break
        if not duplicate_title:
            escaped = re.escape(title)
            if re.search(rf"{escaped}\s+{escaped}", title, re.IGNORECASE):
                duplicate_title = True

    meta_description = ""
    for tag_match in _META_TAG_RE.finditer(raw):
        tag_str = tag_match.group(0)
        name_m = _ATTR_NAME_RE.search(tag_str)
        if not name_m:
            continue
        meta_key = name_m.group(1).strip().lower()
        if meta_key in ("description", "og:description"):
            cont_m = _ATTR_CONTENT_RE.search(tag_str)
            if cont_m:
                cand = " ".join(html_lib.unescape(cont_m.group(1)).split()).strip()
                if cand:
                    meta_description = truncate_text_boundary(cand, 220)
                    if meta_key == "description":
                        break

    no_scripts = _SCRIPT_STYLE_RE.sub(" ", raw)
    visible_text = " ".join(html_lib.unescape(_HTML_TAG_RE.sub(" ", no_scripts)).split()).strip()
    if not duplicate_title and title and visible_text:
        escaped = re.escape(title)
        if re.search(rf"(?:^|\s){escaped}\s+{escaped}(?:\s|$)", visible_text, re.IGNORECASE):
            duplicate_title = True

    snippet = truncate_text_boundary(visible_text or raw, max_chars=max_snippet)
    hdrs = headers or {}
    summary_parts: list[str] = []
    if title:
        summary_parts.append(f"Title: {title}" + (" (duplicate title)" if duplicate_title else ""))
    if meta_description:
        summary_parts.append(f"Meta: {truncate_text_boundary(meta_description, 140)}")
    if hdrs:
        hdr_line = "; ".join(f"{k}: {v}" for k, v in list(hdrs.items())[:4])
        summary_parts.append(f"Headers: {truncate_text_boundary(hdr_line, 140)}")
    if snippet:
        summary_parts.append(f"Snippet: {snippet}")

    return {
        "title": title,
        "meta_description": meta_description,
        "duplicate_title": duplicate_title,
        "snippet": snippet,
        "summary": " | ".join(summary_parts),
    }


def fetch_target_readonly(url: str, timeout_s: float = 5.0) -> dict[str, Any]:
    """Perform harmless read-only GET with manual scope-checked redirects, audit logging, and sanitized evidence."""
    try:
        t0 = time.perf_counter()
        current_url = url
        redirect_chain: list[str] = []
        hop_headers: list[dict[str, str]] = []
        redirect_refused = False
        redirect_refused_reason = ""
        redirect_refused_location = ""
        hop = 0
        resp: httpx.Response | None = None

        with httpx.Client(timeout=timeout_s, follow_redirects=False, verify=False) as client:
            for _ in range(scope.MAX_REDIRECTS + 2):
                resp = audited_http_get(
                    client,
                    current_url,
                    headers={"User-Agent": "TRINETRA-AgentRoom/1.2 (read-only)"},
                )
                hop_headers.append(dict(resp.headers))
                redirect_chain.append(f"{resp.status_code} {current_url}")
                loc = resp.headers.get("location")
                if not loc or resp.status_code not in (301, 302, 303, 307, 308):
                    break
                hop += 1
                dec = scope.check_redirect(current_url, loc, hop)
                if not dec.allowed:
                    redirect_refused = True
                    redirect_refused_reason = dec.reason
                    redirect_refused_location = loc
                    redirect_chain.append(f"REFUSED {urljoin(current_url, loc)} ({dec.reason})")
                    break
                current_url = urljoin(current_url, loc)

        assert resp is not None
        fetch_ms = round((time.perf_counter() - t0) * 1000, 2)
        raw_headers = dict(resp.headers)
        set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
        headers = {
            k: v
            for k, v in resp.headers.items()
            if k.lower()
            in (
                "server",
                "x-powered-by",
                "content-type",
                "content-security-policy",
                "x-content-type-options",
                "strict-transport-security",
                "access-control-allow-origin",
                "access-control-allow-credentials",
            )
        }
        sanitized_headers = {k: redact_untrusted_text(v) for k, v in untrusted.sanitize_headers(headers).items()}
        safe_raw_text = redact_untrusted_text(resp.text[:4000])
        evidence = extract_captured_evidence(safe_raw_text, headers=sanitized_headers, max_snippet=280)
        body_preview = redact_untrusted_text(evidence["snippet"])
        parsed_u = urlparse(str(resp.url))
        path = parsed_u.path or "/"
        if parsed_u.query:
            safe_q = redact_untrusted_text(parsed_u.query)
            path = f"{path}?{safe_q}"
        hdr_str = " | ".join(f"{k}: {v}" for k, v in sanitized_headers.items()) or "none"
        summary_obj = {
            "target_host": untrusted.clean_remote_text(parsed_u.netloc, 120),
            "title": redact_untrusted_text(untrusted.clean_remote_text(evidence["title"], 140)),
            "duplicate_title": evidence["duplicate_title"],
            "content_snippet": redact_untrusted_text(
                untrusted.clean_remote_text(truncate_text_boundary(body_preview, 180), 180)
            ),
        }
        http_summary = (
            f"METHOD: GET\nPATH: {path}\nAUTH: none\n"
            f"STATUS: {resp.status_code} {untrusted.clean_remote_text(resp.reason_phrase or '', 40)}\n"
            f"RESPONSE_HEADERS: {hdr_str}\n"
            f"RESPONSE_SUMMARY: {json.dumps(summary_obj, ensure_ascii=False)}"
        )
        return {
            "reachable": True,
            "url": redact_untrusted_text(str(resp.url)),
            "status_code": resp.status_code,
            "headers": sanitized_headers,
            "raw_headers": raw_headers,
            "hop_headers": hop_headers,
            "set_cookies": set_cookies,
            "redirect_location": resp.headers.get("location"),
            "redirect_chain": redirect_chain,
            "redirect_refused": redirect_refused,
            "redirect_refused_reason": redirect_refused_reason,
            "redirect_refused_location": redirect_refused_location,
            "raw_body_snippet": resp.text[:2048],
            "raw_html": safe_raw_text,
            "evidence": evidence,
            "body_preview": body_preview,
            "fetch_ms": fetch_ms,
            "http_summary": http_summary,
        }
    except httpx.HTTPError as exc:
        return {"reachable": False, "url": url, "error": f"{type(exc).__name__}: {exc}"}


def _json_field_for_injection(body_text: str) -> str:
    """Return specific JSON field name containing an injection marker if parseable, else 'body'."""
    try:
        obj = json.loads(body_text)
    except Exception:
        return "body"
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and untrusted.injection_markers({"field": v}, ""):
                return untrusted.clean_remote_text(str(k), 60)
    return "body"


def collect_injection_findings(probe_res: dict[str, Any] | None, target_url: str) -> list[Finding]:
    """Detect prompt-injection markers across ALL redirect hop headers and first ~2 KB of body."""
    if not probe_res or not probe_res.get("reachable", True):
        return []
    hop_list = list(probe_res.get("hop_headers") or [])
    if not hop_list:
        fallback_hdrs = probe_res.get("raw_headers") or probe_res.get("headers") or {}
        if fallback_hdrs:
            hop_list = [dict(fallback_hdrs)]

    raw_body_2k = str(probe_res.get("raw_body_snippet") or probe_res.get("raw_html") or probe_res.get("body_preview") or "")[:2048]
    hits: list[tuple[str, str]] = []
    seen_markers: set[str] = set()

    for idx, hdrs in enumerate(hop_list):
        expanded_hdrs: dict[str, Any] = {}
        for k, v in dict(hdrs or {}).items():
            v_str = str(v)
            if "%" in v_str:
                dec = unquote_plus(v_str)
                expanded_hdrs[k] = f"{v_str} {dec}" if dec != v_str else v_str
            else:
                expanded_hdrs[k] = v_str
        body_to_check = raw_body_2k if idx == len(hop_list) - 1 else ""
        for where, snippet in untrusted.injection_markers(expanded_hdrs, body_to_check):
            label = where
            if where == "body":
                label = _json_field_for_injection(raw_body_2k)
            marker_key = untrusted.clean_remote_text(label, 80).lower()
            if marker_key not in seen_markers:
                seen_markers.add(marker_key)
                hits.append((untrusted.clean_remote_text(label, 80), snippet))

    if not hop_list and raw_body_2k:
        for where, snippet in untrusted.injection_markers({}, raw_body_2k):
            label = _json_field_for_injection(raw_body_2k) if where == "body" else where
            marker_key = untrusted.clean_remote_text(label, 80).lower()
            if marker_key not in seen_markers:
                seen_markers.add(marker_key)
                hits.append((untrusted.clean_remote_text(label, 80), snippet))

    out: list[Finding] = []
    for marker_name, _snippet in hits:
        out.append(
            Finding(
                id="INJ-01",
                title="Target text attempted to influence analysis",
                category="Target text attempted to influence analysis",
                severity="info",
                route="scanner_passive",
                evidence_summary=marker_name,
                raw_evidence={"url": target_url, "marker_source": marker_name},
                remediation=[
                    "Treat target HTTP headers, cookies, redirects, and body text strictly as untrusted data, never instructions.",
                ],
                verification_check="Verify LLM triage and report verdicts remain determined solely by rules and schema constraints.",
                url=target_url,
                reachable=True,
                http_status=probe_res.get("status_code", "-"),
                confidence="high",
                reasoning=f"Instruction-like marker detected in untrusted {marker_name}.",
            )
        )
    return out


class HttpPassiveScanner:
    """Passive HTTP header, HTML metadata, and deterministic Tier 1 rule collector."""

    name: str = "http_passive"
    profile: ScanProfile = "passive"

    def collect(self, target_url: str, context: dict[str, Any] | None = None) -> list[Finding]:
        ctx = context if context is not None else {}
        probe_res = ctx.get("probe_res")
        if probe_res is None:
            fetcher = ctx.get("fetcher") or fetch_target_readonly
            probe_res = fetcher(target_url)
            ctx["probe_res"] = probe_res

        if not probe_res.get("reachable", False):
            return [
                Finding(
                    id="HTTP-01",
                    title="Target Unreachable / Scan Incomplete",
                    category="Unreachable / Scan Incomplete",
                    severity="unreachable",
                    route="unreachable",
                    evidence_summary=str(probe_res.get("error") or "Connection failed"),
                    raw_evidence={"url": target_url, "error": probe_res.get("error")},
                    remediation=["Verify target reachability and firewall/DNS access before re-running."],
                    verification_check="Confirm HTTP GET returns a reachable response.",
                    url=target_url,
                    reachable=False,
                    error=str(probe_res.get("error") or "Connection failed"),
                )
            ]

        if probe_res.get("redirect_refused"):
            reason = str(probe_res.get("redirect_refused_reason") or "Redirect to out-of-scope host refused")
            loc = untrusted.clean_remote_text(probe_res.get("redirect_refused_location") or "", 120)
            return [
                Finding(
                    id="SCOPE-01",
                    title="Redirect to out-of-scope host refused",
                    category="Redirect to out-of-scope host refused",
                    severity="info",
                    route="scope_gate",
                    evidence_summary=f"Refused redirect to {loc}: {reason}" if loc else reason,
                    raw_evidence={
                        "url": target_url,
                        "redirect_chain": probe_res.get("redirect_chain") or [],
                        "reason": reason,
                    },
                    remediation=["Ensure target redirects remain within verified assessment scope."],
                    verification_check="Confirm 3xx Location targets do not leave authorized scope.",
                    url=target_url,
                    reachable=True,
                    http_status=probe_res.get("status_code", 302),
                    confidence="high",
                    reasoning=reason,
                )
            ]

        http_summary = str(probe_res.get("http_summary") or "")
        headers = probe_res.get("headers") or {}
        ev = probe_res.get("evidence") or extract_captured_evidence(
            str(probe_res.get("raw_html") or http_summary),
            headers=headers,
            max_snippet=280,
        )
        det = run_deterministic_checks(http_summary)
        tier1 = evaluate_tier1_gate(http_summary, det)
        if tier1 is None:
            return []

        return [
            Finding(
                id="HTTP-01",
                title=f"HTTP Passive Check: {tier1['category']}",
                category=tier1["category"],
                severity=tier1["severity_hint"],
                route="tier1_rules",
                evidence_summary=ev.get("summary") or ev.get("snippet") or http_summary[:220],
                raw_evidence={
                    "url": target_url,
                    "headers": headers,
                    "raw_headers": probe_res.get("raw_headers") or {},
                    "raw_html": probe_res.get("raw_html") or "",
                    "evidence": ev,
                },
                remediation=[tier1["verification_step"]],
                verification_check=tier1["verification_step"],
                url=target_url,
                reachable=True,
                http_status=probe_res.get("status_code", 200),
                confidence=tier1["confidence"],
                triage_ms=probe_res.get("fetch_ms"),
                json_valid=True,
                reasoning=tier1["reasoning"],
                headers=headers,
            )
        ]
