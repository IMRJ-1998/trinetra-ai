"""Safe, Read-Only OWASP Lab Audit using TRINETRA.ai `d_tiered_routing` + `.docx` Export.

Auto-checks local lab targets (`http://localhost:3000`, `http://localhost:80`) and
falls back to authorized `https://pentest-ground.com:9000` (RestFlaw) & `:4280` (DVWA).
Performs max 6 harmless GET requests (5s timeout), never sends exploit payloads.

Usage:
    python scripts/ut_lab_audit.py
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.llm_inference import LocalTriageLLM
from app.report_generator import generate_audit_docx
from app.skill_router import get_distilled_playbook

TRACKED_HEADERS = (
    "server",
    "x-powered-by",
    "content-type",
    "content-security-policy",
    "x-content-type-options",
    "strict-transport-security",
    "access-control-allow-origin",
    "access-control-allow-credentials",
)
SECURITY_BASELINE_HEADERS = (
    "content-security-policy",
    "x-content-type-options",
    "strict-transport-security",
)


def is_reachable(url: str, timeout_s: float = 3.0) -> bool:
    try:
        with httpx.Client(timeout=timeout_s, follow_redirects=False, verify=False) as client:
            client.get(url, headers={"User-Agent": "TRINETRA-LabAudit/1.0 (read-only)"})
        return True
    except httpx.HTTPError:
        return False


def select_targets() -> tuple[str, list[str]]:
    """Prefer local Juice Shop / DVWA if running; fall back to authorized Pentest-Ground."""
    if is_reachable("http://localhost:3000/"):
        return "OWASP Juice Shop (localhost:3000)", [
            "http://localhost:3000/",
            "http://localhost:3000/#/login",
            "http://localhost:3000/robots.txt",
            "http://localhost:3000/rest/products/search?q=apple",
            "http://localhost:3000/api/Challenges/",
            "http://localhost:3000/nonexistent-404-check",
        ]
    if is_reachable("http://localhost:80/"):
        return "Local Lab WebApp (localhost:80)", [
            "http://localhost:80/",
            "http://localhost:80/login.php",
            "http://localhost:80/robots.txt",
            "http://localhost:80/api/status",
            "http://localhost:80/nonexistent-404-check",
        ]
    return "Pentest-Ground Lab (RestFlaw :9000 & DVWA :4280)", [
        "https://pentest-ground.com:9000/",
        "https://pentest-ground.com:9000/api/v1/users",
        "https://pentest-ground.com:9000/api/products",
        "https://pentest-ground.com:4280/login.php",
        "https://pentest-ground.com:4280/robots.txt",
        "https://pentest-ground.com:9000/nonexistent-404-check",
    ]


def safe_fetch(url: str, timeout_s: float = 5.0) -> dict[str, Any]:
    """Perform one harmless read-only GET request (5s timeout)."""
    try:
        t0 = time.perf_counter()
        with httpx.Client(timeout=timeout_s, follow_redirects=False, verify=False) as client:
            resp = client.get(url, headers={"User-Agent": "TRINETRA-LabAudit/1.0 (read-only)"})
        fetch_ms = round((time.perf_counter() - t0) * 1000, 2)
        lowered_keys = {k.lower() for k in resp.headers}
        notable = {k: v for k, v in resp.headers.items() if k.lower() in TRACKED_HEADERS}
        missing_sec = [h for h in SECURITY_BASELINE_HEADERS if h not in lowered_keys]
        snippet = " ".join(resp.text.splitlines())[:260].strip()
        return {
            "reachable": True,
            "url": str(resp.url),
            "status_code": resp.status_code,
            "reason": resp.reason_phrase or "",
            "headers": notable,
            "missing_security_headers": missing_sec,
            "body_preview": snippet,
            "fetch_ms": fetch_ms,
        }
    except httpx.HTTPError as exc:
        return {"reachable": False, "url": url, "error": f"{type(exc).__name__}: {exc}"}


def format_http_summary(probe: dict[str, Any]) -> str:
    parsed_u = urlparse(probe["url"])
    path = parsed_u.path or "/"
    if parsed_u.query:
        path = f"{path}?{parsed_u.query}"
    hdr_str = " | ".join(f"{k}: {v}" for k, v in probe["headers"].items()) or "none"
    summary_obj = {
        "target_host": parsed_u.netloc,
        "missing_security_headers": probe["missing_security_headers"],
        "content_snippet": probe["body_preview"][:180],
    }
    return (
        f"METHOD: GET\n"
        f"PATH: {path}\n"
        f"AUTH: none\n"
        f"STATUS: {probe['status_code']} {probe['reason']}\n"
        f"RESPONSE_HEADERS: {hdr_str}\n"
        f"RESPONSE_SUMMARY: {json.dumps(summary_obj, ensure_ascii=False)}"
    )


def main() -> int:
    target_name, urls = select_targets()
    llm = LocalTriageLLM(ctx_size=2048, allow_mock_fallback=True)
    print(f"TRINETRA.ai Lab Audit -> Target: {target_name} (gguf_ready={llm.is_gguf_ready()}, n_ctx={llm.ctx_size})\n")

    findings: list[dict[str, Any]] = []
    for idx, url in enumerate(urls, start=1):
        fid = f"F-{idx:02d}"
        probe = safe_fetch(url)
        if not probe["reachable"]:
            print(f"[{fid}] UNREACHABLE | {url} -> {probe['error']}")
            findings.append(
                {
                    "id": fid,
                    "url": url,
                    "reachable": False,
                    "category": "Unreachable / Scan Incomplete",
                    "severity": "Unreachable",
                    "route": "unreachable",
                    "error": probe["error"],
                }
            )
            continue

        http_summary = format_http_summary(probe)
        pb = get_distilled_playbook(http_summary, top_k=1)
        triage_res = llm.classify_tiered(
            http_summary=http_summary,
            distilled_playbook=pb["distilled_text"][:450],
        )
        parsed = triage_res["parsed"]
        row = {
            "id": fid,
            "url": probe["url"],
            "reachable": True,
            "http_status": probe["status_code"],
            "headers": probe["headers"],
            "missing_security_headers": probe["missing_security_headers"],
            "body_preview": probe["body_preview"],
            "fetch_ms": probe["fetch_ms"],
            "skills_used": pb["skill_ids"],
            "route": triage_res["route"],
            "backend": triage_res["backend"],
            "category": parsed["category"],
            "severity": parsed["severity_hint"],
            "confidence": parsed["confidence"],
            "triage_ms": triage_res["latency_ms"],
            "json_valid": triage_res.get("json_valid", True),
            "reasoning": parsed["reasoning"],
            "verification_step": parsed.get("verification_step", ""),
        }
        findings.append(row)
        print(
            f"[{fid}] HTTP {row['http_status']} | {row['url']}\n"
            f"  headers={row['headers']} | missing_sec={row['missing_security_headers']}\n"
            f"  route={row['route']} ({row['backend']}) | cat={row['category']} | "
            f"sev={row['severity']} | triage={row['triage_ms']}ms | json_valid={row['json_valid']}"
        )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_path = ROOT_DIR / "reports" / f"audit_lab_{stamp}.docx"
    generate_audit_docx(
        scan_meta={
            "target": target_name,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "scope": "Read-Only Low-Rate HTTP Audit",
            "engine": "TRINETRA.ai v1.0-distill",
            "total_endpoints": len(findings),
        },
        findings=findings,
        output_path=report_path,
    )
    print(f"\nGenerated Lab Audit Report: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
