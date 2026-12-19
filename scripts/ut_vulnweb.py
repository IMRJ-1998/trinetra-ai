"""Lightweight, strictly read-only UT of TRINETRA.ai's `d_tiered_routing` pipeline
against Acunetix's intentionally vulnerable test site `http://testphp.vulnweb.com`.

Safety constraints:
- Maximum 5 harmless read-only GET requests (no fuzzing, no destructive payloads).
- 5s HTTP timeout, single resident CPU GGUF model (`n_ctx=2048`, `n_gpu_layers=0`, concurrency=1).

Usage:
    python scripts/ut_vulnweb.py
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

TARGETS: list[str] = [
    "http://testphp.vulnweb.com/",
    "http://testphp.vulnweb.com/login.php",
    "http://testphp.vulnweb.com/artists.php?artist=1",
    "http://testphp.vulnweb.com/listproducts.php?cat=1",
    "http://testphp.vulnweb.com/nonexistent-404-check",
]

SECURITY_HEADERS = (
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "strict-transport-security",
)


def safe_fetch(url: str, timeout_s: float = 5.0) -> dict[str, Any]:
    """Perform one harmless read-only GET request."""
    try:
        t0 = time.perf_counter()
        with httpx.Client(timeout=timeout_s, follow_redirects=False) as client:
            resp = client.get(url, headers={"User-Agent": "TRINETRA-UT/1.0 (read-only)"})
        fetch_ms = round((time.perf_counter() - t0) * 1000, 2)

        interesting_headers = {
            k: v
            for k, v in resp.headers.items()
            if k.lower()
            in (
                "server",
                "x-powered-by",
                "content-type",
                "access-control-allow-origin",
                "access-control-allow-credentials",
                "location",
                *SECURITY_HEADERS,
            )
        }
        missing_sec_headers = [h for h in SECURITY_HEADERS if h not in {k.lower() for k in resp.headers}]
        body_preview = " ".join(resp.text.splitlines())[:280].strip()
        return {
            "reachable": True,
            "url": str(resp.url),
            "status_code": resp.status_code,
            "reason": resp.reason_phrase or "",
            "headers": interesting_headers,
            "missing_security_headers": missing_sec_headers,
            "body_preview": body_preview,
            "fetch_ms": fetch_ms,
        }
    except httpx.HTTPError as exc:
        return {"reachable": False, "url": url, "error": f"{type(exc).__name__}: {exc}"}


def format_http_summary(probe: dict[str, Any]) -> str:
    """Format observed probe response into TRINETRA.ai's sanitized HTTP summary."""
    parsed_url = urlparse(probe["url"])
    path = parsed_url.path or "/"
    if parsed_url.query:
        path = f"{path}?{parsed_url.query}"
    hdr_str = " | ".join(f"{k}: {v}" for k, v in probe["headers"].items()) or "none"
    summary_obj = {
        "target_host": parsed_url.netloc,
        "missing_security_headers": probe["missing_security_headers"],
        "content_snippet": probe["body_preview"][:200],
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
    llm = LocalTriageLLM(ctx_size=2048, allow_mock_fallback=True)
    print(f"TRINETRA.ai testphp.vulnweb.com Read-Only UT (gguf_ready={llm.is_gguf_ready()}, n_ctx={llm.ctx_size})\n")

    results: list[dict[str, Any]] = []
    for url in TARGETS:
        probe = safe_fetch(url)
        if not probe["reachable"]:
            print(f"[UNREACHABLE] {url} -> {probe['error']}")
            results.append({"url": url, "reachable": False, "error": probe["error"]})
            continue

        http_summary = format_http_summary(probe)
        pb = get_distilled_playbook(http_summary, top_k=1)
        triage_res = llm.classify_tiered(
            http_summary=http_summary,
            distilled_playbook=pb["distilled_text"][:450],
        )
        parsed = triage_res["parsed"]
        row = {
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
        results.append(row)

        print(
            f"[{probe['status_code']}] {probe['url']} | route={row['route']} ({row['backend']}) | "
            f"cat={row['category']} sev={row['severity']} | triage={row['triage_ms']}ms | json_valid={row['json_valid']}"
        )
        print(f"  headers: {row['headers']}")
        print(f"  missing_sec_headers: {row['missing_security_headers']}")
        print(f"  skills_used: {row['skills_used']}")
        print(f"  reasoning: {row['reasoning']}")

    print("\nSummary Table:")
    header = f"{'Path':<30} | {'HTTP':>4} | {'Route':<12} | {'Backend':<19} | {'Category':<20} | {'Sev':<8} | {'Triage(ms)':>10} | {'JSON'}"
    print(header)
    print("-" * len(header))
    for r in results:
        if not r["reachable"]:
            print(f"{r['url']:<30} | {'ERR':>4} | {'unreachable':<12} | {'-':<19} | {'-':<20} | {'-':<8} | {'-':>10} | -")
        else:
            p = urlparse(r["url"])
            short_path = p.path + (f"?{p.query}" if p.query else "")
            print(
                f"{short_path:<30} | {r['http_status']:>4} | {r['route']:<12} | "
                f"{r['backend']:<19} | {r['category']:<20} | {r['severity']:<8} | {r['triage_ms']:>10.2f} | {r['json_valid']}"
            )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_path = ROOT_DIR / "reports" / f"audit_vulnweb_{stamp}.docx"
    generate_audit_docx(
        scan_meta={
            "target": "testphp.vulnweb.com",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "scope": "Read-Only Low-Rate HTTP Audit",
            "engine": "TRINETRA.ai v1.0-distill",
            "total_endpoints": len(results),
        },
        findings=results,
        output_path=report_path,
    )
    print(f"\nWord Audit Report saved to: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
