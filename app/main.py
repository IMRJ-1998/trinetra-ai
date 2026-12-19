"""Unified FastAPI Server for TRINETRA.ai.

Endpoints:
- GET  /health
- POST /triage
- GET  /skills/search
- GET  /traces/{trace_id}
- POST /traces/{trace_id}/verdict
- GET  /traces/{trace_id}/report
- /ato/* (mounted from ato_agents.router)

Guardrails:
- Read-only defensive triage & guidance only.
- NO shell execution, NO outbound active probing to targets.
- Every triage decision returns `"needs_human_review": true`.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.audit_logger import AuditLogger
from app.cve_client import ReadOnlyCVEClient
from app.llm_inference import LocalTriageLLM
from app.rules import run_deterministic_checks
from app.scenario_builder import build_expected_scenario
from app.skill_router import SkillRouter
from ato_agents.router import router as ato_router

CVE_EXTRACT_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

app = FastAPI(
    title="TRINETRA.ai",
    description="Local CPU-only Cybersecurity Triage & Multi-Agent ATO Detection System",
    version="1.0.0",
)
app.include_router(ato_router)


class TriageRequest(BaseModel):
    http_summary: str = Field(..., min_length=5, description="Sanitized HTTP request-response summary")
    scope_id: str = Field(default="default-scope")
    repo_filter: str | None = Field(default=None)
    include_lab_only: bool = Field(default=False)
    cve_ids: list[str] = Field(default_factory=list)


class VerdictRequest(BaseModel):
    verdict: str = Field(..., pattern="^(pending|confirmed|false_positive)$")
    reviewer_note: str = Field(default="")
    reviewer_id: str = Field(default="analyst")


@app.get("/health")
def health_check() -> dict[str, Any]:
    llm = LocalTriageLLM()
    return {
        "status": "ok",
        "service": "TRINETRA.ai",
        "gguf_ready": llm.is_gguf_ready(),
        "hitl_enforced": True,
    }


@app.post("/triage")
def triage_http_pair(req: TriageRequest) -> dict[str, Any]:
    """Run full 5-stage OWASP API triage and log to tamper-evident audit_trail.db."""
    audit = AuditLogger()
    router = SkillRouter()
    cve_client = ReadOnlyCVEClient()
    llm = LocalTriageLLM()

    trace_id = audit.new_trace_id()

    # Stage 1: Trigger
    trig_meta = audit.append_stage(
        trace_id=trace_id,
        stage="trigger",
        payload={
            "scope_id": req.scope_id,
            "http_summary": req.http_summary,
        },
    )

    # Stage 2: Context (Skill Router + Read-Only CVE Intel)
    playbook = router.get_distilled_playbook(
        query=req.http_summary,
        repo_filter=req.repo_filter,
        top_k=2,
        include_lab_only=req.include_lab_only,
    )
    detected_cves = sorted({c.upper() for c in (req.cve_ids + CVE_EXTRACT_RE.findall(req.http_summary))})
    cve_intel = [cve_client.triage_cve(cid) for cid in detected_cves[:5]]

    audit.append_stage(
        trace_id=trace_id,
        stage="context",
        payload={
            "skill_ids": playbook["skill_ids"],
            "estimated_tokens": playbook["estimated_tokens"],
            "cve_ids": detected_cves,
            "cve_intel": cve_intel,
        },
    )

    # Stage 3: Agent Step (Tiered Routing: Tier 1 Rules -> Tier 2 Qwen 0.5B -> Fallback)
    det_result = run_deterministic_checks(req.http_summary)
    llm_result = llm.classify_tiered(
        http_summary=req.http_summary,
        distilled_playbook=playbook["distilled_text"],
        deterministic_result=det_result,
    )
    parsed_output = llm_result["parsed"]
    parsed_output["needs_human_review"] = True

    audit.append_stage(
        trace_id=trace_id,
        stage="agent_step",
        payload={
            "route": llm_result["route"],
            "backend": llm_result["backend"],
            "latency_ms": llm_result["latency_ms"],
            "rule_hits": det_result["rule_hits"],
            "raw_output": llm_result["raw_output"],
            "parsed_output": parsed_output,
        },
    )

    # Stage 4: Expected Scenario
    scenario = build_expected_scenario(
        http_summary=req.http_summary,
        triage_output=parsed_output,
        rule_hits=det_result["rule_hits"],
    )
    audit.append_stage(trace_id=trace_id, stage="expected_scenario", payload=scenario)

    # Stage 5: Initial HITL Verdict (pending)
    audit.record_hitl_verdict(
        trace_id=trace_id,
        verdict="pending",
        reviewer_note="Awaiting human analyst confirmation.",
        reviewer_id="system",
    )

    return {
        "trace_id": trace_id,
        "timestamp": trig_meta["timestamp"],
        "triage": parsed_output,
        "expected_scenario": scenario,
        "retrieved_skills": playbook["skill_ids"],
        "cve_intel": cve_intel,
        "deterministic_hits": det_result["rule_hits"],
        "route": llm_result["route"],
        "inference_backend": llm_result["backend"],
        "latency_ms": llm_result["latency_ms"],
        "needs_human_review": True,
    }


@app.get("/skills/search")
def search_skills(
    q: str = Query(..., min_length=1),
    repo: str | None = Query(default=None),
    top_k: int = Query(default=5, ge=1, le=20),
    include_lab_only: bool = Query(default=False),
) -> dict[str, Any]:
    """Direct FTS5 search over all 5 indexed skill repositories."""
    router = SkillRouter()
    matches = router.search_skills(
        query=q,
        repo_filter=repo,
        top_k=top_k,
        include_lab_only=include_lab_only,
    )
    return {"query": q, "repo_filter": repo, "count": len(matches), "results": matches}


@app.get("/traces/{trace_id}")
def get_trace_timeline(trace_id: str) -> dict[str, Any]:
    """Return full JSON timeline and hash-chain verification for an OWASP triage thread."""
    audit = AuditLogger()
    events = audit.get_trace(trace_id)
    if not events:
        raise HTTPException(status_code=404, detail=f"Trace {trace_id!r} not found")
    return {
        "trace_id": trace_id,
        "chain_integrity": audit.verify_chain(),
        "events": events,
    }


@app.post("/traces/{trace_id}/verdict")
def post_trace_verdict(trace_id: str, req: VerdictRequest) -> dict[str, Any]:
    """Append human review verdict (`confirmed` | `false_positive`) to audit_trail.db."""
    audit = AuditLogger()
    if not audit.get_trace(trace_id):
        raise HTTPException(status_code=404, detail=f"Trace {trace_id!r} not found")
    row = audit.record_hitl_verdict(
        trace_id=trace_id,
        verdict=req.verdict,
        reviewer_note=req.reviewer_note,
        reviewer_id=req.reviewer_id,
    )
    return {"status": "recorded", **row}


@app.get("/traces/{trace_id}/report")
def get_trace_report(trace_id: str, format: str = Query(default="json")) -> Any:
    """Auto-generate and return `reports/trace_<id>.md`."""
    audit = AuditLogger()
    try:
        rendered = audit.render_trace_markdown(trace_id, write_file=True)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if format == "markdown":
        return PlainTextResponse(rendered["markdown"], media_type="text/markdown")
    return rendered
