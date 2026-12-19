"""FastAPI router for multi-agent ATO detection mounted at `/ato`."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ato_agents.agents import process_ato_event
from ato_agents.meko_client import MekoAdapter

router = APIRouter(prefix="/ato", tags=["ATO Detection"])


class ATOEventRequest(BaseModel):
    event_id: str | None = None
    timestamp: str | None = None
    account_id: str = Field(..., min_length=1)
    event_type: str = Field(..., pattern="^(login|device|transaction|support)$")
    payload: dict[str, Any] = Field(default_factory=dict)


class PromotePatternRequest(BaseModel):
    trace_id: str = Field(..., min_length=1)
    title: str | None = None
    recommended_action: str = Field(default="block", pattern="^(allow|step_up|block)$")
    promoted_by: str = Field(default="analyst")
    description: str | None = None


@router.post("/event")
def ingest_ato_event(req: ATOEventRequest) -> dict[str, Any]:
    """Process one incoming account event through the matching ATO agent (never blocks on Meko)."""
    adapter = MekoAdapter()
    trace = process_ato_event(req.model_dump(), adapter=adapter, mode="shared")
    return {
        "decision": trace["decision"],
        "trace_id": trace["trace_id"],
        "memory_backend": trace["memory_backend"],
        "risk_score": trace["risk_score"],
        "agent_name": trace["agent_name"],
        "citations": trace["citations"],
        "needs_human_review": trace["needs_human_review"],
    }


@router.get("/traces/{trace_id}")
def get_ato_trace(trace_id: str) -> dict[str, Any]:
    """Return full ATO decision trace JSON."""
    adapter = MekoAdapter()
    trace = adapter.get_decision_trace(trace_id)
    if trace is None:
        raise HTTPException(status_code=404, detail=f"ATO trace {trace_id!r} not found")
    return trace


@router.post("/patterns/promote")
def promote_pattern(req: PromotePatternRequest) -> dict[str, Any]:
    """Human-in-the-loop promotion of a confirmed ATO trace into `confirmed_patterns`."""
    adapter = MekoAdapter()
    try:
        return adapter.promote_confirmed_pattern(
            trace_id=req.trace_id,
            title=req.title,
            recommended_action=req.recommended_action,
            promoted_by=req.promoted_by,
            description=req.description,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
