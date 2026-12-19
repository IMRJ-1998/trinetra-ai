"""Tamper-Evident Append-Only SQLite Audit Logger for TRINETRA.ai.

Records every triage thread across 5 hash-chained stages in `data/audit_trail.db`:
1. `trigger` (sanitized HTTP input, timestamp, scope_id)
2. `context` (retrieved SKILL.md IDs + CVE/EPSS intel if queried)
3. `agent_step` (deterministic rule hits, Qwen 0.5B raw output, latency_ms)
4. `expected_scenario` (structured attack path, preconditions, affected asset, impact, tags)
5. `hitl_verdict` (human decision: pending|confirmed|false_positive, reviewer note, timestamp)

Each row stores `prev_hash` and `row_hash = SHA-256(seq_id|trace_id|stage|timestamp|payload_json|prev_hash)`
so any tampering breaks verification via `verify_chain()`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import get_settings

VALID_STAGES = ("trigger", "context", "agent_step", "expected_scenario", "hitl_verdict")
VALID_VERDICTS = ("pending", "confirmed", "false_positive")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_row_hash(
    seq_id: int,
    trace_id: str,
    stage: str,
    timestamp: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 hash for an audit trail row."""
    canonical = f"{seq_id}|{trace_id}|{stage}|{timestamp}|{payload_json}|{prev_hash}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogger:
    """Append-only hash-chained SQLite audit store + Markdown dossier generator."""

    def __init__(self, db_path: Path | None = None, reports_dir: Path | None = None) -> None:
        settings = get_settings()
        self.db_path = db_path or settings.audit_db_path
        self.reports_dir = reports_dir or settings.reports_dir
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    row_hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_trace_id ON audit_events(trace_id);
                """
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def new_trace_id() -> str:
        return f"trc-{uuid.uuid4().hex[:12]}"

    def append_stage(
        self,
        trace_id: str,
        stage: str,
        payload: dict[str, Any],
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Append one immutable stage event chained to the previous row's SHA-256 hash."""
        if stage not in VALID_STAGES:
            raise ValueError(f"Unsupported audit stage {stage!r}; expected one of {VALID_STAGES}")

        ts = timestamp or _utc_now()
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute(
                "SELECT seq_id, row_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            next_seq = (last["seq_id"] + 1) if last else 1
            prev_hash = last["row_hash"] if last else "GENESIS"
            row_hash = compute_row_hash(next_seq, trace_id, stage, ts, payload_json, prev_hash)

            conn.execute(
                """
                INSERT INTO audit_events (seq_id, trace_id, stage, timestamp, payload_json, prev_hash, row_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, trace_id, stage, ts, payload_json, prev_hash, row_hash),
            )
            conn.commit()
            return {
                "seq_id": next_seq,
                "trace_id": trace_id,
                "stage": stage,
                "timestamp": ts,
                "prev_hash": prev_hash,
                "row_hash": row_hash,
            }
        finally:
            conn.close()

    def record_hitl_verdict(
        self,
        trace_id: str,
        verdict: str,
        reviewer_note: str = "",
        reviewer_id: str = "analyst",
    ) -> dict[str, Any]:
        """Append a human-in-the-loop verdict stage without mutating prior rows."""
        if verdict not in VALID_VERDICTS:
            raise ValueError(f"Invalid verdict {verdict!r}; must be one of {VALID_VERDICTS}")
        return self.append_stage(
            trace_id=trace_id,
            stage="hitl_verdict",
            payload={
                "verdict": verdict,
                "reviewer_note": reviewer_note,
                "reviewer_id": reviewer_id,
                "recorded_at": _utc_now(),
            },
        )

    def get_trace(self, trace_id: str) -> list[dict[str, Any]]:
        """Return chronological timeline of all events for a trace_id."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE trace_id = ? ORDER BY seq_id ASC",
                (trace_id,),
            ).fetchall()
            return [
                {
                    "seq_id": r["seq_id"],
                    "trace_id": r["trace_id"],
                    "stage": r["stage"],
                    "timestamp": r["timestamp"],
                    "payload": json.loads(r["payload_json"]),
                    "prev_hash": r["prev_hash"],
                    "row_hash": r["row_hash"],
                }
                for r in rows
            ]
        finally:
            conn.close()

    def verify_chain(self) -> dict[str, Any]:
        """Verify full hash-chain integrity across every row in audit_trail.db."""
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq_id ASC").fetchall()
            expected_prev = "GENESIS"
            for r in rows:
                if r["prev_hash"] != expected_prev:
                    return {
                        "valid": False,
                        "checked_rows": r["seq_id"],
                        "broken_seq_id": r["seq_id"],
                        "reason": "prev_hash mismatch",
                    }
                recomputed = compute_row_hash(
                    r["seq_id"],
                    r["trace_id"],
                    r["stage"],
                    r["timestamp"],
                    r["payload_json"],
                    r["prev_hash"],
                )
                if r["row_hash"] != recomputed:
                    return {
                        "valid": False,
                        "checked_rows": r["seq_id"],
                        "broken_seq_id": r["seq_id"],
                        "reason": "row_hash mismatch (tampered payload or metadata)",
                    }
                expected_prev = r["row_hash"]
            return {"valid": True, "checked_rows": len(rows)}
        finally:
            conn.close()

    def render_trace_markdown(self, trace_id: str, write_file: bool = True) -> dict[str, Any]:
        """Render a clean developer-ready Markdown dossier for trace_id."""
        events = self.get_trace(trace_id)
        if not events:
            raise KeyError(f"Trace {trace_id!r} not found in audit trail.")

        chain_status = self.verify_chain()
        by_stage: dict[str, list[dict[str, Any]]] = {}
        for ev in events:
            by_stage.setdefault(ev["stage"], []).append(ev)

        lines: list[str] = [
            f"# TRINETRA.ai Triage Incident Dossier: `{trace_id}`",
            "",
            f"- **Chain Integrity:** `{'VERIFIED' if chain_status['valid'] else 'BROKEN'}` "
            f"({chain_status['checked_rows']} total rows checked)",
            f"- **First Logged:** `{events[0]['timestamp']}`",
            f"- **Latest Event:** `{events[-1]['timestamp']}`",
            "",
        ]

        if "trigger" in by_stage:
            trig = by_stage["trigger"][-1]["payload"]
            lines.extend(
                [
                    "## 1. Trigger",
                    f"- **Scope ID:** `{trig.get('scope_id', 'default')}`",
                    f"- **Timestamp:** `{trig.get('timestamp', events[0]['timestamp'])}`",
                    "",
                    "```http",
                    str(trig.get("http_summary", "")).strip(),
                    "```",
                    "",
                ]
            )

        if "context" in by_stage:
            ctx = by_stage["context"][-1]["payload"]
            lines.extend(
                [
                    "## 2. Retrieved Context (Skills & Threat Intel)",
                    f"- **Skill IDs:** `{', '.join(ctx.get('skill_ids', [])) or 'none'}`",
                    f"- **CVE Intel Queried:** `{ctx.get('cve_ids', [])}`",
                    "",
                ]
            )
            if ctx.get("cve_intel"):
                lines.append("```json")
                lines.append(json.dumps(ctx["cve_intel"], indent=2))
                lines.append("```")
                lines.append("")

        if "agent_step" in by_stage:
            ag = by_stage["agent_step"][-1]["payload"]
            parsed = ag.get("parsed_output", {})
            lines.extend(
                [
                    "## 3. Agent Triage Output",
                    f"- **Inference Backend:** `{ag.get('backend', 'unknown')}` (`{ag.get('latency_ms', 0)} ms`)",
                    f"- **Category:** `{parsed.get('category', 'N/A')}`",
                    f"- **Severity Hint:** `{parsed.get('severity_hint', 'N/A')}`",
                    f"- **Confidence:** `{parsed.get('confidence', 'N/A')}`",
                    f"- **Reasoning:** {parsed.get('reasoning', '')}",
                    f"- **Verification Step:** {parsed.get('verification_step', '')}",
                    f"- **Deterministic Rule Hits:** `{len(ag.get('rule_hits', []))}`",
                    "",
                ]
            )

        if "expected_scenario" in by_stage:
            sc = by_stage["expected_scenario"][-1]["payload"]
            lines.extend(
                [
                    "## 4. Expected Risk Scenario",
                    f"- **Affected Asset:** `{sc.get('affected_asset', '')}`",
                    f"- **Attack Path:** {sc.get('attack_path', '')}",
                    f"- **Potential Impact:** {sc.get('potential_impact', '')}",
                    f"- **Preconditions:** {', '.join(sc.get('preconditions', []))}",
                    f"- **OWASP Tags:** `{', '.join(sc.get('owasp_tags', [])) or 'none'}`",
                    f"- **MITRE ATT&CK Tactics:** `{', '.join(sc.get('mitre_tags', [])) or 'none'}`",
                    f"- **DPDP / Privacy Tags:** `{', '.join(sc.get('dpdp_tags', [])) or 'none'}`",
                    "",
                ]
            )

        if "hitl_verdict" in by_stage:
            latest_verdict = by_stage["hitl_verdict"][-1]["payload"]
            lines.extend(
                [
                    "## 5. Human-in-the-Loop Verdict",
                    f"- **Status:** `{latest_verdict.get('verdict', 'pending')}`",
                    f"- **Reviewer:** `{latest_verdict.get('reviewer_id', 'analyst')}`",
                    f"- **Note:** {latest_verdict.get('reviewer_note', '')}",
                    f"- **Updated At:** `{latest_verdict.get('recorded_at', '')}`",
                    "",
                ]
            )

        lines.extend(["## 6. Hash-Chain Provenance", ""])
        for ev in events:
            lines.append(
                f"- Seq `{ev['seq_id']}` | `{ev['stage']}` | `prev={ev['prev_hash'][:12]}...` -> `hash={ev['row_hash'][:12]}...`"
            )
        lines.append("")

        markdown = "\n".join(lines)
        report_path = self.reports_dir / f"trace_{trace_id}.md"
        if write_file:
            self.reports_dir.mkdir(parents=True, exist_ok=True)
            report_path.write_text(markdown, encoding="utf-8")

        return {
            "trace_id": trace_id,
            "report_path": str(report_path),
            "markdown": markdown,
        }
