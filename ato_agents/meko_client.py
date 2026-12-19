"""Optional Meko Collective Memory Adapter with Circuit Breaker & Local SQLite Fallback.

Contract:
- `MEKO_ENABLED=false` by default: zero external HTTP calls; all reads/writes/promotions
  operate against `data/ato_memory.db` (`memory_backend="local_fallback"`).
- When `MEKO_ENABLED=true`, `MekoAdapter` enforces short timeouts, bounded retries (max 1),
  and a consecutive-failure circuit breaker cooldown so a slow or offline Meko endpoint
  NEVER blocks `POST /ato/event` or `scripts/run_ato_eval.py`.
- Two strictly separated logical stores / datapacks:
  1. `raw_signals`: ONLY low-level risk signals emitted by agents (never benign background events).
  2. `confirmed_patterns`: Human-promoted verified multi-step ATO chains (`promote_confirmed_pattern`).
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from app.config import get_settings

# Seed fraud playbooks in knowledge base for hybrid retrieval
SEED_FRAUD_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "pattern_id": "pb-ato-travel-device-mfa",
        "title": "Impossible Travel + New Device + MFA/Password Reset Chain",
        "signals": ["impossible_travel", "new_device", "proxy_or_emulator", "mfa_reset", "password_reset"],
        "description": "High-confidence multi-step ATO: anomalous login from new location/device followed by credential or MFA change.",
        "recommended_action": "block",
        "rule_citation": "ATO-PB-01 (OWASP Credential Stuffing & Session Hijacking)",
    },
    {
        "pattern_id": "pb-ato-device-test-drain",
        "title": "Unrecognized Device + Micro-Test Transfer + High-Value Drain",
        "signals": ["new_device", "fingerprint_drift", "micro_test_tx", "high_value_transfer"],
        "description": "Financial ATO chain: unrecognized device validates payment rail with small test charge before large transfer.",
        "recommended_action": "block",
        "rule_citation": "ATO-PB-02 (Payment Fraud Micro-Probing Pattern)",
    },
    {
        "pattern_id": "pb-ato-stuffing-support-bypass",
        "title": "Credential Velocity + Support Channel Email/Phone Swap",
        "signals": ["credential_stuffing", "unusual_velocity", "email_change", "phone_change"],
        "description": "Attacker gains foothold via brute-force/stuffing and pivots via support requests to lock out owner.",
        "recommended_action": "step_up",
        "rule_citation": "ATO-PB-03 (Support Social Engineering Takeover)",
    },
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _tokenize(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]{2,}", text.lower()))


def _cosine_token_sim(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    return inter / math.sqrt(len(a) * len(b))


class CircuitBreaker:
    """Thread-safe circuit breaker with failure threshold and cooldown."""

    def __init__(self, threshold: int = 3, cooldown_sec: float = 30.0) -> None:
        self.threshold = max(1, threshold)
        self.cooldown_sec = max(1.0, cooldown_sec)
        self._failures = 0
        self._opened_at: float | None = None
        self._lock = threading.Lock()

    def is_open(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return False
            if (time.monotonic() - self._opened_at) >= self.cooldown_sec:
                # Half-open: allow one probe attempt
                self._opened_at = None
                self._failures = 0
                return False
            return True

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.threshold:
                self._opened_at = time.monotonic()

    @property
    def state(self) -> str:
        return "open" if self.is_open() else "closed"


class MekoAdapter:
    """Unified collective memory adapter with optional Meko backend + SQLite local fallback."""

    def __init__(
        self,
        db_path: Path | None = None,
        meko_enabled: bool | None = None,
        meko_api_url: str | None = None,
        meko_api_key: str | None = None,
        timeout_seconds: float | None = None,
        cb_threshold: int | None = None,
        cb_cooldown_sec: float | None = None,
        async_flush: bool | None = None,
    ) -> None:
        settings = get_settings()
        self.db_path = db_path or settings.ato_db_path
        self.meko_enabled = settings.meko_enabled if meko_enabled is None else meko_enabled
        self.meko_api_url = (meko_api_url or settings.meko_api_url).rstrip("/")
        self.meko_api_key = meko_api_key if meko_api_key is not None else settings.meko_api_key
        self.timeout_seconds = timeout_seconds if timeout_seconds is not None else settings.meko_timeout_seconds
        self.async_flush = settings.meko_async_flush if async_flush is None else async_flush
        self.breaker = CircuitBreaker(
            threshold=cb_threshold or settings.meko_cb_threshold,
            cooldown_sec=cb_cooldown_sec or settings.meko_cb_cooldown_sec,
        )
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
                CREATE TABLE IF NOT EXISTS raw_signals (
                    signal_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    signal_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_raw_signals_acct ON raw_signals(account_id, created_at);

                CREATE TABLE IF NOT EXISTS confirmed_patterns (
                    pattern_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    signals_json TEXT NOT NULL,
                    description TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    rule_citation TEXT NOT NULL,
                    source_trace_id TEXT,
                    promoted_by TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ato_traces (
                    trace_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    memory_backend TEXT NOT NULL,
                    trace_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ato_traces_acct ON ato_traces(account_id);
                """
            )
            # Seed baseline fraud playbooks into confirmed_patterns if empty
            count = conn.execute("SELECT COUNT(*) FROM confirmed_patterns").fetchone()[0]
            if count == 0:
                for pb in SEED_FRAUD_PLAYBOOKS:
                    conn.execute(
                        """
                        INSERT INTO confirmed_patterns (
                            pattern_id, title, signals_json, description,
                            recommended_action, rule_citation, source_trace_id, promoted_by, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pb["pattern_id"],
                            pb["title"],
                            json.dumps(pb["signals"]),
                            pb["description"],
                            pb["recommended_action"],
                            pb["rule_citation"],
                            "seed",
                            "system",
                            _utc_now(),
                        ),
                    )
            conn.commit()
        finally:
            conn.close()

    def _meko_request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Attempt a bounded non-blocking HTTP call to Meko when enabled and circuit closed."""
        if not self.meko_enabled or self.breaker.is_open():
            return None

        headers = {"Content-Type": "application/json"}
        if self.meko_api_key:
            headers["Authorization"] = f"Bearer {self.meko_api_key}"

        url = f"{self.meko_api_url}{path}"
        # Bounded 1 retry max with short timeout so requests never hang
        for attempt in range(2):
            try:
                with httpx.Client(timeout=self.timeout_seconds) as client:
                    if method == "GET":
                        resp = client.get(url, headers=headers, params=payload)
                    else:
                        resp = client.post(url, headers=headers, json=payload)
                    if 200 <= resp.status_code < 300:
                        self.breaker.record_success()
                        return resp.json() if resp.content else {"ok": True}
            except (httpx.HTTPError, ValueError):
                if attempt == 0:
                    continue
        self.breaker.record_failure()
        return None

    def _dispatch_async_meko(self, path: str, payload: dict[str, Any]) -> None:
        if not self.meko_enabled or self.breaker.is_open():
            return
        t = threading.Thread(
            target=self._meko_request,
            args=("POST", path, payload),
            daemon=True,
        )
        t.start()

    def write_raw_signal(
        self,
        account_id: str,
        agent_name: str,
        signal_type: str,
        severity: str,
        risk_score: float,
        details: dict[str, Any],
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Store a low-level risk signal in `raw_signals` (never store benign background events)."""
        signal_id = f"sig-{uuid.uuid4().hex[:12]}"
        ts = timestamp or _utc_now()
        record = {
            "signal_id": signal_id,
            "account_id": account_id,
            "agent_name": agent_name,
            "signal_type": signal_type,
            "severity": severity,
            "risk_score": round(float(risk_score), 4),
            "details": details,
            "created_at": ts,
        }

        backend = "local_fallback"
        if self.meko_enabled:
            if self.async_flush:
                self._dispatch_async_meko("/v1/datapacks/raw_signals/append", record)
                backend = "meko" if not self.breaker.is_open() else "local_fallback"
            else:
                res = self._meko_request("POST", "/v1/datapacks/raw_signals/append", record)
                if res is not None:
                    backend = "meko"

        # Always persist locally as well for deterministic offline audit/fallback
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO raw_signals (
                    signal_id, account_id, agent_name, signal_type, severity,
                    risk_score, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    signal_id,
                    account_id,
                    agent_name,
                    signal_type,
                    severity,
                    record["risk_score"],
                    json.dumps(details),
                    ts,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        return {"signal_id": signal_id, "memory_backend": backend, **record}

    def read_account_signals(self, account_id: str, limit: int = 25) -> tuple[list[dict[str, Any]], str]:
        """Retrieve prior risk signals for account_id across all ATO agents."""
        if self.meko_enabled:
            res = self._meko_request("GET", f"/v1/datapacks/raw_signals/{account_id}", {"limit": limit})
            if res and isinstance(res.get("signals"), list):
                return res["signals"], "meko"

        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT * FROM raw_signals
                WHERE account_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (account_id, limit),
            ).fetchall()
            signals = [
                {
                    "signal_id": r["signal_id"],
                    "account_id": r["account_id"],
                    "agent_name": r["agent_name"],
                    "signal_type": r["signal_type"],
                    "severity": r["severity"],
                    "risk_score": r["risk_score"],
                    "details": json.loads(r["details_json"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
            return signals, "local_fallback"
        finally:
            conn.close()

    def hybrid_retrieve_patterns(
        self,
        observed_signals: list[str],
        query_text: str,
        top_k: int = 3,
    ) -> tuple[list[dict[str, Any]], str]:
        """Run hybrid retrieval (exact signal overlap + lexical similarity) over confirmed_patterns."""
        if self.meko_enabled:
            res = self._meko_request(
                "POST",
                "/v1/datapacks/confirmed_patterns/search",
                {"signals": observed_signals, "query": query_text, "top_k": top_k},
            )
            if res and isinstance(res.get("matches"), list):
                return res["matches"], "meko"

        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM confirmed_patterns").fetchall()
            obs_set = {s.lower() for s in observed_signals}
            q_tokens = _tokenize(query_text + " " + " ".join(observed_signals))

            scored: list[tuple[float, dict[str, Any]]] = []
            for r in rows:
                pat_signals = json.loads(r["signals_json"])
                pat_set = {s.lower() for s in pat_signals}
                overlap = len(obs_set & pat_set) / max(1, len(pat_set))
                doc_tokens = _tokenize(f"{r['title']} {r['description']} {' '.join(pat_signals)}")
                lex_sim = _cosine_token_sim(q_tokens, doc_tokens)
                hybrid_score = round(0.7 * overlap + 0.3 * lex_sim, 4)
                if hybrid_score > 0.12 or overlap > 0:
                    scored.append(
                        (
                            hybrid_score,
                            {
                                "pattern_id": r["pattern_id"],
                                "title": r["title"],
                                "signals": pat_signals,
                                "description": r["description"],
                                "recommended_action": r["recommended_action"],
                                "rule_citation": r["rule_citation"],
                                "score": hybrid_score,
                            },
                        )
                    )
            scored.sort(key=lambda pair: pair[0], reverse=True)
            return [item for _, item in scored[:top_k]], "local_fallback"
        finally:
            conn.close()

    def write_decision_trace(self, trace: dict[str, Any]) -> str:
        """Persist an ATO decision trace to Meko (if healthy) and local SQLite fallback."""
        backend = trace.get("memory_backend", "local_fallback")
        if self.meko_enabled and backend != "isolated":
            if self.async_flush:
                self._dispatch_async_meko("/v1/traces", trace)
                backend = "meko" if not self.breaker.is_open() else "local_fallback"
            else:
                res = self._meko_request("POST", "/v1/traces", trace)
                if res is not None:
                    backend = "meko"

        trace["memory_backend"] = backend
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO ato_traces (
                    trace_id, account_id, agent_name, decision, risk_score,
                    memory_backend, trace_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace["trace_id"],
                    trace["account_id"],
                    trace["agent_name"],
                    trace["decision"],
                    float(trace["risk_score"]),
                    backend,
                    json.dumps(trace),
                    trace["timestamp"],
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return backend

    def get_decision_trace(self, trace_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT trace_json FROM ato_traces WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            return json.loads(row["trace_json"]) if row else None
        finally:
            conn.close()

    def promote_confirmed_pattern(
        self,
        trace_id: str,
        title: str | None = None,
        recommended_action: str = "block",
        promoted_by: str = "analyst",
        description: str | None = None,
    ) -> dict[str, Any]:
        """Human-in-the-loop promotion of a verified trace into `confirmed_patterns`."""
        trace = self.get_decision_trace(trace_id)
        if not trace:
            raise KeyError(f"ATO trace {trace_id!r} not found.")

        signals = sorted(
            set(trace.get("emitted_signals", []) + trace.get("corroborated_signals", []))
        )
        if not signals:
            signals = ["manual_promoted_ato_signal"]

        pattern_id = f"pat-{uuid.uuid4().hex[:10]}"
        record = {
            "pattern_id": pattern_id,
            "title": title or f"Promoted ATO Chain ({trace['account_id']})",
            "signals": signals,
            "description": description
            or f"Human-promoted ATO pattern from trace {trace_id} involving {', '.join(signals)}.",
            "recommended_action": recommended_action,
            "rule_citation": f"HITL-PROMOTED ({trace_id})",
            "source_trace_id": trace_id,
            "promoted_by": promoted_by,
            "created_at": _utc_now(),
        }

        backend = "local_fallback"
        if self.meko_enabled:
            res = self._meko_request("POST", "/v1/datapacks/confirmed_patterns/promote", record)
            if res is not None:
                backend = "meko"

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO confirmed_patterns (
                    pattern_id, title, signals_json, description, recommended_action,
                    rule_citation, source_trace_id, promoted_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["pattern_id"],
                    record["title"],
                    json.dumps(record["signals"]),
                    record["description"],
                    record["recommended_action"],
                    record["rule_citation"],
                    record["source_trace_id"],
                    record["promoted_by"],
                    record["created_at"],
                ),
            )
            conn.commit()
        finally:
            conn.close()

        return {"memory_backend": backend, **record}
