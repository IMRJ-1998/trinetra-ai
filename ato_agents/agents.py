"""Four Lightweight Multi-Agent ATO Detection Agents.

Agents:
- LoginAgent: credential stuffing, impossible travel, unusual velocity/location
- DeviceAgent: new/unrecognized devices, fingerprint changes, emulator/proxy hints
- TransactionAgent: small test transactions, sudden high-value transfers, rapid payment retries
- SupportAgent: password-reset requests, MFA reset/bypass attempts, email/phone change requests

Each agent can run in:
- `mode="shared"`: reads/writes low-level risk signals to `MekoAdapter` (Meko or SQLite fallback)
  and runs hybrid retrieval over `confirmed_patterns` + fraud playbooks.
- `mode="isolated"`: evaluates only the single incoming event with zero cross-agent memory.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ato_agents.meko_client import MekoAdapter


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class SignalHit:
    signal_type: str
    severity: str
    risk_score: float
    citation: str
    detail: str


class BaseATOAgent:
    agent_name: str = "BaseAgent"

    def extract_signals(self, payload: dict[str, Any]) -> list[SignalHit]:
        raise NotImplementedError

    def evaluate(
        self,
        event: dict[str, Any],
        adapter: MekoAdapter,
        mode: str = "shared",
    ) -> dict[str, Any]:
        account_id = str(event["account_id"])
        timestamp = str(event.get("timestamp") or _utc_now())
        payload = event.get("payload") or {}

        local_hits = self.extract_signals(payload)
        emitted_types = [h.signal_type for h in local_hits]
        local_score = sum(h.risk_score for h in local_hits)
        citations = [h.citation for h in local_hits]

        prior_signals: list[dict[str, Any]] = []
        corroborated_types: list[str] = []
        pattern_matches: list[dict[str, Any]] = []
        memory_backend = "local_fallback"

        if mode == "shared":
            # Read existing cross-agent risk signals for the same account_id
            prior_signals, read_backend = adapter.read_account_signals(account_id, limit=20)
            memory_backend = read_backend

            # Persist ONLY risk signals (never benign background events)
            for hit in local_hits:
                write_res = adapter.write_raw_signal(
                    account_id=account_id,
                    agent_name=self.agent_name,
                    signal_type=hit.signal_type,
                    severity=hit.severity,
                    risk_score=hit.risk_score,
                    details={"detail": hit.detail, "citation": hit.citation, "event_id": event.get("event_id")},
                    timestamp=timestamp,
                )
                memory_backend = write_res["memory_backend"]

            # Gather distinct prior risk signal types from OTHER or earlier events
            corroborated_types = sorted({s["signal_type"] for s in prior_signals})
            all_signals = sorted(set(emitted_types + corroborated_types))

            if all_signals:
                pattern_matches, search_backend = adapter.hybrid_retrieve_patterns(
                    observed_signals=all_signals,
                    query_text=f"{self.agent_name} {' '.join(all_signals)}",
                    top_k=2,
                )
                if search_backend == "meko":
                    memory_backend = "meko"
        else:
            all_signals = emitted_types

        # Cross-agent score aggregation in shared mode
        prior_unique_score = 0.0
        seen_types: set[str] = set(emitted_types)
        for ps in prior_signals:
            st = ps["signal_type"]
            if st not in seen_types:
                seen_types.add(st)
                prior_unique_score += float(ps.get("risk_score", 0.0))

        pattern_boost = 0.0
        for pm in pattern_matches:
            citations.append(pm["rule_citation"])
            if pm.get("score", 0.0) >= 0.45:
                pattern_boost = max(pattern_boost, 0.25)

        total_score = round(min(1.0, local_score + 0.85 * prior_unique_score + pattern_boost), 4)

        # Benign lookalike guard: if NO local risk signal and prior signals are <= 1 low-severity item, stay allow
        if mode == "isolated":
            if local_score >= 0.72:
                decision = "block"
            elif local_score >= 0.38:
                decision = "step_up"
            else:
                decision = "allow"
        else:
            if not local_hits and len(prior_signals) == 0:
                decision = "allow"
            elif total_score >= 0.72 or (
                len(seen_types) >= 2
                and any(pm.get("recommended_action") == "block" and pm.get("score", 0) >= 0.45 for pm in pattern_matches)
            ):
                decision = "block"
            elif total_score >= 0.38 or (len(local_hits) > 0 and len(seen_types) >= 2):
                decision = "step_up"
            else:
                decision = "allow"

        trace_id = f"ato-{uuid.uuid4().hex[:12]}"
        trace = {
            "trace_id": trace_id,
            "event_id": event.get("event_id", ""),
            "timestamp": timestamp,
            "account_id": account_id,
            "event_type": event.get("event_type", "unknown"),
            "agent_name": self.agent_name,
            "mode": mode,
            "memory_backend": memory_backend if mode == "shared" else "isolated",
            "decision": decision,
            "risk_score": total_score,
            "emitted_signals": emitted_types,
            "corroborated_signals": corroborated_types,
            "matched_patterns": pattern_matches,
            "citations": sorted(set(citations)),
            "reasoning": self._build_reasoning(
                decision, total_score, local_hits, corroborated_types, pattern_matches
            ),
            "needs_human_review": decision != "allow",
        }

        if mode == "shared":
            adapter.write_decision_trace(trace)

        return trace

    def _build_reasoning(
        self,
        decision: str,
        score: float,
        local_hits: list[SignalHit],
        corroborated: list[str],
        patterns: list[dict[str, Any]],
    ) -> str:
        if not local_hits and not corroborated:
            return f"{self.agent_name} observed normal activity (risk={score}); decision={decision}."
        hit_desc = ", ".join(h.signal_type for h in local_hits) or "none_local"
        corr_desc = ", ".join(corroborated) or "none"
        pat_desc = patterns[0]["title"] if patterns else "none"
        return (
            f"{self.agent_name} detected [{hit_desc}] with prior account signals [{corr_desc}] "
            f"(top playbook: {pat_desc}); aggregate_risk={score} -> {decision}."
        )


class LoginAgent(BaseATOAgent):
    agent_name = "LoginAgent"

    def extract_signals(self, payload: dict[str, Any]) -> list[SignalHit]:
        hits: list[SignalHit] = []
        failed_15m = int(payload.get("failed_attempts_15m", 0))
        kmh = float(payload.get("impossible_travel_kmh", 0))
        velocity = int(payload.get("login_velocity_1h", 0))
        known_travel = bool(payload.get("known_travel_itinerary", False))

        if failed_15m >= 6:
            hits.append(
                SignalHit(
                    signal_type="credential_stuffing",
                    severity="high",
                    risk_score=0.45,
                    citation="RULE-LOGIN-01 (Credential Stuffing Burst >= 6 failed attempts/15m)",
                    detail=f"{failed_15m} failed login attempts in 15 minutes.",
                )
            )
        if kmh >= 900 and not known_travel:
            hits.append(
                SignalHit(
                    signal_type="impossible_travel",
                    severity="high",
                    risk_score=0.42,
                    citation="RULE-LOGIN-02 (Impossible Travel Velocity > 900 km/h)",
                    detail=f"Geo shift speed {kmh} km/h without travel notice.",
                )
            )
        if velocity >= 5:
            hits.append(
                SignalHit(
                    signal_type="unusual_velocity",
                    severity="medium",
                    risk_score=0.30,
                    citation="RULE-LOGIN-03 (Unusual Login Velocity >= 5/hr)",
                    detail=f"{velocity} logins in 1 hour.",
                )
            )
        return hits


class DeviceAgent(BaseATOAgent):
    agent_name = "DeviceAgent"

    def extract_signals(self, payload: dict[str, Any]) -> list[SignalHit]:
        hits: list[SignalHit] = []
        is_new = bool(payload.get("is_new_device", False))
        fp_changed = bool(payload.get("fingerprint_changed", False))
        emulator_or_proxy = bool(payload.get("emulator_hint", False) or payload.get("proxy_or_tor", False))
        trusted_mfa = bool(payload.get("hardware_key_verified", False))

        if is_new and not trusted_mfa:
            hits.append(
                SignalHit(
                    signal_type="new_device",
                    severity="medium",
                    risk_score=0.32,
                    citation="RULE-DEV-01 (Unrecognized Device Fingerprint)",
                    detail="Session originated from previously unseen device.",
                )
            )
        if fp_changed:
            hits.append(
                SignalHit(
                    signal_type="fingerprint_drift",
                    severity="medium",
                    risk_score=0.30,
                    citation="RULE-DEV-02 (Browser/OS Fingerprint Anomaly)",
                    detail="Client device fingerprint mutated mid-session.",
                )
            )
        if emulator_or_proxy:
            hits.append(
                SignalHit(
                    signal_type="proxy_or_emulator",
                    severity="high",
                    risk_score=0.42,
                    citation="RULE-DEV-03 (Anonymizing Proxy/Tor or Emulator Detected)",
                    detail="Traffic exhibits emulator or anonymizing proxy indicators.",
                )
            )
        return hits


class TransactionAgent(BaseATOAgent):
    agent_name = "TransactionAgent"

    def extract_signals(self, payload: dict[str, Any]) -> list[SignalHit]:
        hits: list[SignalHit] = []
        amount = float(payload.get("amount_usd", 0.0))
        baseline = float(payload.get("avg_tx_usd", 100.0))
        retries = int(payload.get("payment_retries_10m", 0))
        is_micro_test = bool(payload.get("is_micro_test", False)) or (0 < amount <= 2.5 and payload.get("new_payee", False))

        if is_micro_test:
            hits.append(
                SignalHit(
                    signal_type="micro_test_tx",
                    severity="medium",
                    risk_score=0.34,
                    citation="RULE-TX-01 (Small Card/Rail Verification Test Transaction)",
                    detail=f"Small test transfer (${amount:.2f}) to new payee.",
                )
            )
        if amount >= max(1000.0, baseline * 5.0) and payload.get("new_payee", False):
            hits.append(
                SignalHit(
                    signal_type="high_value_transfer",
                    severity="high",
                    risk_score=0.48,
                    citation="RULE-TX-02 (Sudden High-Value Transfer >= 5x Baseline to New Payee)",
                    detail=f"Transfer ${amount:.2f} vs baseline ${baseline:.2f}.",
                )
            )
        if retries >= 4:
            hits.append(
                SignalHit(
                    signal_type="rapid_payment_retries",
                    severity="medium",
                    risk_score=0.32,
                    citation="RULE-TX-03 (Rapid Payment Retry Burst >= 4/10m)",
                    detail=f"{retries} rapid payment retries.",
                )
            )
        return hits


class SupportAgent(BaseATOAgent):
    agent_name = "SupportAgent"

    def extract_signals(self, payload: dict[str, Any]) -> list[SignalHit]:
        hits: list[SignalHit] = []
        action = str(payload.get("action", "")).lower()
        known_device = bool(payload.get("from_known_device", False))

        if action == "mfa_reset" or payload.get("mfa_bypass_attempt", False):
            hits.append(
                SignalHit(
                    signal_type="mfa_reset",
                    severity="high",
                    risk_score=0.44 if not known_device else 0.20,
                    citation="RULE-SUP-01 (MFA Reset or Bypass Request)",
                    detail="Account requested MFA factor reset/disable.",
                )
            )
        if action == "password_reset" and not known_device:
            hits.append(
                SignalHit(
                    signal_type="password_reset",
                    severity="medium",
                    risk_score=0.32,
                    citation="RULE-SUP-02 (Password Reset from Unrecognized Context)",
                    detail="Password reset initiated from untrusted device.",
                )
            )
        if action in ("email_change", "phone_change") and not known_device:
            hits.append(
                SignalHit(
                    signal_type=action,
                    severity="high",
                    risk_score=0.40,
                    citation="RULE-SUP-03 (Recovery Contact Modification)",
                    detail=f"Recovery {action} requested from unrecognized context.",
                )
            )
        return hits


AGENT_REGISTRY: dict[str, BaseATOAgent] = {
    "login": LoginAgent(),
    "device": DeviceAgent(),
    "transaction": TransactionAgent(),
    "support": SupportAgent(),
}


def process_ato_event(
    event: dict[str, Any],
    adapter: MekoAdapter | None = None,
    mode: str = "shared",
) -> dict[str, Any]:
    """Route an incoming ATO event to the matching specialist agent."""
    active_adapter = adapter or MekoAdapter()
    event_type = str(event.get("event_type", "login")).lower()
    agent = AGENT_REGISTRY.get(event_type)
    if agent is None:
        raise ValueError(
            f"Unsupported event_type {event_type!r}; expected one of {list(AGENT_REGISTRY.keys())}"
        )
    return agent.evaluate(event=event, adapter=active_adapter, mode=mode)
