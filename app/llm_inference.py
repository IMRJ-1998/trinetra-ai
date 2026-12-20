"""Local CPU-only Qwen2.5-0.5B-Instruct GGUF inference wrapper with safe mock fallback."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from app.config import ROOT_DIR, get_settings
from app.rules import (
    ALLOWED_CATEGORIES,
    cap_uncorroborated_severity,
    evaluate_tier1_gate,
    has_object_identifier,
    run_deterministic_checks,
)

try:
    from llama_cpp import Llama  # type: ignore
except ImportError:  # pragma: no cover - optional runtime dependency on 8GB Windows CPU
    Llama = None  # type: ignore

HARNESS_DIR = ROOT_DIR / "harness"

DEFAULT_SYSTEM_PROMPT = (
    "You are TRINETRA.ai, a defensive API security triage assistant. "
    "Classify the sanitized HTTP/API request-response pair into exactly one category from: "
    f"{', '.join(ALLOWED_CATEGORIES)}."
)

DEFAULT_GUARDRAILS = (
    "Respond ONLY with valid JSON containing keys: category, severity_hint, confidence, "
    "reasoning, verification_step, needs_human_review (always true)."
)


def load_harness_prompt(
    harness_dir: Path | None = None,
    system_override: str | None = None,
    guardrails_override: str | None = None,
) -> str:
    """Load system prompt and guardrails from harness/*.md with safe inline fallbacks."""
    hdir = harness_dir or HARNESS_DIR
    if system_override is not None:
        sys_text = system_override.strip()
    else:
        sys_file = hdir / "system_prompt.md"
        sys_text = sys_file.read_text(encoding="utf-8").strip() if sys_file.exists() else DEFAULT_SYSTEM_PROMPT

    if guardrails_override is not None:
        guard_text = guardrails_override.strip()
    else:
        guard_file = hdir / "guardrails.md"
        guard_text = guard_file.read_text(encoding="utf-8").strip() if guard_file.exists() else DEFAULT_GUARDRAILS

    return f"{sys_text}\n\n{guard_text}".strip()


TRIAGE_SYSTEM_PROMPT = load_harness_prompt()


class LocalTriageLLM:
    """Runs Qwen2.5-0.5B-Instruct q4_k_m GGUF on CPU or falls back cleanly when absent."""

    def __init__(
        self,
        model_path: Path | None = None,
        threads: int | None = None,
        ctx_size: int | None = None,
        allow_mock_fallback: bool | None = None,
    ) -> None:
        settings = get_settings()
        self.model_path = model_path or settings.model_path
        self.threads = threads or settings.llm_threads
        self.ctx_size = ctx_size or settings.llm_ctx_size
        self.allow_mock_fallback = (
            settings.llm_mock_fallback if allow_mock_fallback is None else allow_mock_fallback
        )
        self._llm: Any = None

    def is_gguf_ready(self) -> bool:
        return Llama is not None and self.model_path.exists()

    def _ensure_loaded(self) -> bool:
        if self._llm is not None:
            return True
        if not self.is_gguf_ready():
            return False
        self._llm = Llama(
            model_path=str(self.model_path),
            n_ctx=self.ctx_size,
            n_threads=self.threads,
            n_gpu_layers=0,
            verbose=False,
        )
        return True

    @staticmethod
    def parse_and_validate_json(raw_text: str) -> dict[str, Any]:
        """Extract JSON object from model output and enforce TRINETRA schema + HITL guardrail."""
        cleaned = raw_text.strip()
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            raise ValueError("No JSON object found in model output.")
        parsed = json.loads(match.group(0))
        category = parsed.get("category", "Benign/No_Issue")
        if category not in ALLOWED_CATEGORIES:
            category = "Benign/No_Issue"
        severity = parsed.get("severity_hint", "info")
        if severity not in ("critical", "high", "medium", "low", "info"):
            severity = "medium"
        confidence = parsed.get("confidence", "low")
        if confidence not in ("low", "medium", "high"):
            confidence = "low"
        return {
            "category": category,
            "severity_hint": severity,
            "confidence": confidence,
            "reasoning": str(parsed.get("reasoning", "Automated triage completed.")),
            "verification_step": str(
                parsed.get("verification_step", "Perform manual authorization and log review.")
            ),
            "needs_human_review": True,  # Hard HITL guardrail
        }

    def _heuristic_mock_triage(
        self,
        http_summary: str,
        distilled_playbook: str,
        deterministic_result: dict[str, Any],
    ) -> dict[str, Any]:
        """Deterministic + heuristic fallback used when GGUF weights are absent."""
        hits = deterministic_result.get("rule_hits", [])
        if hits:
            top = hits[0]
            return {
                "category": top["category"],
                "severity_hint": top["severity_hint"],
                "confidence": top["confidence"],
                "reasoning": f"{top['reason']} Corroborated with retrieved playbook guidance.",
                "verification_step": (
                    f"Follow playbook checklist ({top['rule_id']}) and confirm fix in staging before closure."
                ),
                "needs_human_review": True,
            }

        if deterministic_result.get("denied_by_server"):
            return {
                "category": "Benign/No_Issue",
                "severity_hint": "info",
                "confidence": "high",
                "reasoning": "Server enforced access/validation boundary (401/403/404/422/429); no exploit impact observed.",
                "verification_step": "Confirm audit log recorded the denied attempt and rate limits are active.",
                "needs_human_review": True,
            }

        return {
            "category": "Benign/No_Issue",
            "severity_hint": "info",
            "confidence": "medium",
            "reasoning": "No OWASP API Top 10 violation indicators matched deterministic or heuristic checks.",
            "verification_step": "Spot-check endpoint authorization policy if handling sensitive resources.",
            "needs_human_review": True,
        }

    def classify(
        self,
        http_summary: str,
        distilled_playbook: str = "",
        deterministic_result: dict[str, Any] | None = None,
        system_override: str | None = None,
        guardrails_override: str | None = None,
    ) -> dict[str, Any]:
        """Classify sanitized HTTP request-response pair with latency & backend metadata."""
        start = time.perf_counter()
        det = deterministic_result if deterministic_result is not None else run_deterministic_checks(http_summary)

        if self._ensure_loaded():
            active_system = load_harness_prompt(
                system_override=system_override,
                guardrails_override=guardrails_override,
            )
            context_block = f"Playbook Context:\n{distilled_playbook[:600]}\n\n" if distilled_playbook else ""
            if det.get("rule_hits"):
                hit_summary = "; ".join(f"{h['rule_id']} ({h['category']})" for h in det["rule_hits"])
            else:
                hit_summary = f"none (denied_by_server={det.get('denied_by_server', False)})"
            signals_block = f"Deterministic Signals: {hit_summary}\n\n"
            user_prompt = (
                "Classify the sanitized HTTP/API request-response pair into one OWASP API Security Top 10 "
                "candidate category and return strict JSON.\n\n"
                f"{context_block}"
                f"{signals_block}"
                f"HTTP Summary:\n{http_summary}"
            )
            output = self._llm.create_chat_completion(
                messages=[
                    {"role": "system", "content": active_system},
                    {"role": "user", "content": user_prompt},
                ],
                response_format={"type": "json_object"},
                max_tokens=200,
                temperature=0.0,
            )
            raw_text = output["choices"][0]["message"]["content"]
            json_valid = True
            try:
                parsed = self.parse_and_validate_json(raw_text)
                rule_hits = det.get("rule_hits") or []
                if not has_object_identifier(http_summary) and not rule_hits and parsed.get("category") == "BOLA/IDOR":
                    parsed["category"] = "Misconfiguration"
                parsed["severity_hint"] = cap_uncorroborated_severity(parsed["severity_hint"], rule_hits)
            except (ValueError, json.JSONDecodeError):
                json_valid = False
                parsed = self._heuristic_mock_triage(http_summary, distilled_playbook, det)
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "backend": "qwen05b_gguf",
                "latency_ms": latency_ms,
                "json_valid": json_valid,
                "raw_output": raw_text,
                "parsed": parsed,
            }

        if not self.allow_mock_fallback:
            raise RuntimeError(
                f"GGUF model not available at {self.model_path} and LLM_MOCK_FALLBACK=false."
            )

        mock_parsed = self._heuristic_mock_triage(http_summary, distilled_playbook, det)
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "backend": "mock_fallback",
            "latency_ms": latency_ms,
            "json_valid": True,
            "raw_output": json.dumps(mock_parsed),
            "parsed": mock_parsed,
        }

    def classify_tiered(
        self,
        http_summary: str,
        distilled_playbook: str = "",
        deterministic_result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Tiered routing: Tier 1 deterministic fast-path -> Tier 2 local GGUF -> fallback."""
        start = time.perf_counter()
        det = deterministic_result if deterministic_result is not None else run_deterministic_checks(http_summary)

        tier1 = evaluate_tier1_gate(http_summary, det)
        if tier1 is not None:
            tier1_rule = tier1.pop("tier1_rule", "TIER1-RULE")
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "route": "tier1_rules",
                "backend": "deterministic_rules",
                "latency_ms": latency_ms,
                "json_valid": True,
                "raw_output": json.dumps(tier1),
                "parsed": tier1,
                "tier1_rule": tier1_rule,
            }

        try:
            res = self.classify(
                http_summary=http_summary,
                distilled_playbook=distilled_playbook,
                deterministic_result=det,
            )
        except Exception:
            fallback_parsed = self._heuristic_mock_triage(http_summary, distilled_playbook, det)
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "route": "tier2_fallback",
                "backend": "mock_fallback",
                "latency_ms": latency_ms,
                "json_valid": False,
                "raw_output": json.dumps(fallback_parsed),
                "parsed": fallback_parsed,
            }

        is_live_gguf = res["backend"] == "qwen05b_gguf" and res.get("json_valid", True)
        route = "tier2_llm" if is_live_gguf else "tier2_fallback"
        return {"route": route, **res}
