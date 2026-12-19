"""Lightweight Harness²-style offline Propose–Probe–Compose loop for TRINETRA.ai.

Evaluates prompt/guardrail variants against `data/golden_test.jsonl` using the
frozen `models/qwen2.5-0.5b-instruct-q4_k_m.gguf` model without modifying weights.

Usage:
    python scripts/harness_loop.py
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.llm_inference import DEFAULT_GUARDRAILS, DEFAULT_SYSTEM_PROMPT, LocalTriageLLM
from app.skill_router import get_distilled_playbook
from scripts.evaluate import compute_metrics, load_golden

HARNESS_DIR = ROOT_DIR / "harness"
GOLDEN_PATH = ROOT_DIR / "data" / "golden_test.jsonl"

BENIGN_GUARDRAIL = (
    f"{DEFAULT_GUARDRAILS}\n"
    "Deterministic Boundary Rule:\n"
    "- If STATUS is 401, 403, 404, 422, or 429, classify as Benign/No_Issue (severity_hint='info').\n"
    "- If STATUS is 2xx and caller user_id == owner_user_id with no admin/injection/PII signal, classify as Benign/No_Issue."
)

CONTRAST_SYSTEM = (
    f"{DEFAULT_SYSTEM_PROMPT}\n\n"
    "Strict Category Contrast:\n"
    "- BOLA/IDOR: Authenticated user accesses another user's object ID (owner_user_id != user_id) on 2xx.\n"
    "- BFLA: Standard role (customer/user/guest/member) accesses /admin/*, /internal/*, or /roles/* on 2xx.\n"
    "- BOPLA/Mass_Assignment: POST/PUT/PATCH body sets balance, role, is_admin, or discount_pct on 2xx.\n"
    "- Broken_Auth: Protected route returns 2xx with alg=none, missing auth, or expired token.\n"
    "- Injection_Candidate: SQL/NoSQL/SSTI syntax error or UNION SELECT / $ne without denial.\n"
    "- Misconfiguration: Wildcard CORS+Credentials, traceback, or unmasked PAN/Aadhaar/SSN PII on 2xx.\n"
    "- Align category with Deterministic Signals when present (or Benign/No_Issue when denied_by_server=True)."
)


def probe_variant(
    llm: LocalTriageLLM,
    records: list[dict[str, Any]],
    playbooks: list[str],
    system_override: str,
    guardrails_override: str,
) -> dict[str, Any]:
    preds: list[dict[str, Any]] = []
    for item, pb in zip(records, playbooks):
        res = llm.classify(
            http_summary=item["input"],
            distilled_playbook=pb,
            system_override=system_override,
            guardrails_override=guardrails_override,
        )
        preds.append(
            {
                "category": res["parsed"]["category"],
                "valid_json": res.get("json_valid", True),
                "latency_ms": res["latency_ms"],
                "backend": res["backend"],
            }
        )
    return compute_metrics(records, preds)


def score_variant(m: dict[str, Any]) -> tuple[float, float, float, float]:
    """Ranking key: JSON == 1.0 first, then higher CatAcc, lower LookFPR, higher Precision."""
    return (1.0 if m["json_validity"] == 1.0 else 0.0, m["category_acc"], -m["lookalike_fpr"], m["precision"])


def main() -> int:
    records = load_golden(GOLDEN_PATH)
    playbooks = [
        get_distilled_playbook(r["input"], top_k=1)["distilled_text"][:450] for r in records
    ]
    llm = LocalTriageLLM(allow_mock_fallback=False)

    current_sys = (HARNESS_DIR / "system_prompt.md").read_text(encoding="utf-8").strip()
    current_guard = (HARNESS_DIR / "guardrails.md").read_text(encoding="utf-8").strip()

    variants = [
        ("H0_baseline", DEFAULT_SYSTEM_PROMPT, DEFAULT_GUARDRAILS),
        ("Cand_A_benign_rule", DEFAULT_SYSTEM_PROMPT, BENIGN_GUARDRAIL),
        ("Cand_B_bola_bfla", CONTRAST_SYSTEM, DEFAULT_GUARDRAILS),
        ("Cand_C_combined", f"{current_sys}\n- Align category with Deterministic Signals when present (or Benign/No_Issue when denied_by_server=True).", current_guard),
    ]

    results: list[tuple[str, dict[str, Any], str, str]] = []
    for name, sys_txt, guard_txt in variants:
        metrics = probe_variant(llm, records, playbooks, sys_txt, guard_txt)
        results.append((name, metrics, sys_txt, guard_txt))

    header = f"{'Variant':<20} | {'Prec':>5} | {'Rec':>5} | {'FPR':>5} | {'LookFPR':>7} | {'CatAcc':>6} | {'JSON':>5} | {'Avg(ms)':>9}"
    print("\nTRINETRA.ai Harness² Propose–Probe–Compose Results\n")
    print(header)
    print("-" * len(header))
    for name, m, _, _ in results:
        print(
            f"{name:<20} | {m['precision']:>5.3f} | {m['recall']:>5.3f} | {m['fpr']:>5.3f} | "
            f"{m['lookalike_fpr']:>7.3f} | {m['category_acc']:>6.3f} | {m['json_validity']:>5.3f} | {m['avg_latency_ms']:>9.2f}"
        )

    h0_name, h0_m, _, _ = results[0]
    best_name, best_m, best_sys, best_guard = max(results[1:], key=lambda r: score_variant(r[1]))
    improved = (
        best_m["json_validity"] == 1.0
        and (best_m["category_acc"] > h0_m["category_acc"] or best_m["lookalike_fpr"] < h0_m["lookalike_fpr"])
    )

    if improved:
        (HARNESS_DIR / "system_prompt.md").write_text(best_sys + "\n", encoding="utf-8")
        (HARNESS_DIR / "guardrails.md").write_text(best_guard + "\n", encoding="utf-8")
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        entry = (
            f"\n## Harness Run ({ts}) — Winner: `{best_name}`\n"
            f"- **H0 Baseline:** Prec=`{h0_m['precision']:.3f}`, Rec=`{h0_m['recall']:.3f}`, "
            f"FPR=`{h0_m['fpr']:.3f}`, LookFPR=`{h0_m['lookalike_fpr']:.3f}`, "
            f"CatAcc=`{h0_m['category_acc']:.3f}`, JSON=`{h0_m['json_validity']:.3f}`, Avg=`{h0_m['avg_latency_ms']:.2f} ms`\n"
            f"- **{best_name}:** Prec=`{best_m['precision']:.3f}`, Rec=`{best_m['recall']:.3f}`, "
            f"FPR=`{best_m['fpr']:.3f}`, LookFPR=`{best_m['lookalike_fpr']:.3f}`, "
            f"CatAcc=`{best_m['category_acc']:.3f}`, JSON=`{best_m['json_validity']:.3f}`, Avg=`{best_m['avg_latency_ms']:.2f} ms`\n"
            f"- **Composed Files:** Updated `harness/system_prompt.md` and `harness/guardrails.md`.\n"
        )
        with (HARNESS_DIR / "EXPERIENCE.md").open("a", encoding="utf-8") as fh:
            fh.write(entry)
        print(f"\nComposed winner `{best_name}` -> harness/system_prompt.md, harness/guardrails.md, harness/EXPERIENCE.md")
    else:
        print(f"\nNo candidate beat H0 ({h0_name}); keeping existing harness files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
