"""Evaluate Multi-Agent ATO Detection: Mode A (Isolated) vs Mode B (Shared Collective Memory).

Runs the exact same `data/ato_stream.jsonl` stream in both modes, compares:
- Attacks caught BEFORE `takeover_complete_step`
- Total attacks detected (at any step)
- False positives (overall & on benign lookalikes)
- Average steps early caught

Saves 3 detailed decision trace walkthroughs (`block`, `step_up`, `allow`) to
`reports/ato_trace_walkthroughs.md`.

Usage:
    python scripts/run_ato_eval.py [--stream data/ato_stream.jsonl] [--db data/ato_eval.db]
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ato_agents.agents import process_ato_event
from ato_agents.meko_client import MekoAdapter


def load_stream(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                events.append(json.loads(line))
    return events


def evaluate_mode(events: list[dict[str, Any]], mode: str, db_path: Path) -> dict[str, Any]:
    if db_path.exists():
        db_path.unlink()
    adapter = MekoAdapter(db_path=db_path, meko_enabled=False)

    attack_first_caught: dict[str, tuple[int, int]] = {}  # attack_id -> (caught_step, takeover_step)
    all_attacks: set[str] = set()
    false_positives = 0
    lookalike_fps = 0
    benign_total = 0
    traces_by_decision: dict[str, dict[str, Any]] = {}

    for ev in events:
        gt = ev["ground_truth"]
        if gt.get("is_ato") and gt.get("attack_id"):
            all_attacks.add(gt["attack_id"])
        else:
            benign_total += 1

        trace = process_ato_event(ev, adapter=adapter, mode=mode)
        decision = trace["decision"]

        # Capture representative traces for walkthrough report
        if decision not in traces_by_decision:
            if decision == "allow" and gt.get("is_benign_lookalike"):
                traces_by_decision[decision] = trace
            elif decision in ("step_up", "block") and gt.get("is_ato"):
                traces_by_decision[decision] = trace

        flagged = decision in ("step_up", "block")
        if gt.get("is_ato"):
            atk_id = gt["attack_id"]
            if flagged and atk_id not in attack_first_caught:
                attack_first_caught[atk_id] = (gt["step_index"], gt["takeover_complete_step"])
        else:
            if flagged:
                false_positives += 1
                if gt.get("is_benign_lookalike"):
                    lookalike_fps += 1

    caught_before_takeover = 0
    early_deltas: list[int] = []
    for caught_step, takeover_step in attack_first_caught.values():
        if caught_step < takeover_step:
            caught_before_takeover += 1
        early_deltas.append(takeover_step - caught_step)

    avg_steps_early = round(sum(early_deltas) / len(early_deltas), 2) if early_deltas else 0.0
    total_atks = len(all_attacks)
    return {
        "mode": mode,
        "memory_backend": "isolated" if mode == "isolated" else "local_fallback",
        "total_attacks": total_atks,
        "attacks_detected": len(attack_first_caught),
        "caught_before_takeover": caught_before_takeover,
        "before_takeover_rate": round(caught_before_takeover / total_atks, 3) if total_atks else 0.0,
        "false_positives": false_positives,
        "lookalike_false_positives": lookalike_fps,
        "benign_events": benign_total,
        "avg_steps_early": avg_steps_early,
        "sample_traces": traces_by_decision,
    }


def write_walkthroughs(shared_metrics: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    samples = shared_metrics["sample_traces"]
    lines = [
        "# TRINETRA.ai Multi-Agent ATO Decision Trace Walkthroughs",
        "",
        f"Generated from `scripts/run_ato_eval.py` in `shared` mode (`memory_backend={shared_metrics['memory_backend']}`).",
        "",
    ]

    for decision in ("block", "step_up", "allow"):
        tr = samples.get(decision)
        lines.append(f"## Decision Example: `{decision.upper()}`")
        if not tr:
            lines.append("_No trace captured for this decision tier._\n")
            continue
        lines.extend(
            [
                f"- **Trace ID:** `{tr['trace_id']}`",
                f"- **Account ID:** `{tr['account_id']}`",
                f"- **Agent:** `{tr['agent_name']}` (`event_type={tr['event_type']}`)",
                f"- **Memory Backend:** `{tr['memory_backend']}`",
                f"- **Risk Score:** `{tr['risk_score']}`",
                f"- **Emitted Signals:** `{tr['emitted_signals']}`",
                f"- **Prior Corroborated Signals:** `{tr['corroborated_signals']}`",
                f"- **Rule / Playbook Citations:** `{tr['citations']}`",
                f"- **Reasoning:** {tr['reasoning']}",
                "",
                "```json",
                json.dumps(tr, indent=2),
                "```",
                "",
            ]
        )

    out_path.write_text("\n".join(lines), encoding="utf-8")


def run_evaluation(stream_path: Path, reports_path: Path) -> dict[str, Any]:
    events = load_stream(stream_path)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        iso_metrics = evaluate_mode(events, "isolated", tmp / "iso.db")
        shared_metrics = evaluate_mode(events, "shared", tmp / "shared.db")

    write_walkthroughs(shared_metrics, reports_path)
    return {"isolated": iso_metrics, "shared": shared_metrics, "walkthroughs_path": str(reports_path)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Isolated vs Shared ATO evaluation benchmark.")
    parser.add_argument("--stream", type=Path, default=ROOT_DIR / "data" / "ato_stream.jsonl")
    parser.add_argument("--reports-out", type=Path, default=ROOT_DIR / "reports" / "ato_trace_walkthroughs.md")
    args = parser.parse_args()

    if not args.stream.exists():
        print(f"Stream file not found at {args.stream}. Run scripts/generate_ato_stream.py first.")
        return 1

    res = run_evaluation(args.stream, args.reports_out)
    iso = res["isolated"]
    shd = res["shared"]

    print("\nTRINETRA.ai Multi-Agent ATO Evaluation (Isolated vs Shared Collective Memory)\n")
    header = (
        f"{'Mode':<12} | {'Total Atk':>9} | {'Detected':>8} | {'Caught Before Takeover':>22} | "
        f"{'False Positives':>15} | {'Lookalike FP':>12} | {'Avg Steps Early':>15}"
    )
    print(header)
    print("-" * len(header))
    for row in (iso, shd):
        before_str = f"{row['caught_before_takeover']}/{row['total_attacks']} ({row['before_takeover_rate']*100:.1f}%)"
        print(
            f"{row['mode']:<12} | {row['total_attacks']:>9} | {row['attacks_detected']:>8} | "
            f"{before_str:>22} | {row['false_positives']:>15} | {row['lookalike_false_positives']:>12} | "
            f"{row['avg_steps_early']:>15.2f}"
        )
    print(f"\nWalkthroughs saved to: {res['walkthroughs_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
