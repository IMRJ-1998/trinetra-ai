"""OWASP Benchmark Script comparing:
(a) Deterministic rules only
(b) Base Qwen 0.5B zero-shot
(c) Distilled Qwen 0.5B (with mock fallback notice when GGUF is absent)

Evaluates on `data/golden_test.jsonl` and reports precision, recall,
false-positive rate on benign lookalikes, JSON validity rate, and avg CPU latency (ms).

Usage:
    python scripts/evaluate.py [--golden-path data/golden_test.jsonl]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.llm_inference import LocalTriageLLM
from app.rules import run_deterministic_checks
from app.skill_router import get_distilled_playbook


def load_golden(path: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                items.append(json.loads(line))
    return items


def compute_metrics(records: list[dict[str, Any]], preds: list[dict[str, Any]]) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    lookalike_fp = lookalike_total = 0
    exact_category_matches = 0
    valid_json_count = 0
    latencies: list[float] = []

    for gold, pred in zip(records, preds):
        expected_cat = gold["output"]["category"]
        pred_cat = pred["category"]
        expected_pos = expected_cat != "Benign/No_Issue"
        pred_pos = pred_cat != "Benign/No_Issue"

        if expected_pos and pred_pos:
            tp += 1
        elif not expected_pos and pred_pos:
            fp += 1
        elif expected_pos and not pred_pos:
            fn += 1
        else:
            tn += 1

        if gold.get("is_benign_lookalike"):
            lookalike_total += 1
            if pred_pos:
                lookalike_fp += 1

        if pred_cat == expected_cat:
            exact_category_matches += 1
        if pred.get("valid_json", True):
            valid_json_count += 1
        latencies.append(float(pred.get("latency_ms", 0.0)))

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    lookalike_fpr = lookalike_fp / lookalike_total if lookalike_total else 0.0
    json_rate = valid_json_count / len(records) if records else 0.0
    cat_acc = exact_category_matches / len(records) if records else 0.0
    avg_lat = sum(latencies) / len(latencies) if latencies else 0.0
    sorted_lat = sorted(latencies)
    p95_idx = min(len(sorted_lat) - 1, int(0.95 * (len(sorted_lat) - 1))) if sorted_lat else 0
    p95_lat = sorted_lat[p95_idx] if sorted_lat else 0.0

    tier1_count = sum(1 for p in preds if p.get("route") == "tier1_rules")
    tier1_pct = (tier1_count / len(records) * 100.0) if records else 0.0

    return {
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "fpr": round(fpr, 3),
        "lookalike_fpr": round(lookalike_fpr, 3),
        "category_acc": round(cat_acc, 3),
        "json_validity": round(json_rate, 3),
        "avg_latency_ms": round(avg_lat, 2),
        "p95_latency_ms": round(p95_lat, 2),
        "tier1_pct": round(tier1_pct, 1),
        "backend": preds[0].get("backend", "unknown") if preds else "none",
    }


def eval_deterministic(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    preds: list[dict[str, Any]] = []
    for item in records:
        t0 = time.perf_counter()
        det = run_deterministic_checks(item["input"])
        ms = round((time.perf_counter() - t0) * 1000, 2)
        preds.append(
            {
                "category": det["recommended_category"],
                "valid_json": True,
                "latency_ms": ms,
                "backend": "deterministic_rules",
            }
        )
    return preds


def eval_llm(
    records: list[dict[str, Any]],
    model_path: Path | None,
    use_playbook: bool,
    label: str,
) -> list[dict[str, Any]]:
    llm = LocalTriageLLM(model_path=model_path, allow_mock_fallback=True)
    preds: list[dict[str, Any]] = []
    for item in records:
        playbook_txt = ""
        if use_playbook:
            playbook_txt = get_distilled_playbook(item["input"], top_k=2)["distilled_text"]
        res = llm.classify(http_summary=item["input"], distilled_playbook=playbook_txt)
        backend_tag = res["backend"]
        if not llm.is_gguf_ready():
            backend_tag = f"{label}_mock_fallback"
        preds.append(
            {
                "category": res["parsed"]["category"],
                "valid_json": res.get("json_valid", True),
                "latency_ms": res["latency_ms"],
                "backend": backend_tag,
            }
        )
    return preds


def eval_tiered(
    records: list[dict[str, Any]],
    model_path: Path | None,
) -> list[dict[str, Any]]:
    llm = LocalTriageLLM(model_path=model_path, allow_mock_fallback=True)
    preds: list[dict[str, Any]] = []
    for item in records:
        playbook_txt = get_distilled_playbook(item["input"], top_k=1)["distilled_text"][:450]
        res = llm.classify_tiered(http_summary=item["input"], distilled_playbook=playbook_txt)
        routes_used = res["route"]
        preds.append(
            {
                "category": res["parsed"]["category"],
                "valid_json": res.get("json_valid", True),
                "latency_ms": res["latency_ms"],
                "route": routes_used,
                "backend": f"{routes_used}/{res['backend']}",
            }
        )
    return preds


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark OWASP API triage approaches on golden_test.jsonl.")
    parser.add_argument("--golden-path", type=Path, default=ROOT_DIR / "data" / "golden_test.jsonl")
    parser.add_argument("--base-model", type=Path, default=ROOT_DIR / "models" / "qwen2.5-0.5b-base-q4_k_m.gguf")
    parser.add_argument("--distilled-model", type=Path, default=ROOT_DIR / "models" / "qwen2.5-0.5b-instruct-q4_k_m.gguf")
    args = parser.parse_args()

    if not args.golden_path.exists():
        print(f"Golden test file missing at {args.golden_path}. Run scripts/generate_synthetic_dataset.py first.")
        return 1

    records = load_golden(args.golden_path)
    results = {
        "a_deterministic_rules_only": compute_metrics(records, eval_deterministic(records)),
        "b_base_qwen05b_zeroshot": compute_metrics(records, eval_llm(records, args.base_model, False, "base_qwen")),
        "c_distilled_qwen05b_rag": compute_metrics(records, eval_llm(records, args.distilled_model, True, "distilled_qwen")),
        "d_tiered_routing": compute_metrics(records, eval_tiered(records, args.distilled_model)),
    }

    print(f"\nTRINETRA.ai OWASP Benchmark ({len(records)} golden examples)\n")
    header = f"{'Approach':<30} | {'Prec':>5} | {'Rec':>5} | {'FPR':>5} | {'LookFPR':>7} | {'CatAcc':>6} | {'JSON':>5} | {'Avg(ms)':>8} | {'P95(ms)':>8} | {'Tier1%':>6} | {'Backend'}"
    print(header)
    print("-" * len(header))
    for name, m in results.items():
        print(
            f"{name:<30} | {m['precision']:>5.3f} | {m['recall']:>5.3f} | {m['fpr']:>5.3f} | "
            f"{m['lookalike_fpr']:>7.3f} | {m['category_acc']:>6.3f} | {m['json_validity']:>5.3f} | "
            f"{m['avg_latency_ms']:>8.2f} | {m['p95_latency_ms']:>8.2f} | {m['tier1_pct']:>5.1f}% | {m['backend']}"
        )
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        hproc = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb):
            peak_mb = pmc.PeakWorkingSetSize / (1024 * 1024)
            print(f"\nPeak Process RAM (Working Set): {peak_mb:.1f} MiB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
