# TRINETRA.ai Harness² Optimization Experience Log

Tracks offline **Propose–Probe–Compose** iterations over `harness/` against `data/golden_test.jsonl` using the frozen quantized student model `models/qwen2.5-0.5b-instruct-q4_k_m.gguf` (`llama-cpp-python==0.3.21`, `n_gpu_layers=0`).

## Baseline v0.1 (2026-12-19)
- **Dataset:** `data/golden_test.jsonl` (8 examples across OWASP API Top 10 + 2 benign lookalikes)
- **Model:** `models/qwen2.5-0.5b-instruct-q4_k_m.gguf` (`n_ctx=2048`, `temperature=0.0`, JSON grammar enabled)
- **Metrics (`c_distilled_qwen05b_rag`):**
  - Precision: `0.750`
  - Recall: `1.000`
  - FPR: `1.000`
  - Lookalike FPR (`LookFPR`): `1.000`
  - Category Accuracy (`CatAcc`): `0.375`
  - JSON Validity: `1.000`
  - Avg CPU Latency: `24324.21 ms` | P95: `30766.85 ms`
- **Failure Modes Observed:**
  1. Benign lookalikes (`401 Unauthorized`, `404 Not Found`) were over-flagged (`LookFPR=1.000`).
  2. `BOLA/IDOR` vs `BFLA` and other category boundaries were frequently confused (`CatAcc=0.375`).
  3. Large RAG context (`1200` chars) + raw `rule_hits` JSON increased CPU prefill latency on `i3-6006U`.

## Harness Run (2026-12-19 10:40 UTC) — Winner: `Cand_B_bola_bfla`
- **H0 Baseline:** Prec=`0.750`, Rec=`1.000`, FPR=`1.000`, LookFPR=`1.000`, CatAcc=`0.250`, JSON=`1.000`, Avg=`23622.54 ms`
- **Cand_B_bola_bfla:** Prec=`0.750`, Rec=`1.000`, FPR=`1.000`, LookFPR=`1.000`, CatAcc=`0.375`, JSON=`1.000`, Avg=`23277.09 ms`
- **Composed Files:** Updated `harness/system_prompt.md` and `harness/guardrails.md`.

## Harness Run (2026-12-19 14:17 UTC) — Winner: `Cand_A_benign_rule`
- **H0 Baseline:** Prec=`0.750`, Rec=`1.000`, FPR=`1.000`, LookFPR=`1.000`, CatAcc=`0.375`, JSON=`1.000`, Avg=`23404.96 ms`
- **Cand_A_benign_rule:** Prec=`1.000`, Rec=`1.000`, FPR=`0.000`, LookFPR=`0.000`, CatAcc=`0.750`, JSON=`1.000`, Avg=`21991.13 ms`
- **Composed Files:** Updated `harness/system_prompt.md` and `harness/guardrails.md`.
