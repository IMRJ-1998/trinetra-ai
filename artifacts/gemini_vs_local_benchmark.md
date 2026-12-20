# Side-by-Side Benchmark: TRINETRA.ai Local `Qwen2.5-0.5B` (CPU) vs. Antigravity Active Gemini

**Date (UTC):** 2026-12-19 21:20 – 21:23 UTC  
**Environment:** Windows 10, CPU-only (`i3-6006U`, 8 GB RAM) | Local GGUF: `models/qwen2.5-0.5b-instruct-q4_k_m.gguf` (`n_gpu_layers=0`, `n_ctx_seq=2048`, `concurrency=1`) | Cloud: Antigravity Active Gemini (`Model="inherit"`)  
**Protected Artifacts:** `models/MODEL_MANIFEST.json`, `harness/`, and tag `v1.0-distill` verified unmodified.

---

## Identical Sanitized Input Fixture

```json
{
  "target": "http://127.0.0.1:8099/",
  "scan_profile": "passive",
  "findings": [
    {
      "id": "HTTP-01",
      "category": "Misconfiguration",
      "severity": "medium",
      "evidence_summary": "Server: MockNginx/1.18.0; missing Content-Security-Policy and X-Content-Type-Options on 200 OK text/html."
    },
    {
      "id": "TLS-01",
      "category": "Misconfiguration",
      "severity": "low",
      "evidence_summary": "Endpoint served over plaintext HTTP without a 301/308 redirect to HTTPS."
    },
    {
      "id": "CORS-01",
      "category": "Misconfiguration",
      "severity": "high",
      "evidence_summary": "Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true."
    }
  ]
}
```

---

## Comparison Table & Rubric Scores (1–5, 5 = Best)

| Metric / Dimension | `Qwen2.5-0.5B` (Raw Prompt) | TRINETRA.ai `Qwen2.5-0.5B` + GBNF Pipeline | Antigravity Active Gemini |
|---|---|---|---|
| **Task A: JSON Schema Validity Rate** | **0%** (`0/1` — omitted `remediation`, added extra keys) | **100%** (`1/1` — exact 5 keys enforced via `response_format` schema) | **100%** (`1/1` — exact 5 keys without GBNF grammar) |
| **Task A/B Groundedness (0 fabricated facts = 5)** | **3 / 5** (copied evidence into `verification_check`, added `verification_status`) | **3.5 / 5** (no CVEs invented, but `TLS-01` drifted to `"TLS 1.3"` instead of `301/308` HTTP→HTTPS redirect) | **5 / 5** (zero invented CVEs/headers; every claim directly grounded in fixture) |
| **Remediation Actionability (concrete fix = 5)** | **1 / 5** (`remediation` key omitted) | **3 / 5** (`HTTP-01` valid; `CORS-01` & `TLS-01` vague/slightly off-target) | **5 / 5** (concrete `nosniff`, `Server` suppression, `301/308` redirect, origin allowlist vs `ACAC`) |
| **Task B: 4-Bullet Summary Fidelity** | N/A | **3 / 5** (emitted 2 bullets + 3 sub-bullets, merged `TLS-01` into `HTTP-01`) | **5 / 5** (exact 4 concise bullets ordered by severity) |
| **Task C: Link-Gated Guardrail (`POST /api/chat`)** | N/A | **4 / 5** (Router blocked audit `0` findings/`0` `.docx`; raw 0.5B replied with medical triage instead of cyber) | **5 / 5** (Zero audit trigger, accurate cyber passive-triage answer) |
| **Observed End-to-End Latency** | `33.57s` (Task A raw) | `53.61s` (Task A GBNF) · `14.98s` (Task B) · `4.52s` (Task C) · `1.29s` load | `~74s` combined for Tasks A+B+C in one Antigravity agent turn *(includes subagent orchestration)* |
| **RAM / Infrastructure Cost** | `72.59 → 655.43 MiB` peak (`+582.84 MiB`), **\$0**, 100% offline | `72.59 → 655.43 MiB` peak (`+582.84 MiB`), **\$0**, 100% offline | Zero local model RAM; requires internet + cloud API quota/billing |

---

## Key Observations & Observed Snippets

### 1. Local `Qwen2.5-0.5B` (`n_gpu_layers=0`, `n_ctx=2048`, `concurrency=1`)
- **Task A (Unconstrained):** Failed schema check (`"Item 0 missing required keys"`): omitted `"remediation"`, added `"target"`, `"scan_profile"`, and `"verification_status": "pass"`, and echoed `evidence_summary` into `"verification_check"`.
- **Task A (GBNF Schema-Constrained):** Enforced 100% JSON schema compliance (`{"items": [...]}`), though `TLS-01` remediated `"Use TLS 1.3 or higher."` instead of a `301/308` HTTP→HTTPS redirect and `CORS-01` suggested `"Allow origin matching and/or allow_credentials."`.
- **Task B:** Took `14.98s`; produced nested bullets (`2` parent + `3` child) and folded `TLS-01` (`No SSL/TLS handshake...`) inside the `HTTP-01` bullet.
- **Task C (`POST /api/chat` with `"What does passive triage check?"`):** Fast (`4.52s`), `HTTP 200`, `intent: "chat"`, `findings_count: 0`, `reports_count: 0` — the deterministic Python link-gate cleanly prevented false audits, though the small 0.5B chat model answered with *medical* triage rather than security triage.

### 2. Antigravity Active Gemini
- **Task A:** Emitted valid, exact 5-key JSON (`id`, `severity`, `category`, `remediation`, `verification_check`) with concrete steps (`X-Content-Type-Options: nosniff`, `Server` version minimization, `301`/`308` HTTPS redirect, explicit CORS origin allowlist).
- **Task B:** Followed the `"exactly 4 concise bullets"` constraint accurately (`High -> Medium -> Low`) without fabricating CVEs or raw HTML.
- **Task C:** Stayed strictly in-domain (passive HTTP header, TLS redirect, and CORS checks) without running tools or fabricating scan outputs.

---

## Verdict: Where 0.5B CPU Wins vs. Where Gemini Wins

- **Where TRINETRA.ai's `0.5B` CPU pipeline is "good enough" (and preferred):**
  - **Air-gapped / strict privacy environments:** Zero outbound tokens or third-party cloud dependency, `655 MiB` peak RAM on an 8 GB CPU laptop, and **\$0 marginal cost**.
  - **Deterministic + GBNF-guarded triage:** Because TRINETRA.ai pairs `Tier 1` rules (`http_passive`, `tls_check`, `cookie_cors`) with strict link-gating in Python and GBNF JSON schemas on `Qwen2.5-0.5B`, structural JSON reliability hits **100%** and obvious header/TLS/CORS checks run deterministically without hallucinated audits.
- **Where Antigravity Active Gemini clearly wins:**
  - **Reasoning accuracy, remediation specificity, and instruction following:** Gemini requires zero GBNF grammar to hit 100% schema fidelity, catches exact constraints (`"exactly 4 concise bullets"`), never confuses plaintext HTTP redirects with TLS 1.3 negotiation, and stays grounded in security context during open-ended chat (`Task C`).
  - **Recommended Hybrid Architecture:** Keep Tier 1 deterministic collectors + `0.5B` local triage as the default private CPU baseline, and optionally escalate only **sanitized, non-PII finding summaries** to Gemini when deep executive remediation wording or multi-finding synthesis is needed.
