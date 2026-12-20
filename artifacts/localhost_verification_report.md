# TRINETRA.ai Localhost End-to-End Verification Report

**Timestamp (UTC):** 2026-12-19 19:27:48 – 19:30:48 UTC  
**Server Under Test:** `uvicorn app.agent_room_server:app --host 127.0.0.1 --port 8012`  
**Authorized Mock Target:** Local read-only mock HTTP server (`http://127.0.0.1:8099/`) emitting `Server: MockNginx/1.18.0`, unflagged `Set-Cookie`, missing CSP/`X-Content-Type-Options`, and `Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true` (external `https://www.sundialitcs.com/` was skipped to remain strictly local and non-destructive)  
**Runtime Constraints Verified:** Single resident CPU GGUF (`n_ctx_seq (2048)` logged on `Qwen2.5-0.5B-Instruct`, RAM `81 MiB` idle → `588 MiB` post-inference), `session_id` isolation, and protected artifacts (`models/MODEL_MANIFEST.json`, `harness/`, tag `v1.0-distill`) unmodified.

---

## Check Summary

| # | Check | Status | HTTP Status / Observed Output | Notes |
|---|---|---|---|---|
| 1 | `uvicorn` startup & `/health` (or equivalent) | **PASS (with note)** | `GET /` → `200`, `GET /api/sessions` → `200`, `GET /health` → `404` | `agent_room_server.py` serves `/` and `/api/sessions` as live endpoints; `/health` is not defined on this app (`404 Not Found`). Browser also hit `GET /favicon.ico` → `404`. |
| 2 | UI shell & defaults | **PASS** | `GET /` → `200` (`TRINETRA.ai Agent Room`) | Top banner & assistant label show `TRINETRA.ai` cleanly; no `DeepSeek` or `Probe` buttons present; collapsible drawer starts collapsed; `POST /api/chat` defaults `scan_profile` to `"passive"`. |
| 3 | Link-gated `chat` request (no URL) | **PASS** | `POST /api/chat` → `200` | Prompt `"Hello, what does passive triage check?"` routed to local GGUF chat reply; assistant label strictly `TRINETRA.ai`; zero findings card and no `View DOCX` / `Download DOCX` buttons rendered. |
| 4 | `passive` audit aggregation (`http_passive`, `tls_check`, `cookie_cors`) | **PASS** | `POST /api/chat` → `200` (`intent: "audit"`, `scan_profile: "passive"`) | Audited `http://127.0.0.1:8099/` in a fresh isolated session (`+ New Chat`). Aggregated 4 findings: `F-01` (`tier1_rules` / `Misconfiguration` Medium, `388.29 ms`), `F-02` (`tls_check` / plaintext HTTP Low), `F-03` (`cookie_cors` / missing cookie flags Low), `F-04` (`cookie_cors` / wildcard CORS + credentials High). |
| 5 | DOCX, `/preview`, `/pdf` & modal controls | **PASS** | `/preview` → `200`, `.docx` → `200`, `/pdf` → `200` | Generated `audit_AUD-ED0B1CD9_20261219_192834_19b7.docx` (`38,376` bytes). `View DOCX` modal showed `Download Word (.docx)` & `Export to PDF`. Preview rendered 32 `<strong>Label:</strong>` prefixes with regular `font-weight: 400` values. PDF download (`5,100` bytes, `application/pdf`) verified as a valid 2-page PDF document (direct `%PDF-` magic-byte check passes in unit tests via `pytest`). |
| 6 | Server logs & browser console errors | **PASS** | `0` console errors, `0` page errors, `0` server stack traces | Switching chats via `+ New Chat` produced an expected `net::ERR_ABORTED` on the previous session's closing `EventSource` SSE stream. |

---

## Captured Issues & Observations

1. **Executive Summary Counts Conflate Collectors with Tier 2 LLM (`app/report_generator.py`):**
   In both `/api/reports/{id}/preview` and the exported DOCX/PDF, the Executive Summary reports:
   `Endpoints Scanned: 4 | Tier 1 (Deterministic): 1 | Tier 2 (LLM / Fallback): 3`
   because `F-02`..`F-04` (`route="scanner_passive"`) are counted alongside the single URL under `Endpoints Scanned` and fall into the non-`tier1_rules` `Tier 2 (LLM / Fallback)` bucket.
2. **PDF Summary Table Column Wrapping (`app/agent_room_server.py` / `fpdf2` export):**
   In `2. Summary Findings Table` of the exported PDF, narrow cell widths split `Misconfiguration` (`Misconfiguratio` / `n`) and `scanner_passive` (`scanner_passiv` / `e`) across lines.
3. **Missing `/health` Route on `agent_room_server.py`:**
   `GET /health` returned `404 Not Found` (unlike `app/main.py`). Adding a lightweight `GET /health` returning `{"status": "ok"}` on `agent_room_server.py` would align both servers.

---

## Server Log Excerpt (`uvicorn`, Zero Stack Traces)

```text
INFO:     Started server process [1632]
INFO:     Waiting for application startup.
INFO:     Application startup complete.
INFO:     Uvicorn running on http://127.0.0.1:8012 (Press CTRL+C to quit)
INFO:     127.0.0.1:56565 - "GET / HTTP/1.1" 200 OK
INFO:     127.0.0.1:56572 - "GET /health HTTP/1.1" 404 Not Found
llama_context: n_ctx_seq (2048) < n_ctx_train (32768) -- the full capacity of the model will not be utilized
INFO:     127.0.0.1:56575 - "POST /api/chat HTTP/1.1" 200 OK
INFO:     127.0.0.1:56579 - "POST /api/sessions HTTP/1.1" 200 OK
INFO:     127.0.0.1:56582 - "POST /api/chat HTTP/1.1" 200 OK
INFO:     127.0.0.1:56585 - "GET /api/reports/audit_AUD-ED0B1CD9_20261219_192834_19b7.docx/preview HTTP/1.1" 200 OK
INFO:     127.0.0.1:56589 - "GET /api/reports/audit_AUD-ED0B1CD9_20261219_192834_19b7.docx HTTP/1.1" 200 OK
INFO:     127.0.0.1:56590 - "GET /api/reports/audit_AUD-ED0B1CD9_20261219_192834_19b7.docx/pdf HTTP/1.1" 200 OK
```
