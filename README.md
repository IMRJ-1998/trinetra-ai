# TRINETRA.ai (v1.0)

Local, CPU-only Cybersecurity Triage & Multi-Agent Account Takeover (ATO) Detection System.

## Pillars
1. **Unified SQLite FTS5 Skill Router** (`scripts/index_skills.py`, `app/skill_router.py`): Indexes playbooks across 5 community cybersecurity skill repositories into `data/skills.db` and serves distilled checklists (<1,200 tokens) with strict `lab_only` gating for `Claude-Red`.
2. **Read-Only CVE Intelligence Bridge** (`app/cve_client.py`): Connects to `mukul975/cve-mcp-server` (isolated in `mcp_servers/cve-mcp-server/.venv`) with offline fallback for `triage_cve`, `lookup_cve`, `get_epss_score`, and `check_kev`.
3. **Distilled Qwen 0.5B OWASP API Triage** (`app/llm_inference.py`, `app/rules.py`, `notebooks/kaggle_distill_qwen05b.ipynb`): Combines deterministic HTTP rules with `Qwen/Qwen2.5-0.5B-Instruct` (`q4_k_m` GGUF via `llama-cpp-python`) and Kaggle T4 QLoRA distillation.
4. **Tamper-Evident Audit Trail & Multi-Agent ATO Detection** (`app/audit_logger.py`, `ato_agents/`): SHA-256 hash-chained `data/audit_trail.db`, Markdown dossier generation, and 4 specialist ATO agents (`LoginAgent`, `DeviceAgent`, `TransactionAgent`, `SupportAgent`) backed by an optional, circuit-broken `MekoAdapter` with SQLite fallback (`data/ato_memory.db`).

## Quickstart (Windows CPU-only)

```powershell
# 1. Install lightweight CPU dependencies (NO PyTorch / CUDA)
python -m pip install -r requirements.txt
Copy-Item .env.example .env

# 2. Clone the 5 skill repos + isolated cve-mcp-server & build FTS5 index
python scripts/setup_repos.py
python scripts/index_skills.py

# 3. Generate OWASP distillation dataset & run benchmark
python scripts/generate_synthetic_dataset.py
python scripts/evaluate.py

# 4. Generate 2,000-event ATO stream & run Isolated vs Shared evaluation
python scripts/generate_ato_stream.py
python scripts/run_ato_eval.py

# 5. Run tests & start FastAPI server
pytest -q
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Scope Configuration
- `TRINETRA_SCOPE_MODE` (default `dev`): `dev` allows loopback addresses and verified entries in the allowlist; `strict` allows only verified allowlist entries; `off` disables scope enforcement except link-local/metadata/multicast/unspecified addresses which are always blocked.
- `TRINETRA_SCOPE_FILE` (default `scope_allowlist.json`): path to JSON allowlist entries of the form `{"target": "customer.com", "verified": true}` (only entries with `"verified": true` are honored).
