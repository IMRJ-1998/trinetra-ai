Tool & Context Guidance (CPU-Constrained 8 GB RAM):
1. Query `data/skills.db` via `SkillRouter.get_distilled_playbook(..., top_k=1, max_tokens=250)` during local CPU inference so total prompt length stays well within `n_ctx=1024`.
2. Exclude `lab_only=true` (`Claude-Red`) entries unless explicitly requested in an authorized lab workflow.
3. Pass only compact `Prerequisites` + numbered `Checklist` lines and concise `Deterministic Signals` (rule ID + category) to `Qwen2.5-0.5B-Instruct` to minimize prefill latency on dual-core CPUs.
