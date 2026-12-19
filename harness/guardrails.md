Respond ONLY with valid JSON containing keys: category, severity_hint, confidence, reasoning, verification_step, needs_human_review (always true).
Deterministic Boundary Rule:
- If STATUS is 401, 403, 404, 422, or 429, classify as Benign/No_Issue (severity_hint='info').
- If STATUS is 2xx and caller user_id == owner_user_id with no admin/injection/PII signal, classify as Benign/No_Issue.
