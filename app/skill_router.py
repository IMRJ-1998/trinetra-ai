"""Unified SQLite FTS5 Skill Router for TRINETRA.ai.

Retrieves matching cybersecurity playbooks across the 5 indexed repositories
and distills them into compact prerequisites + numbered checklist steps (< 1,200 tokens)
suitable for Qwen 0.5B context windows.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from app.config import get_settings

# Compact fallback playbooks when skills_repo/ has not yet been cloned/indexed.
BUILTIN_FALLBACK_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "skill_uid": "builtin::owasp-api1-bola-idor",
        "repo_name": "builtin-fallback",
        "domain": "api-security/owasp",
        "title": "OWASP API1:2023 BOLA / IDOR Triage Checklist",
        "description": "Verify object-level authorization checks on direct object identifier endpoints.",
        "framework_tags": ["OWASP_API", "BOLA", "IDOR"],
        "lab_only": False,
        "file_path": "builtin://owasp-api1-bola-idor",
        "prerequisites": "Authorized API scope; sanitized HTTP request/response showing subject user ID and target object ID.",
        "checklist": (
            "1. Extract authenticated subject identifier from token/session context.\n"
            "2. Identify object/resource identifier in path, query, or JSON body.\n"
            "3. Compare response owner fields against authenticated subject.\n"
            "4. Flag for human review if cross-tenant or cross-user data is returned with 2xx status."
        ),
    },
    {
        "skill_uid": "builtin::owasp-api5-bfla",
        "repo_name": "builtin-fallback",
        "domain": "api-security/owasp",
        "title": "OWASP API5:2023 Broken Function Level Authorization (BFLA)",
        "description": "Check privilege boundaries on administrative or role-restricted endpoints.",
        "framework_tags": ["OWASP_API", "BFLA"],
        "lab_only": False,
        "file_path": "builtin://owasp-api5-bfla",
        "prerequisites": "Non-privileged user context hitting admin/staff/internal route.",
        "checklist": (
            "1. Inspect route path for administrative verbs (/admin, /internal, /roles, /users/export).\n"
            "2. Check caller role/scopes claimed in sanitized token metadata.\n"
            "3. Verify HTTP 403/401 is enforced rather than 200/204 state modification."
        ),
    },
    {
        "skill_uid": "builtin::privacy-dpdp-gdpr-pii",
        "repo_name": "builtin-fallback",
        "domain": "privacy/dpdp-gdpr",
        "title": "DPDP / GDPR Sensitive PII Exposure Audit",
        "description": "Detect excessive personal data exposure (Aadhaar, PAN, SSN, raw tokens) in API responses.",
        "framework_tags": ["DPDP", "GDPR", "OWASP_API"],
        "lab_only": False,
        "file_path": "builtin://privacy-dpdp-gdpr-pii",
        "prerequisites": "Sanitized API response payload and data minimization policy.",
        "checklist": (
            "1. Scan response fields for unmasked national IDs, email, phone, or internal credentials.\n"
            "2. Confirm whether fields exceed stated purpose limitation under DPDP/GDPR.\n"
            "3. Recommend field-level projection/masking and human DPO review."
        ),
    },
]


def _estimate_tokens(text: str) -> int:
    """Fast conservative token estimate (~3.6 chars per token for markdown/JSON)."""
    return max(1, (len(text) + 3) // 4)


def _truncate_to_token_budget(text: str, max_tokens: int = 1200) -> str:
    """Truncate text cleanly at line boundaries within the token budget."""
    max_chars = max_tokens * 3  # conservative 3 chars/token to guarantee < 1,200 tokens
    if len(text) <= max_chars:
        return text
    clipped = text[:max_chars]
    last_nl = clipped.rfind("\n")
    if last_nl > max_chars // 2:
        clipped = clipped[:last_nl]
    return clipped + "\n... [truncated to <1200 tokens]"


def _sanitize_fts_query(query: str) -> str:
    """Convert free-text query into a safe FTS5 OR query."""
    tokens = re.findall(r"[A-Za-z0-9_]{2,}", query)
    if not tokens:
        return ""
    # Deduplicate while preserving order, limit to 10 keywords
    seen: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low not in seen:
            seen.append(low)
        if len(seen) >= 10:
            break
    return " OR ".join(f'"{t}"' for t in seen)


class SkillRouter:
    """Queries the SQLite FTS5 skills database and returns distilled playbooks."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or get_settings().skills_db_path

    def _has_indexed_db(self) -> bool:
        if not self.db_path.exists():
            return False
        try:
            conn = sqlite3.connect(str(self.db_path))
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='skills'"
            ).fetchone()
            conn.close()
            return row is not None
        except sqlite3.Error:
            return False

    def search_skills(
        self,
        query: str,
        repo_filter: str | None = None,
        top_k: int = 5,
        include_lab_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Search indexed skills using SQLite FTS5 BM25 ranking."""
        if not self._has_indexed_db():
            return self._search_builtin(query, repo_filter, top_k, include_lab_only)

        fts_expr = _sanitize_fts_query(query)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            clauses: list[str] = []
            params: list[Any] = []

            if repo_filter:
                clauses.append("LOWER(s.repo_name) LIKE ?")
                params.append(f"%{repo_filter.lower()}%")

            if not include_lab_only:
                clauses.append("s.lab_only = 0")

            where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

            if fts_expr:
                fts_where = (f"{where_sql} AND " if where_sql else "WHERE ") + "skills_fts MATCH ?"
                sql = f"""
                    SELECT s.*, bm25(skills_fts) AS rank
                    FROM skills_fts
                    JOIN skills s ON s.id = skills_fts.rowid
                    {fts_where}
                    ORDER BY rank ASC
                    LIMIT ?
                """
                rows = conn.execute(sql, [*params, fts_expr, top_k]).fetchall()
            else:
                sql = f"SELECT s.*, 0.0 AS rank FROM skills s {where_sql} LIMIT ?"
                rows = conn.execute(sql, [*params, top_k]).fetchall()

            results: list[dict[str, Any]] = []
            for r in rows:
                results.append(
                    {
                        "skill_uid": r["skill_uid"],
                        "repo_name": r["repo_name"],
                        "domain": r["domain"],
                        "title": r["title"],
                        "description": r["description"],
                        "framework_tags": json.loads(r["framework_tags"]),
                        "lab_only": bool(r["lab_only"]),
                        "file_path": r["file_path"],
                        "prerequisites": r["prerequisites"],
                        "checklist": r["checklist"],
                    }
                )
            return results
        finally:
            conn.close()

    def _search_builtin(
        self,
        query: str,
        repo_filter: str | None,
        top_k: int,
        include_lab_only: bool,
    ) -> list[dict[str, Any]]:
        tokens = set(re.findall(r"[a-z0-9_]{2,}", query.lower()))
        scored: list[tuple[int, dict[str, Any]]] = []
        for item in BUILTIN_FALLBACK_PLAYBOOKS:
            if not include_lab_only and item["lab_only"]:
                continue
            if repo_filter and repo_filter.lower() not in item["repo_name"].lower():
                continue
            hay = f"{item['title']} {item['description']} {' '.join(item['framework_tags'])} {item['checklist']}".lower()
            score = sum(1 for t in tokens if t in hay)
            scored.append((score, item))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [dict(item) for _, item in scored[:top_k]]

    def get_distilled_playbook(
        self,
        query: str,
        repo_filter: str | None = None,
        top_k: int = 2,
        include_lab_only: bool = False,
        max_tokens: int = 1200,
    ) -> dict[str, Any]:
        """Return ONLY prerequisites + numbered checklist steps truncated under 1,200 tokens."""
        matches = self.search_skills(
            query=query,
            repo_filter=repo_filter,
            top_k=top_k,
            include_lab_only=include_lab_only,
        )
        sections: list[str] = []
        skill_ids: list[str] = []
        for m in matches:
            skill_ids.append(m["skill_uid"])
            lab_tag = " [LAB_ONLY - READ-ONLY GUIDANCE]" if m.get("lab_only") else ""
            block = (
                f"### {m['title']} ({m['repo_name']}){lab_tag}\n"
                f"Prerequisites: {m['prerequisites']}\n"
                f"Checklist:\n{m['checklist']}"
            )
            sections.append(block)

        combined = "\n\n".join(sections) if sections else "Prerequisites: Authorized review.\nChecklist:\n1. Inspect request/response authorization and input validation."
        distilled_text = _truncate_to_token_budget(combined, max_tokens=max_tokens)
        return {
            "skill_ids": skill_ids,
            "matches": matches,
            "distilled_text": distilled_text,
            "estimated_tokens": _estimate_tokens(distilled_text),
        }


def get_distilled_playbook(
    query: str,
    repo_filter: str | None = None,
    top_k: int = 2,
    include_lab_only: bool = False,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Module-level convenience function matching the TRINETRA.ai spec."""
    router = SkillRouter(db_path=db_path)
    return router.get_distilled_playbook(
        query=query,
        repo_filter=repo_filter,
        top_k=top_k,
        include_lab_only=include_lab_only,
    )
