"""Unified Multi-Repo SQLite FTS5 Skill Indexer.

Recursively scans all 5 cybersecurity skill repositories under `skills_repo/`
for `SKILL.md` (and fallback `.md` playbooks), extracts metadata, framework tags,
`lab_only` safety flags, prerequisites, and numbered checklist steps, and indexes
them into `data/skills.db` (SQLite FTS5 — zero vector DB overhead).

Usage:
    python scripts/index_skills.py [--skills-dir skills_repo] [--db-path data/skills.db]
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SKILLS_DIR = ROOT_DIR / "skills_repo"
DEFAULT_DB_PATH = ROOT_DIR / "data" / "skills.db"

IGNORED_FILENAMES = {
    "readme.md",
    "contributing.md",
    "license.md",
    "changelog.md",
    "code_of_conduct.md",
    "security.md",
}

OFFENSIVE_REPOS = {"claude-red"}
OFFENSIVE_KEYWORDS = (
    "red team",
    "red-team",
    "offensive",
    "exploitation",
    "exploit development",
    "post-exploitation",
    "lateral movement",
    "privilege escalation",
    "c2",
    "payload generation",
    "initial access",
)

FRAMEWORK_PATTERNS: dict[str, re.Pattern[str]] = {
    "MITRE_ATTACK": re.compile(r"\b(MITRE|ATT&CK|T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE),
    "OWASP_API": re.compile(r"\b(OWASP|API[1-9]|API10|BOLA|BFLA|BOPLA|IDOR|SSRF)\b", re.IGNORECASE),
    "NIST": re.compile(r"\b(NIST|CSF|800-\d+)\b", re.IGNORECASE),
    "DPDP": re.compile(r"\b(DPDP|DPDPA|India\s+Data\s+Protection)\b", re.IGNORECASE),
    "GDPR": re.compile(r"\b(GDPR|Article\s+\d+|DPIA|DSAR)\b", re.IGNORECASE),
    "HIPAA": re.compile(r"\b(HIPAA|PHI|ePHI)\b", re.IGNORECASE),
    "CCPA": re.compile(r"\b(CCPA|CPRA)\b", re.IGNORECASE),
    "EU_AI_ACT": re.compile(r"\b(EU\s+AI\s+Act|AI\s+Act)\b", re.IGNORECASE),
    "CVSS_V4": re.compile(r"\b(CVSS\s*v?4(?:\.0)?|CVSS)\b", re.IGNORECASE),
    "SEMGREP_CODEQL": re.compile(r"\b(Semgrep|CodeQL|SAST|Burp\s*Suite)\b", re.IGNORECASE),
    "ISO_27001": re.compile(r"\b(ISO\s*27001|SOC\s*2)\b", re.IGNORECASE),
}


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Extract optional YAML frontmatter and return (metadata, body)."""
    if text.startswith("---"):
        parts = re.split(r"^---\s*$", text, maxsplit=2, flags=re.MULTILINE)
        if len(parts) >= 3:
            raw_yaml = parts[1]
            body = parts[2]
            try:
                loaded = yaml.safe_load(raw_yaml)
                if isinstance(loaded, dict):
                    return loaded, body.strip()
            except yaml.YAMLError:
                pass
    return {}, text.strip()


def extract_title_and_description(meta: dict[str, Any], body: str, fallback_name: str) -> tuple[str, str]:
    """Extract title and concise description from YAML metadata or markdown body."""
    title = str(meta.get("name") or meta.get("title") or "").strip()
    if not title:
        heading_match = re.search(r"^#\s+(.+)$", body, flags=re.MULTILINE)
        title = heading_match.group(1).strip() if heading_match else fallback_name

    desc = str(meta.get("description") or "").strip()
    if not desc:
        paragraphs = [
            p.strip()
            for p in re.split(r"\n\s*\n", body)
            if p.strip() and not p.strip().startswith("#") and not p.strip().startswith("```")
        ]
        desc = paragraphs[0][:400] if paragraphs else title
    return title, desc


def extract_sections(body: str) -> tuple[str, str]:
    """Extract prerequisites and numbered/bulleted checklist steps from markdown."""
    prereq_lines: list[str] = []
    checklist_lines: list[str] = []

    current_section = ""
    in_prereq = False
    in_steps = False

    for raw_line in body.splitlines():
        line = raw_line.strip()
        heading = re.match(r"^#{1,4}\s+(.+)$", line)
        if heading:
            current_section = heading.group(1).lower()
            in_prereq = any(k in current_section for k in ("prereq", "requirement", "scope", "when to use", "input"))
            in_steps = any(
                k in current_section
                for k in ("step", "checklist", "procedure", "workflow", "methodology", "audit", "verification", "check")
            )
            continue

        if not line or line.startswith("```"):
            continue

        is_list_item = bool(re.match(r"^(\d+[\.\)]|[-*+])\s+", line))
        if in_prereq and (is_list_item or len(prereq_lines) < 5):
            prereq_lines.append(line)
        elif in_steps and is_list_item:
            checklist_lines.append(line)
        elif re.match(r"^\d+[\.\)]\s+", line):
            checklist_lines.append(line)

    # Fallback: capture top bullet points if no explicit numbered steps exist
    if not checklist_lines:
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if re.match(r"^([-*+]|\d+[\.\)])\s+", line):
                checklist_lines.append(line)
                if len(checklist_lines) >= 12:
                    break

    prereq_text = "\n".join(prereq_lines[:8]) if prereq_lines else "Ensure authorized scope and sanitized inputs."
    # Normalize numbered steps cleanly
    normalized_steps: list[str] = []
    for idx, item in enumerate(checklist_lines[:15], start=1):
        cleaned = re.sub(r"^(\d+[\.\)]|[-*+])\s+", "", item).strip()
        if cleaned:
            normalized_steps.append(f"{idx}. {cleaned}")

    checklist_text = "\n".join(normalized_steps) if normalized_steps else "1. Review target configuration and document findings for human validation."
    return prereq_text, checklist_text


def detect_framework_tags(text: str, repo_name: str, domain: str) -> list[str]:
    """Detect security, compliance, and auditing framework tags."""
    tags: set[str] = set()
    combined = f"{repo_name} {domain} {text}"
    for tag, pattern in FRAMEWORK_PATTERNS.items():
        if pattern.search(combined):
            tags.add(tag)
    if "privacy" in repo_name.lower():
        tags.add("PRIVACY_COMPLIANCE")
    if "trailofbits" in repo_name.lower():
        tags.add("CODE_AUDIT")
    if "reverse" in repo_name.lower():
        tags.add("REVERSE_ENGINEERING")
    if "claude-red" in repo_name.lower():
        tags.add("OFFENSIVE_PLANNING")
    return sorted(tags)


def is_lab_only(repo_name: str, domain: str, text: str, meta: dict[str, Any]) -> bool:
    """Strictly tag offensive/red-team skills as lab_only=True."""
    if meta.get("lab_only") is True:
        return True
    if repo_name.lower() in OFFENSIVE_REPOS:
        return True
    lowered = f"{domain} {text[:1000]}".lower()
    return any(kw in lowered for kw in OFFENSIVE_KEYWORDS)


def discover_skill_files(skills_root: Path) -> list[Path]:
    """Find SKILL.md files first, plus fallback .md playbooks in directories without SKILL.md."""
    if not skills_root.exists():
        return []

    skill_mds = sorted(skills_root.rglob("SKILL.md"))
    covered_dirs = {p.parent for p in skill_mds}
    discovered: list[Path] = list(skill_mds)

    for md_file in sorted(skills_root.rglob("*.md")):
        if md_file.name.lower() in IGNORED_FILENAMES:
            continue
        if md_file.name == "SKILL.md":
            continue
        if any(part.startswith(".") for part in md_file.parts):
            continue
        # Fallback .md playbook if its directory has no SKILL.md
        if md_file.parent not in covered_dirs:
            discovered.append(md_file)
    return discovered


def init_skills_db(conn: sqlite3.Connection) -> None:
    """Create skills metadata table and FTS5 index."""
    conn.executescript(
        """
        DROP TABLE IF EXISTS skills_fts;
        DROP TABLE IF EXISTS skills;

        CREATE TABLE skills (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            skill_uid TEXT UNIQUE NOT NULL,
            repo_name TEXT NOT NULL,
            domain TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            framework_tags TEXT NOT NULL,
            lab_only INTEGER NOT NULL DEFAULT 0,
            file_path TEXT NOT NULL,
            prerequisites TEXT NOT NULL,
            checklist TEXT NOT NULL,
            raw_char_len INTEGER NOT NULL DEFAULT 0
        );

        CREATE VIRTUAL TABLE skills_fts USING fts5(
            title,
            description,
            domain,
            framework_tags,
            prerequisites,
            checklist,
            content='skills',
            content_rowid='id',
            tokenize='porter unicode61'
        );
        """
    )


def index_skills_directory(skills_dir: Path = DEFAULT_SKILLS_DIR, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Scan skills_dir and rebuild the SQLite FTS5 index at db_path."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    files = discover_skill_files(skills_dir)

    conn = sqlite3.connect(str(db_path))
    try:
        init_skills_db(conn)
        repo_counts: dict[str, int] = {}
        lab_only_count = 0
        indexed_count = 0
        skipped_files: list[dict[str, str]] = []

        for md_path in files:
            try:
                raw_text = md_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                skipped_files.append({"path": str(md_path), "error": str(exc)})
                continue

            try:
                rel = md_path.relative_to(skills_dir)
            except ValueError:
                rel = md_path

            parts = rel.parts
            repo_name = parts[0] if len(parts) > 1 else "local"
            domain = "/".join(parts[1:-1]) if len(parts) > 2 else (parts[1] if len(parts) > 2 else "general")
            if md_path.name == "SKILL.md" and len(parts) >= 3:
                domain = "/".join(parts[1:-1])
            elif not domain:
                domain = "general"

            meta, body = parse_frontmatter(raw_text)
            fallback_name = md_path.parent.name if md_path.name == "SKILL.md" else md_path.stem
            title, desc = extract_title_and_description(meta, body, fallback_name)
            prereqs, checklist = extract_sections(body)
            tags = detect_framework_tags(raw_text, repo_name, domain)
            lab_flag = is_lab_only(repo_name, domain, raw_text, meta)
            if lab_flag:
                lab_only_count += 1

            skill_uid = f"{repo_name}::{rel.as_posix()}"
            cur = conn.execute(
                """
                INSERT INTO skills (
                    skill_uid, repo_name, domain, title, description,
                    framework_tags, lab_only, file_path, prerequisites, checklist, raw_char_len
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    skill_uid,
                    repo_name,
                    domain,
                    title,
                    desc,
                    json.dumps(tags),
                    1 if lab_flag else 0,
                    str(md_path),
                    prereqs,
                    checklist,
                    len(raw_text),
                ),
            )
            rowid = cur.lastrowid
            conn.execute(
                """
                INSERT INTO skills_fts (rowid, title, description, domain, framework_tags, prerequisites, checklist)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rowid, title, desc, domain, " ".join(tags), prereqs, checklist),
            )
            repo_counts[repo_name] = repo_counts.get(repo_name, 0) + 1
            indexed_count += 1

        conn.commit()
        return {
            "total_indexed": indexed_count,
            "skipped_count": len(skipped_files),
            "skipped_files": skipped_files,
            "lab_only_count": lab_only_count,
            "repo_counts": repo_counts,
            "db_path": str(db_path),
        }
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Index cybersecurity skill playbooks into SQLite FTS5.")
    parser.add_argument("--skills-dir", type=Path, default=DEFAULT_SKILLS_DIR, help="Path to cloned skills_repo/")
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help="Output SQLite FTS5 DB path")
    args = parser.parse_args()

    stats = index_skills_directory(args.skills_dir, args.db_path)
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
