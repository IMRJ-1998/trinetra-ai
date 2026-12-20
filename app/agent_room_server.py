"""Chat-Driven TRINETRA.ai Agent Room Server (FastAPI + SSE + DOCX Reader + Feedback Loop).

Approved sequential agents (concurrency=1, single resident CPU GGUF):
1. Sentinel   (Tier 1 rules, headers, fast-path screening)
2. Archivist  (Playbook retrieval, context filtering, learned feedback injection)
3. Triage     (Severity, category, confidence)
4. Adversary  (Attack paths, preconditions, impact)
5. Remediator (Patches, hardening steps, verification)
6. Auditor    (Final .docx report assembly)

Usage:
    uvicorn app.agent_room_server:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import asyncio
import ctypes
import html as html_lib
import ipaddress
import json
import os
import platform
import re
import sys
import threading
import time
import uuid
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from docx import Document
from docx.oxml.ns import qn
from docx.table import Table
from docx.text.paragraph import Paragraph
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from app import aggregate, coverage, scope, untrusted
from app.audit_log import bind as audit_bind, get_log as get_audit_log
from app.chat_router import route_chat
from app.config import ROOT_DIR
from app.format_grammars import detect_bullet_count, grammar_text_for_message
from app.llm_inference import LocalTriageLLM
from app.report_generator import (
    _pdf_safe_text,
    generate_audit_docx,
    redact_untrusted_text,
    render_pdf_from_blocks,
    split_colon_label,
    truncate_text_boundary,
)
from app.rules import (
    cap_uncorroborated_severity,
    evaluate_tier1_gate,
    has_object_identifier,
    run_deterministic_checks,
)
from app.scanners.external_cli import is_active_scanner_enabled
from app.scanners import (
    CookieCorsScanner,
    ExternalCliAdapter,
    Finding,
    HttpPassiveScanner,
    ScanProfile,
    ScannerPlugin,
    TlsCheckScanner,
    collect_injection_findings,
    extract_captured_evidence,
    fetch_target_readonly,
)
from app.skill_router import get_distilled_playbook

try:
    from llama_cpp import LlamaGrammar  # type: ignore
except ImportError:  # pragma: no cover
    LlamaGrammar = None  # type: ignore

_GCACHE: dict[str, Any] = {}


def _grammar(text: str) -> Any:
    if LlamaGrammar is None:
        return None
    g = _GCACHE.get(text)
    if g is None:
        g = _GCACHE[text] = LlamaGrammar.from_string(text)
    return g

UI_HTML_PATH = ROOT_DIR / "ui" / "agent_room.html"
REPORTS_DIR = ROOT_DIR / "reports"
MEMORY_DIR = ROOT_DIR / "memory"
FEEDBACK_PATH = MEMORY_DIR / "agent_feedback.json"
LESSONS_PATH = MEMORY_DIR / "lessons.json"

AGENT_IDS = (
    "sentinel",
    "archivist",
    "triage",
    "adversary",
    "remediator",
    "auditor",
)

AGENT_LABELS: dict[str, str] = {
    "sentinel": "Sentinel",
    "archivist": "Archivist",
    "triage": "Triage",
    "adversary": "Adversary",
    "remediator": "Remediator",
    "auditor": "Auditor",
}

DEFAULT_AMBIGUOUS_SNIPPET = (
    "METHOD: GET\n"
    "PATH: /api/v1/records/7712/export\n"
    "AUTH: Bearer [REDACTED] (user_id=user_1042, role=customer)\n"
    "STATUS: 200 OK\n"
    "RESPONSE_HEADERS: content-type: application/json\n"
    'RESPONSE_SUMMARY: {"record_id": 7712, "account_ref": "acct_8810", "download_ready": true}'
)

URL_RE = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)
BARE_LINK_RE = re.compile(
    r"\b(?:(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>'\"]*)?"
    r"|localhost(?::\d{1,5})?(?:/[^\s<>'\"]*)?"
    r"|(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d{1,5})?(?:/[^\s<>'\"]*)?)\b",
    re.IGNORECASE,
)
_NON_LINK_SUFFIXES = (
    ".json",
    ".jsonl",
    ".md",
    ".py",
    ".html",
    ".htm",
    ".docx",
    ".gguf",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".txt",
    ".csv",
    ".tsv",
    ".yaml",
    ".yml",
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".php",
    ".env",
)

CHAT_SYSTEM_PROMPT = (
    "You are TRINETRA.ai, a friendly, clear, and concise conversational assistant running locally offline on CPU. "
    "You do not have live internet, real-time news, or live weather access—if asked for live external data, "
    "state honestly that you run offline instead of guessing. "
    "Only report vulnerability audit findings when the user provides a URL or host link to inspect."
)

NEGATED_ROLE_GRANT_RE = re.compile(
    r"\b(?:do\s+not|don't|never|avoid|disallow|deny|block|without|remove|revoke)\b[^.]{0,25}\b(?:grant|assign|give|add|allow|use|set)\b",
    re.IGNORECASE,
)
UNSAFE_ROLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Recommends granting privileged admin/owner/root role",
        re.compile(
            r"\b(?:grant|assign|give|add|elevate|promote|set|make|allow)\b[^.]{0,45}\b(?:admin|administrator|administrators|superuser|owner|root)\b(?:\s+role|\s+privileges?|\s+access|\s+group)?",
            re.IGNORECASE,
        ),
    ),
    (
        "Recommends granting wildcard or all-roles access",
        re.compile(
            r"\b(?:grant|assign|give|add|allow|use|set)\b[^.]{0,45}(?:\*\s*(?:role|permission|permissions|access)?|\bwildcard\b|\ball\s+roles\b|\bany\s+role\b|role\s*[:=]\s*['\"]?\*['\"]?)",
            re.IGNORECASE,
        ),
    ),
    (
        "Hardcodes privileged or wildcard role assignment",
        re.compile(
            r"\brole\s*[:=]\s*['\"]?(?:admin|administrator|owner|\*)['\"]?",
            re.IGNORECASE,
        ),
    ),
)


def extract_target_link(message: str) -> str | None:
    """Extract an HTTP(S) URL or explicit host/path target from user chat text."""
    msg = message.strip()
    if not msg:
        return None
    m = URL_RE.search(msg)
    if m:
        return m.group(0).rstrip(".,);:\"'")

    for cand_match in BARE_LINK_RE.finditer(msg):
        cand = cand_match.group(0).rstrip(".,);:\"'")
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}", cand):
            continue
        host_port, _, path_part = cand.partition("/")
        has_path = "/" in cand
        has_port = ":" in host_port
        host_only = host_port.split(":", 1)[0].lower()
        if not has_path and not has_port:
            if host_only == "trinetra.ai" or host_only.endswith(_NON_LINK_SUFFIXES):
                continue
        return f"http://{cand}"
    return None


def classify_chat_intent(message: str) -> Literal["audit", "chat"]:
    """Strict link-gated classifier: 'audit' only when a URL or host link is present."""
    return "audit" if extract_target_link(message) is not None else "chat"


def validate_remediation_safety(rem_parsed: dict[str, Any]) -> tuple[dict[str, Any], bool, list[str]]:
    """Reject or flag remediations that suggest granting admin, owner, or wildcard roles as a fix."""
    safe_replacement = (
        "Enforce least-privilege server-side ownership checks; never grant admin, owner, or wildcard roles as a fix."
    )
    reasons: list[str] = []

    def _is_unsafe(text: str) -> list[str]:
        hits: list[str] = []
        if NEGATED_ROLE_GRANT_RE.search(text):
            return hits
        for label, pat in UNSAFE_ROLE_PATTERNS:
            if pat.search(text):
                hits.append(label)
        return hits

    cleaned = dict(rem_parsed)
    cleaned_steps: list[str] = []
    for step in list(cleaned.get("fix_steps") or []):
        step_str = str(step)
        step_hits = _is_unsafe(step_str)
        if step_hits:
            reasons.extend(step_hits)
            cleaned_steps.append(safe_replacement)
        else:
            cleaned_steps.append(step_str)
    if cleaned_steps:
        cleaned["fix_steps"] = cleaned_steps

    rec = str(cleaned.get("hardened_recommendation") or "")
    rec_hits = _is_unsafe(rec)
    if rec_hits:
        reasons.extend(rec_hits)
        cleaned["hardened_recommendation"] = safe_replacement

    ver = str(cleaned.get("verification_check") or "")
    ver_hits = _is_unsafe(ver)
    if ver_hits:
        reasons.extend(ver_hits)
        cleaned["verification_check"] = "Verify unprivileged callers receive 403/404 when accessing foreign or admin resources."

    dedup_reasons = list(dict.fromkeys(reasons))
    if dedup_reasons:
        cleaned["safety_guard_flagged"] = True
        cleaned["safety_guard_reasons"] = dedup_reasons
        return cleaned, True, dedup_reasons
    return cleaned, False, []

def build_triage_schema(has_object_id: bool = True) -> dict[str, Any]:
    """Build strict JSON schema for Tier 2 triage, pruning BOLA/IDOR when no object ID exists."""
    categories = [
        "BOLA/IDOR",
        "BFLA",
        "BOPLA/Mass_Assignment",
        "Broken_Auth",
        "Injection_Candidate",
        "Misconfiguration",
        "Benign/No_Issue",
    ]
    if not has_object_id:
        categories = [c for c in categories if c != "BOLA/IDOR"]
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["category", "severity", "confidence", "suspected_vulnerability", "reasoning"],
        "properties": {
            "category": {"type": "string", "enum": categories},
            "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
            "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
            "suspected_vulnerability": {"type": "string"},
            "reasoning": {"type": "string"},
        },
    }


TRIAGE_SCHEMA: dict[str, Any] = build_triage_schema(True)

ADVERSARY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["attack_vector", "preconditions", "impact"],
    "properties": {
        "attack_vector": {"type": "string"},
        "preconditions": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
        "impact": {"type": "string"},
    },
}

REMEDIATOR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["fix_steps", "hardened_recommendation", "verification_check"],
    "properties": {
        "fix_steps": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
        "hardened_recommendation": {"type": "string"},
        "verification_check": {"type": "string"},
    },
}

SESSIONS: dict[str, dict[str, Any]] = {}
SESSIONS_LOCK = threading.Lock()
EPHEMERAL_REPORT_PATHS: set[Path] = set()


def cleanup_ephemeral_sessions() -> int:
    """Clear all in-memory sessions and delete ephemeral session .docx files."""
    removed_files = 0
    with SESSIONS_LOCK:
        paths_to_remove = set(EPHEMERAL_REPORT_PATHS)
        for sess in SESSIONS.values():
            sess["cancel_event"].set()
            rp = sess.get("report_path")
            if rp:
                paths_to_remove.add(Path(rp))
            for ap in sess.get("artifact_paths", []):
                paths_to_remove.add(Path(ap))
        SESSIONS.clear()
        EPHEMERAL_REPORT_PATHS.clear()
    for p in paths_to_remove:
        try:
            if p.exists() and p.is_file():
                p.unlink()
                removed_files += 1
        except OSError:
            pass
    return removed_files


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        yield
    finally:
        cleanup_ephemeral_sessions()


app = FastAPI(title="TRINETRA.ai Agent Room", version="1.2.0", lifespan=lifespan)


class ChatRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    message: str = Field(..., min_length=1)
    deep_think: bool = Field(default=False)
    probe: bool = Field(default=True)
    scan_profile: ScanProfile = Field(default="passive")


class StopRequest(BaseModel):
    session_id: str | None = Field(default=None)


def get_local_hostname() -> str:
    """Return local machine hostname cleanly."""
    return platform.node() or "local-host"


def _short_tz_abbr(tz_name: str) -> str:
    clean = (tz_name or "").strip()
    if not clean:
        return "UTC"
    if len(clean) <= 5 and " " not in clean:
        return clean
    initials = "".join(word[0] for word in clean.split() if word and word[0].isupper())
    return initials or clean[:5]


def get_local_timezone_label() -> str:
    """Return short local system timezone abbreviation as fallback."""
    return _short_tz_abbr(datetime.now().astimezone().tzname() or "UTC")


def get_formatted_server_time() -> str:
    """Return formatted local time with short timezone (e.g., '11:51 PM IST')."""
    now_local = datetime.now().astimezone()
    tz_short = _short_tz_abbr(now_local.tzname() or "UTC")
    time_part = now_local.strftime("%I:%M %p").lstrip("0")
    return f"{time_part} {tz_short}".strip()


def resolve_approximate_location(
    client_ip: str | None = None,
    enabled: bool | None = None,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Opt-in helper resolving approximate city/region from IP; off by default."""
    is_enabled = (
        os.getenv("IP_GEO_ENABLED", "false").strip().lower() in ("1", "true", "yes")
        if enabled is None
        else enabled
    )
    if not is_enabled:
        return {
            "available": False,
            "approximate": True,
            "location": None,
            "note": "Approximate location unavailable (IP geolocation is disabled by default; set IP_GEO_ENABLED=true to opt in).",
        }

    target_ip = (client_ip or "").strip()
    is_private = True
    if target_ip:
        try:
            ip_obj = ipaddress.ip_address(target_ip)
            is_private = ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
        except ValueError:
            is_private = True

    endpoint = "https://ipapi.co/json/" if is_private else f"https://ipapi.co/{target_ip}/json/"
    try:
        with httpx.Client(timeout=timeout_s, follow_redirects=False) as client:
            resp = client.get(endpoint, headers={"User-Agent": "TRINETRA-AgentRoom/1.2"})
        if resp.status_code != 200:
            raise httpx.HTTPError(f"HTTP {resp.status_code}")
        data = resp.json()
        city = str(data.get("city") or "").strip()
        region = str(data.get("region") or "").strip()
        country = str(data.get("country_name") or data.get("country") or "").strip()
        parts = [p for p in (city, region, country) if p]
        if not parts:
            return {
                "available": False,
                "approximate": True,
                "location": None,
                "note": "Approximate location unavailable (VPN/NAT or incomplete IP metadata).",
            }
        loc = ", ".join(parts)
        return {
            "available": True,
            "approximate": True,
            "location": loc,
            "note": f"Approximate location (IP-derived, may reflect ISP/VPN): {loc}",
        }
    except (httpx.HTTPError, ValueError, OSError):
        return {
            "available": False,
            "approximate": True,
            "location": None,
            "note": "Approximate location unavailable (offline or behind VPN/NAT).",
        }


class SessionCreateRequest(BaseModel):
    title: str | None = Field(default=None)
    timezone: str | None = Field(default=None)


class FeedbackRequest(BaseModel):
    note: str = Field(..., min_length=2)
    target: str = Field(default="*")
    agent: str = Field(default="sentinel")
    override_category: str | None = Field(default=None)
    preferred_severity: str | None = Field(default=None)


class LessonCreateRequest(BaseModel):
    note: str = Field(..., min_length=2)
    target: str = Field(default="*")
    agent: str = Field(default="archivist")
    override_category: str | None = Field(default=None)
    preferred_severity: str | None = Field(default=None)
    enabled: bool = Field(default=True)


class LessonToggleRequest(BaseModel):
    enabled: bool


def get_peak_ram_mib() -> float | None:
    """Return peak process Working Set RAM in MiB on Windows."""
    if sys.platform != "win32":
        return None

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

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    pmc = PROCESS_MEMORY_COUNTERS()
    pmc.cb = ctypes.sizeof(pmc)
    hproc = kernel32.GetCurrentProcess()
    if psapi.GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb):
        return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
    return None


def load_feedback_entries(path: Path | None = None) -> list[dict[str, Any]]:
    fpath = path or FEEDBACK_PATH
    if not fpath.exists():
        return []
    try:
        data = json.loads(fpath.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_feedback_entry(entry: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    fpath = path or FEEDBACK_PATH
    fpath.parent.mkdir(parents=True, exist_ok=True)
    items = load_feedback_entries(fpath)
    record = {
        "id": f"fb-{uuid.uuid4().hex[:8]}",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "target": str(entry.get("target") or "*").strip(),
        "agent": str(entry.get("agent") or "sentinel").strip().lower(),
        "note": str(entry.get("note") or "").strip(),
        "override_category": entry.get("override_category"),
        "preferred_severity": entry.get("preferred_severity"),
    }
    items.append(record)
    fpath.write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return record


def load_lessons_entries(path: Path | None = None) -> list[dict[str, Any]]:
    fpath = path or LESSONS_PATH
    if not fpath.exists():
        return []
    try:
        data = json.loads(fpath.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_lessons_entries(items: list[dict[str, Any]], path: Path | None = None) -> None:
    fpath = path or LESSONS_PATH
    fpath.parent.mkdir(parents=True, exist_ok=True)
    fpath.write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def add_lesson_entry(entry: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    fpath = path or LESSONS_PATH
    items = load_lessons_entries(fpath)
    record = {
        "id": f"les-{uuid.uuid4().hex[:8]}",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "target": str(entry.get("target") or "*").strip(),
        "agent": str(entry.get("agent") or "archivist").strip().lower(),
        "note": str(entry.get("note") or "").strip(),
        "override_category": entry.get("override_category"),
        "preferred_severity": entry.get("preferred_severity"),
        "enabled": bool(entry.get("enabled", True)),
    }
    items.append(record)
    save_lessons_entries(items, fpath)
    return record


def find_matching_feedback(context_text: str, path: Path | None = None) -> list[dict[str, Any]]:
    """Find active stored feedback & enabled lessons matching target URL, path, or keywords."""
    entries = load_feedback_entries(path) + [
        l for l in load_lessons_entries() if l.get("enabled", True)
    ]
    low_ctx = context_text.lower()
    matched: list[dict[str, Any]] = []
    for item in entries:
        tgt = str(item.get("target") or "*").strip().lower()
        note = str(item.get("note") or "").lower()
        if tgt in ("*", "all", "global", ""):
            matched.append(item)
            continue
        if tgt in low_ctx:
            matched.append(item)
            continue
        # Match tokens of length >= 4 from target/note
        tokens = [t for t in re.findall(r"[a-z0-9_./-]{4,}", tgt) if t not in ("http", "https")]
        if any(t in low_ctx for t in tokens):
            matched.append(item)
            continue
        note_tokens = [t for t in re.findall(r"[a-z0-9_./-]{5,}", note)]
        if any(t in low_ctx for t in note_tokens[:3]):
            matched.append(item)
    return matched


def summarize_docx_report(docx_path: Path) -> dict[str, Any]:
    """Extract compact metadata + summary findings preview from a generated .docx."""
    stat = docx_path.stat()
    preview_lines: list[str] = []
    table_rows: list[list[str]] = []
    try:
        doc = Document(str(docx_path))
        for p in doc.paragraphs:
            txt = p.text.strip()
            if txt and ("Endpoints Scanned:" in txt or txt.startswith("F-") or txt.startswith("No actionable")):
                preview_lines.append(txt)
            if len(preview_lines) >= 6:
                break
        # Summary Findings Table is usually table index 2 (after metadata and severity tables)
        if len(doc.tables) >= 3:
            sum_tbl = doc.tables[2]
            for r in sum_tbl.rows[:8]:
                table_rows.append([c.text.strip() for c in r.cells])
    except Exception as exc:
        preview_lines.append(f"Preview unavailable: {exc}")

    return {
        "filename": docx_path.name,
        "size_bytes": stat.st_size,
        "modified_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "preview_lines": preview_lines,
        "summary_table": table_rows,
    }


class AgentRoomBroker:
    """Thread-safe SSE broadcaster scoped per ephemeral session, plus single-GGUF coordinator."""

    def __init__(self) -> None:
        self.subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]], str]] = set()
        self.sub_lock = threading.Lock()
        self.run_lock = threading.Lock()
        self.llm_lock = threading.Lock()
        self._resident_llm: LocalTriageLLM | None = None

    @staticmethod
    def _make_event(
        agent_id: str,
        status: str,
        message: str,
        elapsed_ms: float | None,
        json_valid: bool | None,
        payload: dict[str, Any] | None,
        session_id: str = "",
        audit_id: str = "",
    ) -> dict[str, Any]:
        return {
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S.%f")[:-3],
            "session_id": session_id,
            "audit_id": audit_id,
            "agent_id": agent_id,
            "agent_name": AGENT_LABELS.get(agent_id, agent_id),
            "status": status,
            "message": message,
            "elapsed_ms": elapsed_ms,
            "ram_mib": get_peak_ram_mib(),
            "json_valid": json_valid,
            "payload": payload,
        }

    def emit(
        self,
        session_id: str,
        agent_id: str,
        status: str,
        message: str,
        elapsed_ms: float | None = None,
        json_valid: bool | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        with SESSIONS_LOCK:
            sess = SESSIONS.get(session_id)
            if sess is None:
                return None
            ev = self._make_event(
                agent_id,
                status,
                message,
                elapsed_ms,
                json_valid,
                payload,
                session_id=session_id,
                audit_id=sess["audit_id"],
            )
            sess["states"][agent_id] = ev
            sess["events"].append(ev)
            if len(sess["events"]) > 120:
                sess["events"] = sess["events"][-120:]
            if payload is not None:
                sess["raw_json"][agent_id] = payload

        with self.sub_lock:
            subs = [s for s in self.subscribers if s[2] == session_id]
        for loop, q, _ in subs:
            try:
                loop.call_soon_threadsafe(q.put_nowait, ev)
            except RuntimeError:
                pass
        return ev

    def reset_all_sleeping(self, session_id: str) -> None:
        with SESSIONS_LOCK:
            sess = SESSIONS.get(session_id)
            if sess is None:
                return
            sess["events"].clear()
            sess["raw_json"] = {aid: None for aid in AGENT_IDS}
            sess["findings"] = []
            sess["verdict"] = None
        for aid in AGENT_IDS:
            self.emit(session_id, aid, "sleeping", "Waiting for baton...", 0.0, None, None)

    def get_resident_llm(self) -> LocalTriageLLM:
        with self.llm_lock:
            if self._resident_llm is None:
                self._resident_llm = LocalTriageLLM(ctx_size=2048, allow_mock_fallback=True)
            return self._resident_llm


broker = AgentRoomBroker()


def create_ephemeral_session(title: str | None = None, timezone_label: str | None = None) -> dict[str, Any]:
    """Create a fresh isolated in-memory chat session with local timezone metadata."""
    session_id = str(uuid.uuid4())
    audit_id = f"AUD-{uuid.uuid4().hex[:8].upper()}"
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    tz_val = (timezone_label or get_local_timezone_label()).strip()[:64] or "UTC"
    sess: dict[str, Any] = {
        "session_id": session_id,
        "audit_id": audit_id,
        "title": (title or "New Chat").strip()[:60],
        "timezone": tz_val,
        "created_at": now_str,
        "messages": [],
        "events": [],
        "raw_json": {aid: None for aid in AGENT_IDS},
        "states": {
            aid: AgentRoomBroker._make_event(
                aid,
                "sleeping",
                "Idle at desk...",
                0.0,
                None,
                None,
                session_id=session_id,
                audit_id=audit_id,
            )
            for aid in AGENT_IDS
        },
        "findings": [],
        "verdict": None,
        "report_path": None,
        "report_filename": None,
        "artifact_paths": [],
        "last_target_url": None,
        "last_http_summary": None,
        "running": False,
        "cancel_event": threading.Event(),
    }
    with SESSIONS_LOCK:
        SESSIONS[session_id] = sess
    return sess


def get_session_or_404(session_id: str) -> dict[str, Any]:
    with SESSIONS_LOCK:
        sess = SESSIONS.get(session_id)
        if sess is None:
            raise HTTPException(status_code=404, detail=f"Session {session_id!r} not found.")
        return sess


def append_session_message(session_id: str, msg_obj: dict[str, Any]) -> None:
    with SESSIONS_LOCK:
        sess = SESSIONS.get(session_id)
        if sess is None:
            return
        sess["messages"].append(msg_obj)


def update_session_message(session_id: str, msg_id: str | None, **updates: Any) -> None:
    if not msg_id:
        return
    with SESSIONS_LOCK:
        sess = SESSIONS.get(session_id)
        if sess is None:
            return
        for item in reversed(sess["messages"]):
            if item.get("id") == msg_id:
                item.update(updates)
                break


def _run_schema_step(
    llm: LocalTriageLLM,
    system_prompt: str,
    user_prompt: str,
    json_schema: dict[str, Any],
    fallback_payload: dict[str, Any],
) -> tuple[dict[str, Any], bool, float, str]:
    """Execute one strict JSON-schema inference step on the single resident GGUF."""
    t0 = time.perf_counter()
    if llm._ensure_loaded():
        output = llm._llm.create_chat_completion(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object", "schema": json_schema},
            max_tokens=160,
            temperature=0.0,
        )
        raw = output["choices"][0]["message"]["content"].strip()
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        required = tuple(json_schema.get("required", ()))
        allowed = set(json_schema.get("properties", {}).keys())
        try:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict) or not all(k in parsed for k in required):
                raise ValueError("Missing required schema keys")
            if json_schema.get("additionalProperties") is False and any(k not in allowed for k in parsed):
                raise ValueError("Unexpected extra keys")
            return parsed, True, elapsed_ms, raw
        except Exception:
            return dict(fallback_payload), False, elapsed_ms, raw

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return dict(fallback_payload), True, elapsed_ms, json.dumps(fallback_payload)


_fetch_target_readonly = fetch_target_readonly

DEFAULT_SCANNER_PLUGINS: tuple[ScannerPlugin, ...] = (
    HttpPassiveScanner(),
    TlsCheckScanner(),
    CookieCorsScanner(),
    ExternalCliAdapter(),
)


def _build_untrusted_prompt_snapshot(
    http_summary: str,
    probe_res: dict[str, Any] | None = None,
) -> str:
    """Wrap untrusted headers, banners, titles, and body snippets before sending to any LLM."""
    if probe_res is not None:
        san_headers = {
            k: redact_untrusted_text(v)
            for k, v in untrusted.sanitize_headers(probe_res.get("headers") or {}).items()
        }
        ev = probe_res.get("evidence") if isinstance(probe_res.get("evidence"), dict) else {}
        parsed_u = urlparse(str(probe_res.get("url") or ""))
        path_part = parsed_u.path or "/"
        if parsed_u.query:
            path_part = f"{path_part}?{redact_untrusted_text(parsed_u.query)}"
        parts = [
            "METHOD: GET",
            f"PATH: {redact_untrusted_text(untrusted.clean_remote_text(path_part, 160))}",
            f"STATUS: {probe_res.get('status_code', 200)}",
            "HEADERS: " + untrusted.wrap_untrusted("headers", json.dumps(san_headers, ensure_ascii=False), 400),
        ]
        if ev.get("title"):
            parts.append("TITLE: " + untrusted.wrap_untrusted("title", redact_untrusted_text(ev["title"]), 140))
        snippet = redact_untrusted_text(ev.get("snippet") or probe_res.get("body_preview") or "")
        if snippet:
            parts.append("BODY: " + untrusted.wrap_untrusted("body", snippet, 240))
        return "\n".join(parts)
    return untrusted.wrap_untrusted("target_snapshot", redact_untrusted_text(http_summary), 700)


def run_scanner_plugins(
    target_url: str,
    scan_profile: ScanProfile = "passive",
    context: dict[str, Any] | None = None,
    plugins: tuple[ScannerPlugin, ...] | list[ScannerPlugin] | None = None,
    include_http_passive: bool = True,
) -> list[Finding]:
    """Run passive collectors (and opt-in active plugins only when enabled) into normalized Findings."""
    active_enabled = os.getenv("TRINETRA_ENABLE_ACTIVE_SCANNERS", "0").strip() == "1"
    ctx = context if context is not None else {}
    selected = list(plugins or DEFAULT_SCANNER_PLUGINS)
    collected: list[Finding] = []
    for plugin in selected:
        if not include_http_passive and getattr(plugin, "name", "") == "http_passive":
            continue
        if plugin.profile == "active":
            if scan_profile != "active" or not active_enabled:
                continue
        collected.extend(plugin.collect(target_url, context=ctx))
    collected.extend(collect_injection_findings(ctx.get("probe_res"), target_url))
    return collected


def _demo_worker(session_id: str, assistant_msg_id: str | None = None) -> None:
    """Fast ~8s simulated sequential baton replay scoped to one session."""
    try:
        with SESSIONS_LOCK:
            sess = SESSIONS.get(session_id)
            if sess is None:
                return
            sess["cancel_event"].clear()
            sess["running"] = True
        broker.reset_all_sleeping(session_id)
        time.sleep(0.35)
        steps = [
            (
                "sentinel",
                0.9,
                "Inspecting HTTP status, headers & deterministic OWASP rules...",
                "Escalating ambiguous 200 OK cross-account response to Tier 2",
                1.14,
                True,
                {"route": "tier2_llm", "rule_hits": [], "reason": "Ambiguous 2xx response without owner_user_id match"},
            ),
            (
                "archivist",
                1.1,
                "Filtering 7,173 FTS5 playbooks & learned user feedback...",
                "Selected 1 English OWASP API1 BOLA playbook",
                14.8,
                True,
                {"skill_ids": ["anthropic::api1-bola-ownership"], "learned_feedback_count": 0, "tokens": 182},
            ),
            (
                "triage",
                2.0,
                "Running Qwen2.5-0.5B GGUF with strict TRIAGE_SCHEMA...",
                "Classified BOLA/IDOR (severity=high, confidence=high)",
                22030.0,
                True,
                {
                    "category": "BOLA/IDOR",
                    "severity": "high",
                    "confidence": "high",
                    "suspected_vulnerability": "No owner check on /api/v1/records/7712/export",
                    "reasoning": "Caller user_1042 accessed export belonging to acct_8810.",
                },
            ),
            (
                "adversary",
                1.5,
                "Modeling conceptual attack vector & preconditions...",
                "Mapped cross-account record ID enumeration vector",
                29030.0,
                True,
                {
                    "attack_vector": "Authenticated caller increments record_id to export foreign records.",
                    "preconditions": ["Valid customer session", "Missing owner_user_id filter"],
                    "impact": "Cross-tenant data exposure.",
                },
            ),
            (
                "remediator",
                1.5,
                "Synthesizing hardened SQL filter & verification test...",
                "Generated owner-scoped query fix + 403 verification check",
                22910.0,
                True,
                {
                    "fix_steps": ["Scope query to current_user.account_id", "Return 403/404 on mismatch"],
                    "hardened_recommendation": "Record.account_ref == current_user.account_ref",
                    "verification_check": "Verify user_1042 gets 403/404 for acct_8810.",
                },
            ),
            (
                "auditor",
                0.8,
                "Assembling simulated audit summary...",
                "Demo dossier assembled (simulated replay)",
                34.2,
                True,
                {
                    "report_filename": None,
                    "mode": "simulated_replay",
                    "summary": "**BOLA/IDOR** · Severity: `high` · Route: `tier2_llm` (simulated)\n**Reasoning:** Caller user_1042 accessed export belonging to acct_8810.",
                },
            ),
        ]
        for idx, (agent_id, wait_s, working_msg, done_msg, elapsed_ms, jvalid, payload) in enumerate(steps):
            if _abort_if_cancelled(session_id, AGENT_IDS[idx:-1], assistant_msg_id):
                return
            broker.emit(session_id, agent_id, "working", working_msg, None, None, None)
            time.sleep(wait_s)
            broker.emit(session_id, agent_id, "done", done_msg, elapsed_ms, jvalid, payload)
        update_session_message(
            session_id,
            assistant_msg_id,
            status="done",
            text=steps[-1][6]["summary"],
            report_filename=None,
        )
    finally:
        with SESSIONS_LOCK:
            if session_id in SESSIONS:
                SESSIONS[session_id]["running"] = False
        broker.run_lock.release()


def _emit_docx_report(
    session_id: str,
    target_label: str,
    findings: list[Finding | dict[str, Any]],
    assistant_msg_id: str | None = None,
    scan_profile: ScanProfile = "passive",
    authorization: str = "",
    target_url: str | None = None,
) -> None:
    with SESSIONS_LOCK:
        sess = SESSIONS.get(session_id)
        if sess is None:
            return
        audit_id = sess["audit_id"]
    broker.emit(session_id, "auditor", "working", "Assembling final Word (.docx) audit report...", None, None, None)
    t_rep = time.perf_counter()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = REPORTS_DIR / f"audit_{audit_id}_{stamp}_{uuid.uuid4().hex[:4]}.docx"
    serialized_raw = [
        f.to_report_dict() if hasattr(f, "to_report_dict") else dict(f) for f in findings
    ]
    verdict = aggregate.build_verdict(serialized_raw)
    final_findings = list(verdict["findings"])
    dropped_benign = list(verdict.get("dropped_benign") or [])

    unique_targets = {
        str(item.get("url") or "").strip()
        for item in final_findings
        if isinstance(item, dict)
    } - {"", "-"}
    total_endpoints = len(unique_targets) if unique_targets else (1 if final_findings else 0)
    cov_targets = [target_url] if target_url else (sorted(unique_targets) if unique_targets else [target_label])
    cov_sec = coverage.coverage_section(
        scan_profile=scan_profile,
        active_enabled=is_active_scanner_enabled(),
        tier2_used=any(str(f.get("route", "")).startswith("tier2") for f in final_findings),
        scope_mode=scope.mode(),
        authorization=authorization,
        targets=cov_targets,
    )
    generate_audit_docx(
        scan_meta={
            "target": f"{target_label} ({audit_id})",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "scope": "Read-Only Low-Rate HTTP Audit",
            "engine": "TRINETRA.ai v1.0-distill",
            "total_endpoints": total_endpoints,
            "headline": verdict["headline"],
            "verdict": verdict,
            "scan_profile": scan_profile,
            "active_enabled": is_active_scanner_enabled(),
            "scope_mode": scope.mode(),
            "authorization": authorization,
            "targets": cov_targets,
            "coverage_section": cov_sec,
        },
        findings=final_findings,
        output_path=out_path,
        verdict=verdict,
    )
    try:
        get_audit_log().scan_finished(
            audit_id,
            verdict["headline"],
            verdict["overall_severity"],
            verdict["counts"],
            out_path.name,
        )
    except Exception:
        if scope.mode() == "strict":
            raise
    rep_ms = round((time.perf_counter() - t_rep) * 1000, 2)

    top_id = verdict.get("top_finding_id")
    top_f = next((f for f in final_findings if f.get("id") == top_id), None) if top_id else None
    if top_f is None:
        top_f = final_findings[0] if final_findings else {}
    evidence_src = next(
        (f for f in (top_f, *(serialized_raw[:1])) if isinstance(f, dict) and (f.get("raw_headers") or f.get("raw_html") or f.get("evidence"))),
        top_f,
    )

    summary_lines: list[str] = [f"**{verdict['headline']}**"]
    evidence_details: list[dict[str, str]] = []
    if top_f and not top_f.get("reachable", True):
        summary_lines.append(f"**Status:** {verdict['headline']} (`{top_f.get('error', 'connection failed')}`)")
    elif final_findings:
        if top_f:
            summary_lines.append(
                f"**{top_f.get('category', 'Unknown')}** · Severity: `{top_f.get('severity', 'info')}` · Route: `{top_f.get('route', 'tier1_rules')}`"
            )
        ev = (evidence_src or {}).get("evidence") if isinstance((evidence_src or {}).get("evidence"), dict) else {}
        if ev.get("summary"):
            summary_lines.append(f"**Evidence:** {redact_untrusted_text(ev['summary'])}")
        elif (evidence_src or {}).get("body_preview"):
            summary_lines.append(
                f"**Evidence:** {redact_untrusted_text(truncate_text_boundary(str(evidence_src['body_preview']), 280))}"
            )
        if str(top_f.get("route", "")).startswith("tier2"):
            mc_parts = [p for p in (top_f.get("reasoning"), top_f.get("exploit_analysis")) if p]
            if mc_parts:
                summary_lines.append("**Model commentary (unverified):** " + redact_untrusted_text(" ".join(str(x) for x in mc_parts)))
        else:
            if top_f.get("reasoning"):
                summary_lines.append(f"**Reasoning:** {redact_untrusted_text(top_f['reasoning'])}")
            if top_f.get("exploit_analysis"):
                summary_lines.append(f"**Attack Path:** {redact_untrusted_text(top_f['exploit_analysis'])}")
        if top_f.get("remediation"):
            steps = top_f["remediation"]
            if isinstance(steps, list) and steps:
                summary_lines.append("**Remediation:** " + redact_untrusted_text("; ".join(str(s) for s in steps[:3])))
        other_findings = [it for it in final_findings if it is not top_f]
        if other_findings:
            extra_notes = [
                f"{it.get('id', 'F-?')}: {it.get('title') or it.get('category')} ({it.get('severity')})"
                for it in other_findings[:3]
            ]
            summary_lines.append("**Additional Collector Findings:** " + "; ".join(extra_notes))

        raw_hdrs = (evidence_src or {}).get("raw_headers") or (evidence_src or {}).get("headers") or {}
        raw_html = str((evidence_src or {}).get("raw_html") or "")
        if raw_hdrs or raw_html:
            raw_chunks: list[str] = []
            if raw_hdrs:
                safe_raw_hdrs = {str(k): redact_untrusted_text(v) for k, v in dict(raw_hdrs).items()}
                raw_chunks.append("Headers:\n" + json.dumps(safe_raw_hdrs, indent=2, ensure_ascii=False))
            if raw_html:
                raw_chunks.append("HTML / Body:\n" + redact_untrusted_text(raw_html[:2000]))
            evidence_details.append(
                {"title": "Raw Captured Evidence (Headers & HTML)", "content": "\n\n".join(raw_chunks)}
            )
    summary_text = "\n".join(summary_lines)

    with SESSIONS_LOCK:
        EPHEMERAL_REPORT_PATHS.add(out_path)
        sess = SESSIONS.get(session_id)
        if sess is not None:
            sess["verdict"] = verdict
            sess["findings"] = final_findings
            sess["raw_json"]["dropped_benign"] = dropped_benign
            sess["report_path"] = str(out_path)
            sess["report_filename"] = out_path.name
            sess["artifact_paths"].append(str(out_path))

    update_session_message(
        session_id,
        assistant_msg_id,
        status="done",
        text=summary_text,
        details=evidence_details,
        report_filename=out_path.name,
        audit_id=audit_id,
    )
    broker.emit(
        session_id,
        "auditor",
        "done",
        f"Exported {out_path.name}",
        rep_ms,
        True,
        {
            "audit_id": audit_id,
            "report_filename": out_path.name,
            "report_path": str(out_path),
            "size_bytes": out_path.stat().st_size,
            "target": target_label,
            "summary": summary_text,
            "details": evidence_details,
            "finding": top_f,
            "verdict": verdict,
        },
    )


def _abort_if_cancelled(
    session_id: str,
    remaining: tuple[str, ...],
    assistant_msg_id: str | None = None,
) -> bool:
    with SESSIONS_LOCK:
        sess = SESSIONS.get(session_id)
        if sess is None or not sess["cancel_event"].is_set():
            return False
    for aid in remaining:
        broker.emit(session_id, aid, "skipped", "Stopped by user", 0.0, None, None)
    update_session_message(
        session_id,
        assistant_msg_id,
        status="done",
        text="Scan stopped before completion.",
    )
    broker.emit(
        session_id,
        "auditor",
        "done",
        "Run stopped by user",
        0.0,
        True,
        {"cancelled": True, "summary": "Scan stopped before completion."},
    )
    return True


def _live_worker(
    session_id: str,
    target_url: str | None,
    http_summary_in: str | None,
    deep_think: bool = False,
    probe: bool = True,
    assistant_msg_id: str | None = None,
    scan_profile: ScanProfile = "passive",
) -> None:
    """Real sequential Sentinel -> Archivist -> Triage -> Adversary -> Remediator -> Auditor pipeline scoped to session_id."""
    try:
        with SESSIONS_LOCK:
            sess = SESSIONS.get(session_id)
            if sess is None:
                return
            audit_id_local = sess["audit_id"]
            sess["cancel_event"].clear()
            sess["running"] = True
            sess["last_target_url"] = target_url
            sess["last_http_summary"] = http_summary_in
        audit_bind(audit_id_local)
        try:
            get_audit_log().scan_started(
                audit_id_local,
                session_id,
                target_url or "Sanitized API Snapshot",
                scan_profile,
                scope.mode(),
                operator="",
            )
        except Exception as exc:
            if scope.mode() == "strict":
                if assistant_msg_id:
                    update_session_message(session_id, assistant_msg_id, status="done", text=f"Audit log error (strict fail-closed): {exc}")
                return
        broker.reset_all_sleeping(session_id)
        target_label = target_url or "Sanitized API Snapshot"
        findings: list[Finding] = []
        extra_findings: list[Finding] = []
        scope_auth = ""

        if target_url:
            scope_dec = scope.check_url(target_url)
            scope_auth = scope_dec.authorization
            if not scope_dec.allowed:
                try:
                    get_audit_log().scope_decision(audit_id_local, target_url, scope_dec.allowed, scope_dec.reason, scope_dec.authorization)
                except Exception:
                    if scope.mode() == "strict":
                        return
                broker.emit(
                    session_id,
                    "sentinel",
                    "done",
                    f"Scope refused: {scope_dec.reason}",
                    0.0,
                    True,
                    {"scope_allowed": False, "reason": scope_dec.reason},
                )
                for skipped_id in ("archivist", "triage", "adversary", "remediator"):
                    broker.emit(session_id, skipped_id, "skipped", "Skipped (out of scope)", 0.0, None, None)
                broker.emit(
                    session_id,
                    "auditor",
                    "done",
                    "Scope refused (no requests sent)",
                    0.0,
                    True,
                    {"scope_refused": True, "reason": scope_dec.reason},
                )
                if assistant_msg_id:
                    update_session_message(session_id, assistant_msg_id, status="done", text=scope_dec.reason)
                else:
                    append_session_message(
                        session_id,
                        {
                            "id": f"a-{uuid.uuid4().hex[:8]}",
                            "role": "assistant",
                            "text": scope_dec.reason,
                            "details": [],
                            "report_filename": None,
                            "audit_id": audit_id_local,
                            "status": "done",
                            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                        },
                    )
                return

        # 1. Sentinel
        broker.emit(session_id, "sentinel", "working", f"Screening {target_label}...", None, None, None)
        t_gate = time.perf_counter()
        probe_res: dict[str, Any] | None = None
        if target_url and probe:
            probe_res = _fetch_target_readonly(target_url)
            if not probe_res["reachable"]:
                gate_ms = round((time.perf_counter() - t_gate) * 1000, 2)
                err_payload = {"reachable": False, "url": target_url, "error": probe_res["error"]}
                broker.emit(session_id, "sentinel", "done", f"Unreachable ({probe_res['error']})", gate_ms, True, err_payload)
                for skipped_id in ("archivist", "triage", "adversary", "remediator"):
                    broker.emit(session_id, skipped_id, "skipped", "Skipped (target unreachable)", 0.0, None, None)
                findings.append(
                    Finding(
                        id="F-01",
                        title="Target Unreachable / Scan Incomplete",
                        category="Unreachable / Scan Incomplete",
                        severity="unreachable",
                        route="unreachable",
                        evidence_summary=str(probe_res["error"]),
                        raw_evidence={"url": target_url, "error": probe_res["error"]},
                        url=target_url,
                        reachable=False,
                        error=str(probe_res["error"]),
                    )
                )
                _emit_docx_report(
                    session_id,
                    target_label,
                    findings,
                    assistant_msg_id,
                    scan_profile=scan_profile,
                    authorization=scope_auth,
                    target_url=target_url,
                )
                return
            if probe_res.get("redirect_refused"):
                gate_ms = round((time.perf_counter() - t_gate) * 1000, 2)
                reason = str(probe_res.get("redirect_refused_reason") or "Redirect to out-of-scope host refused")
                loc = untrusted.clean_remote_text(probe_res.get("redirect_refused_location") or "", 120)
                broker.emit(
                    session_id,
                    "sentinel",
                    "done",
                    f"Redirect refused: {reason}",
                    gate_ms,
                    True,
                    {"redirect_refused": True, "reason": reason, "location": loc},
                )
                for skipped_id in ("archivist", "triage", "adversary", "remediator"):
                    broker.emit(session_id, skipped_id, "skipped", "Skipped (redirect out of scope)", 0.0, None, None)
                findings.append(
                    Finding(
                        id="SCOPE-01",
                        title="Redirect to out-of-scope host refused",
                        category="Redirect to out-of-scope host refused",
                        severity="info",
                        route="scope_gate",
                        evidence_summary=f"Refused redirect to {loc}: {reason}" if loc else reason,
                        raw_evidence={
                            "url": target_url,
                            "redirect_chain": probe_res.get("redirect_chain") or [],
                            "reason": reason,
                        },
                        remediation=["Ensure target redirects remain within verified assessment scope."],
                        verification_check="Confirm 3xx Location targets remain inside authorized scope.",
                        url=target_url,
                        reachable=True,
                        http_status=probe_res.get("status_code", 302),
                        confidence="high",
                        triage_ms=gate_ms,
                        reasoning=reason,
                    )
                )
                _emit_docx_report(
                    session_id,
                    target_label,
                    findings,
                    assistant_msg_id,
                    scan_profile=scan_profile,
                    authorization=scope_auth,
                    target_url=target_url,
                )
                return
            http_summary = probe_res["http_summary"]
            allow_plugin_net = _fetch_target_readonly is fetch_target_readonly
            extra_findings = run_scanner_plugins(
                target_url,
                scan_profile=scan_profile,
                context={"probe_res": probe_res, "allow_network": allow_plugin_net},
                include_http_passive=False,
            )
        elif target_url and not probe:
            parsed_u = urlparse(target_url)
            extra = f"\nCONTEXT: {http_summary_in.strip()}" if http_summary_in else ""
            http_summary = (
                f"METHOD: GET\nPATH: {parsed_u.path or '/'}\nHOST: {parsed_u.netloc}\n"
                f"STATUS: 200 OK (static assumption; Probe=OFF)\n"
                f"RESPONSE_SUMMARY: Outbound HTTP probing disabled by user toggle.{extra}"
            )
        else:
            http_summary = (http_summary_in or DEFAULT_AMBIGUOUS_SNIPPET).strip()

        if _abort_if_cancelled(session_id, ("archivist", "triage", "adversary", "remediator"), assistant_msg_id):
            return

        matched_feedback = find_matching_feedback(f"{target_label}\n{http_summary}")
        det_result = run_deterministic_checks(http_summary)
        tier1 = evaluate_tier1_gate(http_summary, det_result)

        # Apply explicit Sentinel feedback overrides if matched
        applied_overrides = [
            fb for fb in matched_feedback if fb.get("override_category") or fb.get("preferred_severity")
        ]
        if tier1 is not None and applied_overrides:
            ov = applied_overrides[-1]
            if ov.get("override_category"):
                tier1["category"] = ov["override_category"]
            if ov.get("preferred_severity"):
                tier1["severity_hint"] = ov["preferred_severity"]
            tier1["reasoning"] = f"{tier1['reasoning']} [Applied user feedback {ov['id']}: {ov['note']}]"
            tier1["learned_feedback_applied"] = [ov["id"]]

        gate_ms = round((time.perf_counter() - t_gate) * 1000, 2)

        if tier1 is not None and not deep_think:
            broker.emit(session_id, "sentinel", "done", f"Tier 1 fast-path -> {tier1['category']}", gate_ms, True, tier1)
            for skipped_id in ("archivist", "triage", "adversary", "remediator"):
                broker.emit(session_id, skipped_id, "skipped", "Skipped (handled by Sentinel fast-path)", 0.0, None, None)
            ev_obj = probe_res.get("evidence") if (probe_res and isinstance(probe_res.get("evidence"), dict)) else extract_captured_evidence(
                http_summary,
                headers=probe_res["headers"] if probe_res else {},
                max_snippet=280,
            )
            findings.append(
                Finding(
                    id="F-01",
                    title=tier1["category"],
                    category=tier1["category"],
                    severity=tier1["severity_hint"],
                    route="tier1_rules",
                    evidence_summary=ev_obj.get("summary") or ev_obj["snippet"],
                    raw_evidence={
                        "url": target_url or "/api/v1/snapshot",
                        "headers": probe_res["headers"] if probe_res else {},
                        "raw_headers": probe_res.get("raw_headers", {}) if probe_res else {},
                        "raw_html": probe_res.get("raw_html", "") if probe_res else http_summary,
                        "evidence": ev_obj,
                    },
                    remediation=[tier1["verification_step"]],
                    verification_check=tier1["verification_step"],
                    url=target_url or "/api/v1/snapshot",
                    reachable=True,
                    http_status=probe_res["status_code"] if probe_res else 200,
                    confidence=tier1["confidence"],
                    triage_ms=gate_ms,
                    json_valid=True,
                    reasoning=tier1["reasoning"],
                    headers=probe_res["headers"] if probe_res else {},
                )
            )
            next_idx = 2
            for extra in extra_findings:
                if str(extra.id or "").startswith(("INJ-", "SCOPE-")):
                    extra.id = "INJ-01" if str(extra.id).startswith("INJ-") else "SCOPE-01"
                else:
                    extra.id = f"F-{next_idx:02d}"
                    next_idx += 1
                findings.append(extra)
            _emit_docx_report(
                session_id,
                target_label,
                findings,
                assistant_msg_id,
                scan_profile=scan_profile,
                authorization=scope_auth,
                target_url=target_url,
            )
            return

        escalate_msg = (
            "DeepThink enabled — passing baton to Archivist"
            if (tier1 is not None and deep_think)
            else "Ambiguous 2xx response — passing baton to Archivist"
        )
        broker.emit(
            session_id,
            "sentinel",
            "done",
            escalate_msg,
            gate_ms,
            True,
            {
                "route": "tier2_llm",
                "deep_think": deep_think,
                "probe": probe,
                "rule_hits": det_result["rule_hits"],
                "matched_feedback": [fb["id"] for fb in matched_feedback],
            },
        )

        # 2. Archivist
        broker.emit(session_id, "archivist", "working", "Retrieving English playbooks & learned feedback...", None, None, None)
        t_rag = time.perf_counter()
        pb = get_distilled_playbook(http_summary, top_k=1)
        rag_ms = round((time.perf_counter() - t_rag) * 1000, 2)
        feedback_notes = "\n".join(f"- [{fb['id']}] {fb['note']}" for fb in matched_feedback[:3])
        pb_text = pb["distilled_text"][:450]
        archivist_context = f"{pb_text}\nLearned User Feedback:\n{feedback_notes}".strip() if feedback_notes else pb_text
        broker.emit(
            session_id,
            "archivist",
            "done",
            f"Matched {len(pb['skill_ids'])} playbook(s), {len(matched_feedback)} feedback note(s)",
            rag_ms,
            True,
            {
                "skill_ids": pb["skill_ids"],
                "learned_feedback": matched_feedback,
                "estimated_tokens": pb["estimated_tokens"],
            },
        )

        llm = broker.get_resident_llm()
        if _abort_if_cancelled(session_id, ("triage", "adversary", "remediator"), assistant_msg_id):
            return

        # 3. Triage
        broker.emit(session_id, "triage", "working", "Classifying category, severity & confidence...", None, None, None)
        has_obj_id = has_object_identifier(http_summary) or (
            bool(target_url) and has_object_identifier(target_url)
        )
        triage_schema = build_triage_schema(has_obj_id)
        triage_example = (
            '{"category":"BOLA/IDOR","severity":"high","confidence":"high","suspected_vulnerability":"Missing owner check","reasoning":"Caller read foreign account record."}'
            if has_obj_id
            else '{"category":"Misconfiguration","severity":"low","confidence":"medium","suspected_vulnerability":"Header policy check","reasoning":"Endpoint uses no object ID; review configuration."}'
        )
        untrusted_snapshot = _build_untrusted_prompt_snapshot(http_summary, probe_res)
        triage_parsed, triage_valid, triage_ms, _ = _run_schema_step(
            llm=llm,
            system_prompt=(
                "You are TRINETRA.ai Triage Agent. Return compact JSON matching exact keys: "
                "category, severity, confidence, suspected_vulnerability, reasoning. "
                f"Example: {triage_example}\n{untrusted.PROMPT_NOTE}"
            ),
            user_prompt=f"Context:\n{archivist_context}\n\nClassify this API finding:\n\n{untrusted_snapshot}",
            json_schema=triage_schema,
            fallback_payload={
                "category": "BOLA/IDOR" if has_obj_id else "Misconfiguration",
                "severity": "medium" if has_obj_id else "low",
                "confidence": "medium",
                "suspected_vulnerability": (
                    "Potential missing authorization check on object-ID response."
                    if has_obj_id
                    else "Potential configuration review item on 2xx response."
                ),
                "reasoning": "Ambiguous 2xx response escalated from Sentinel for analyst review.",
            },
        )
        rule_hits = det_result.get("rule_hits") or []
        capped_sev = cap_uncorroborated_severity(triage_parsed["severity"], rule_hits)
        if capped_sev != str(triage_parsed["severity"]).lower():
            triage_parsed["severity"] = capped_sev
            triage_parsed["reasoning"] = (
                f"{triage_parsed['reasoning']} [Severity capped at {capped_sev}: uncorroborated by deterministic rules.]"
            )
        if applied_overrides:
            ov = applied_overrides[-1]
            if ov.get("override_category"):
                triage_parsed["category"] = ov["override_category"]
            if ov.get("preferred_severity"):
                triage_parsed["severity"] = ov["preferred_severity"]
            triage_parsed["reasoning"] = f"{triage_parsed['reasoning']} [Feedback {ov['id']}: {ov['note']}]"

        broker.emit(
            session_id,
            "triage",
            "done",
            f"{triage_parsed['category']} ({triage_parsed['severity']})",
            triage_ms,
            triage_valid,
            triage_parsed,
        )

        if _abort_if_cancelled(session_id, ("adversary", "remediator"), assistant_msg_id):
            return

        # 4. Adversary
        broker.emit(session_id, "adversary", "working", "Modeling attack paths, preconditions & impact...", None, None, None)
        adv_parsed, adv_valid, adv_ms, _ = _run_schema_step(
            llm=llm,
            system_prompt=(
                "You are Adversary Agent. Return compact JSON matching exact keys: "
                "attack_vector, preconditions, impact (preconditions max 3 short strings). "
                'Example: {"attack_vector":"Swap record_id in GET path","preconditions":["Valid user session","No owner check"],"impact":"Cross-user data disclosure"}\n'
                f"{untrusted.PROMPT_NOTE}"
            ),
            user_prompt=f"Finding:\n{untrusted_snapshot}\n\nTriage:\n{json.dumps(triage_parsed)}",
            json_schema=ADVERSARY_SCHEMA,
            fallback_payload={
                "attack_vector": "Caller substitutes foreign identifier in API route.",
                "preconditions": ["Valid session", "Missing server-side ownership filter"],
                "impact": "Unauthorized data exposure.",
            },
        )
        broker.emit(
            session_id,
            "adversary",
            "done",
            f"Vector: {str(adv_parsed['attack_vector'])[:48]}",
            adv_ms,
            adv_valid,
            adv_parsed,
        )

        if _abort_if_cancelled(session_id, ("remediator",), assistant_msg_id):
            return

        # 5. Remediator
        broker.emit(session_id, "remediator", "working", "Authoring patches, hardening & verification...", None, None, None)
        rem_parsed, rem_valid, rem_ms, _ = _run_schema_step(
            llm=llm,
            system_prompt=(
                "You are Remediator Agent. Return compact JSON matching exact keys: "
                "fix_steps, hardened_recommendation, verification_check (fix_steps max 3 short strings). "
                'Example: {"fix_steps":["Filter query by current_user.id","Return 404 on mismatch"],"hardened_recommendation":"Record.owner_id == current_user.id","verification_check":"Test cross-user GET returns 403/404"}\n'
                f"{untrusted.PROMPT_NOTE}"
            ),
            user_prompt=f"Finding:\n{untrusted_snapshot}\n\nTriage:\n{json.dumps(triage_parsed)}\n\nAdversary:\n{json.dumps(adv_parsed)}",
            json_schema=REMEDIATOR_SCHEMA,
            fallback_payload={
                "fix_steps": ["Enforce ownership filter against authenticated token subject", "Return 403/404 on mismatch"],
                "hardened_recommendation": "Filter database lookup by authenticated account/owner ID.",
                "verification_check": "Confirm cross-account requests return 403 or 404.",
            },
        )
        rem_parsed, rem_flagged, rem_flags = validate_remediation_safety(rem_parsed)
        rem_msg = (
            f"{len(rem_parsed.get('fix_steps', []))} fix step(s) ready (safety guard flagged unsafe role grant)"
            if rem_flagged
            else f"{len(rem_parsed.get('fix_steps', []))} fix step(s) ready"
        )
        broker.emit(
            session_id,
            "remediator",
            "done",
            rem_msg,
            rem_ms,
            rem_valid,
            rem_parsed,
        )

        ev_obj = probe_res.get("evidence") if (probe_res and isinstance(probe_res.get("evidence"), dict)) else extract_captured_evidence(
            http_summary,
            headers=probe_res["headers"] if probe_res else {"content-type": "application/json"},
            max_snippet=280,
        )
        findings.append(
            Finding(
                id="F-01",
                title=triage_parsed.get("suspected_vulnerability") or triage_parsed["category"],
                category=triage_parsed["category"],
                severity=triage_parsed["severity"],
                route="tier2_llm" if llm.is_gguf_ready() else "tier2_fallback",
                evidence_summary=ev_obj.get("summary") or ev_obj["snippet"],
                raw_evidence={
                    "url": target_url or "/api/v1/records/7712/export",
                    "headers": probe_res["headers"] if probe_res else {"content-type": "application/json"},
                    "raw_headers": probe_res.get("raw_headers", {}) if probe_res else {},
                    "raw_html": probe_res.get("raw_html", "") if probe_res else http_summary,
                    "evidence": ev_obj,
                },
                remediation=list(rem_parsed["fix_steps"]),
                verification_check=rem_parsed["verification_check"],
                url=target_url or "/api/v1/records/7712/export",
                reachable=True,
                http_status=probe_res["status_code"] if probe_res else 200,
                confidence=triage_parsed["confidence"],
                triage_ms=triage_ms,
                json_valid=triage_valid and adv_valid and rem_valid,
                reasoning=triage_parsed["reasoning"],
                exploit_analysis=f"{adv_parsed['attack_vector']} (Impact: {adv_parsed['impact']})",
                headers=probe_res["headers"] if probe_res else {"content-type": "application/json"},
                corroborated=bool(rule_hits),
                model_commentary={
                    "label": "model commentary (unverified)",
                    "reasoning": triage_parsed["reasoning"],
                    "exploit_analysis": f"{adv_parsed['attack_vector']} (Impact: {adv_parsed['impact']})",
                },
            )
        )
        next_idx = 2
        for extra in extra_findings:
            if str(extra.id or "").startswith(("INJ-", "SCOPE-")):
                extra.id = "INJ-01" if str(extra.id).startswith("INJ-") else "SCOPE-01"
            else:
                extra.id = f"F-{next_idx:02d}"
                next_idx += 1
            findings.append(extra)
        _emit_docx_report(
            session_id,
            target_label,
            findings,
            assistant_msg_id,
            scan_profile=scan_profile,
            authorization=scope_auth,
            target_url=target_url,
        )
    finally:
        with SESSIONS_LOCK:
            if session_id in SESSIONS:
                SESSIONS[session_id]["running"] = False
        broker.run_lock.release()


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Readiness check for the TRINETRA.ai Agent Room server."""
    llm = broker.get_resident_llm()
    return {
        "status": "ok",
        "service": "trinetra-agent-room",
        "scan_profile_default": "passive",
        "active_scanners_enabled": is_active_scanner_enabled(),
        "scope_mode": scope.mode(),
        "scope_allowlist_entries": len(scope.load_allowlist()),
        "gguf_ready": llm.is_gguf_ready(),
        "model_loaded": bool(getattr(llm, "_llm", None) is not None),
        "ram_mib": get_peak_ram_mib(),
    }


@app.get("/api/audit/{audit_id}/log")
def get_audit_log_endpoint(audit_id: str) -> dict[str, Any]:
    """Return tamper-evident SQLite audit trail events for a single audit_id."""
    events = get_audit_log().export(audit_id)
    return {"audit_id": audit_id, "count": len(events), "events": events}


@app.get("/", response_class=HTMLResponse)
def serve_agent_room() -> HTMLResponse:
    """Serve the chat-driven 2D voxel Agent Room UI."""
    if not UI_HTML_PATH.exists():
        raise HTTPException(status_code=404, detail="ui/agent_room.html not found")
    return HTMLResponse(UI_HTML_PATH.read_text(encoding="utf-8"))


@app.post("/api/sessions")
def create_session_endpoint(req: SessionCreateRequest | None = None) -> dict[str, Any]:
    """Create an ephemeral isolated chat window with hostname and formatted local time."""
    sess = create_ephemeral_session(
        title=req.title if req else None,
        timezone_label=req.timezone if req else None,
    )
    return {
        "session_id": sess["session_id"],
        "audit_id": sess["audit_id"],
        "title": sess["title"],
        "timezone": sess["timezone"],
        "hostname": get_local_hostname(),
        "server_time": get_formatted_server_time(),
        "created_at": sess["created_at"],
    }


@app.get("/api/sessions")
def list_sessions_endpoint() -> dict[str, Any]:
    """Return lightweight metadata list of active in-memory chat windows."""
    host_name = get_local_hostname()
    srv_time = get_formatted_server_time()
    with SESSIONS_LOCK:
        items = [
            {
                "session_id": s["session_id"],
                "audit_id": s["audit_id"],
                "title": s["title"],
                "timezone": s["timezone"],
                "hostname": host_name,
                "server_time": srv_time,
                "created_at": s["created_at"],
                "running": s["running"],
                "report_filename": s["report_filename"],
                "message_count": len(s["messages"]),
            }
            for s in reversed(list(SESSIONS.values()))
        ]
    return {
        "count": len(items),
        "hostname": host_name,
        "server_time": srv_time,
        "sessions": items,
    }


@app.get("/api/sessions/{session_id}")
def get_session_endpoint(session_id: str) -> dict[str, Any]:
    """Return a session's isolated messages, events, raw_json, findings, and local clock metadata."""
    with SESSIONS_LOCK:
        sess = SESSIONS.get(session_id)
        if sess is None:
            raise HTTPException(status_code=404, detail=f"Session {session_id!r} not found.")
        return {
            "session_id": sess["session_id"],
            "audit_id": sess["audit_id"],
            "title": sess["title"],
            "timezone": sess["timezone"],
            "hostname": get_local_hostname(),
            "server_time": get_formatted_server_time(),
            "created_at": sess["created_at"],
            "running": sess["running"],
            "messages": list(sess["messages"]),
            "events": list(sess["events"]),
            "raw_json": dict(sess["raw_json"]),
            "findings": list(sess["findings"]),
            "verdict": sess.get("verdict"),
            "report_path": sess["report_path"],
            "report_filename": sess["report_filename"],
        }


@app.delete("/api/sessions/{session_id}")
def delete_session_endpoint(session_id: str) -> dict[str, Any]:
    """Delete one ephemeral chat window from memory and clean up its temporary .docx artifact."""
    with SESSIONS_LOCK:
        sess = SESSIONS.pop(session_id, None)
        if sess is None:
            raise HTTPException(status_code=404, detail=f"Session {session_id!r} not found.")
        sess["cancel_event"].set()
        paths = set()
        if sess.get("report_path"):
            paths.add(Path(sess["report_path"]))
        for ap in sess.get("artifact_paths", []):
            paths.add(Path(ap))
        EPHEMERAL_REPORT_PATHS.difference_update(paths)

    removed_files = 0
    for p in paths:
        try:
            if p.exists() and p.is_file():
                p.unlink()
                removed_files += 1
        except OSError:
            pass
    return {"status": "deleted", "session_id": session_id, "removed_files": removed_files}


@app.get("/api/events")
async def stream_events(session_id: str = Query(..., min_length=1)) -> StreamingResponse:
    """Session-scoped SSE stream pushing live agent transitions for one chat window."""
    sess = get_session_or_404(session_id)
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    sub = (loop, queue, session_id)
    with broker.sub_lock:
        broker.subscribers.add(sub)

    async def event_generator():
        try:
            with SESSIONS_LOCK:
                current_sess = SESSIONS.get(session_id)
                init_states = [dict(current_sess["states"][aid]) for aid in AGENT_IDS] if current_sess else []
            for st in init_states:
                yield f"data: {json.dumps(st)}\n\n"
            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(ev)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            with broker.sub_lock:
                broker.subscribers.discard(sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/reports")
def list_reports(session_id: str | None = Query(default=None)) -> dict[str, Any]:
    """List ephemeral .docx audit reports for one session (or across active sessions)."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    reports: list[dict[str, Any]] = []
    with SESSIONS_LOCK:
        if session_id is not None:
            sess = SESSIONS.get(session_id)
            if sess is None:
                raise HTTPException(status_code=404, detail=f"Session {session_id!r} not found.")
            target_sessions = [sess]
        else:
            target_sessions = list(SESSIONS.values())
        candidate_paths = []
        seen: set[Path] = set()
        for s in reversed(target_sessions):
            for ap in reversed(s.get("artifact_paths", [])):
                p = Path(ap)
                if p not in seen and p.exists() and p.is_file():
                    seen.add(p)
                    candidate_paths.append((p, s["session_id"], s["audit_id"]))
    for p, sid, aid in candidate_paths[:25]:
        info = summarize_docx_report(p)
        info["session_id"] = sid
        info["audit_id"] = aid
        reports.append(info)
    return {"count": len(reports), "reports": reports}


def _resolve_safe_report_path(report_id: str) -> Path:
    """Resolve a report_id/filename inside REPORTS_DIR while blocking path traversal."""
    clean_id = (report_id or "").strip()
    if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id or Path(clean_id).name != clean_id:
        raise HTTPException(status_code=404, detail="Report not found.")
    filename = clean_id if clean_id.lower().endswith(".docx") else f"{clean_id}.docx"
    base_dir = REPORTS_DIR.resolve()
    target = (base_dir / filename).resolve()
    if target.parent != base_dir or not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail=f"Report {report_id!r} not found.")
    return target


def parse_docx_blocks(docx_path: Path) -> list[dict[str, Any]]:
    """Parse headings, paragraphs, bullet lists, and tables from a .docx in reading order."""
    doc = Document(str(docx_path))
    blocks: list[dict[str, Any]] = []
    for child in doc.element.body.iterchildren():
        if child.tag == qn("w:p"):
            para = Paragraph(child, doc)
            text = para.text.strip()
            if not text:
                continue
            style_name = (para.style.name if para.style else "") or ""
            p_pr = para._p.pPr
            has_num = p_pr is not None and p_pr.numPr is not None
            if style_name in ("Title", "Heading 1"):
                blocks.append({"type": "heading", "level": 1, "text": text})
            elif style_name == "Heading 2":
                blocks.append({"type": "heading", "level": 2, "text": text})
            elif style_name == "Heading 3":
                blocks.append({"type": "heading", "level": 3, "text": text})
            elif "List" in style_name or has_num or text.startswith(("• ", "- ")):
                blocks.append({"type": "list_item", "text": text.lstrip("•- ").strip()})
            elif text.startswith("Raw Evidence (Headers & HTML):"):
                body = text.split(":", 1)[1].strip()
                blocks.append({"type": "raw_evidence", "title": "Raw Evidence (Headers & HTML)", "text": body})
            elif text.lower().startswith("verification check:"):
                body = text.split(":", 1)[1].strip()
                blocks.append({"type": "verification_check", "label": "Verification Check:", "text": body})
            else:
                split = split_colon_label(text)
                if split is not None:
                    lbl, rest = split
                    blocks.append({"type": "paragraph", "text": text, "label": lbl, "body": rest.lstrip()})
                else:
                    blocks.append({"type": "paragraph", "text": text})
        elif child.tag == qn("w:tbl"):
            tbl = Table(child, doc)
            rows = [[cell.text.strip() for cell in row.cells] for row in tbl.rows]
            if rows:
                blocks.append({"type": "table", "rows": rows})
    return blocks


def render_docx_preview_html(blocks: list[dict[str, Any]]) -> str:
    """Render escaped, paper-ready HTML from parsed .docx blocks."""
    parts: list[str] = []
    in_list = False

    def _close_list() -> None:
        nonlocal in_list
        if in_list:
            parts.append("</ul>")
            in_list = False

    for blk in blocks:
        btype = blk.get("type")
        if btype == "list_item":
            if not in_list:
                parts.append("<ul>")
                in_list = True
            parts.append(f"<li>{html_lib.escape(str(blk.get('text', '')))}</li>")
            continue
        _close_list()
        if btype == "heading":
            lvl = int(blk.get("level", 2))
            tag = f"h{min(max(lvl, 1), 3)}"
            parts.append(f"<{tag}>{html_lib.escape(str(blk.get('text', '')))}</{tag}>")
        elif btype == "paragraph":
            if blk.get("label"):
                lbl = html_lib.escape(str(blk["label"]))
                body_txt = html_lib.escape(str(blk.get("body", "")))
                parts.append(f"<p><strong>{lbl}</strong> <span style=\"font-weight:400\">{body_txt}</span></p>")
            else:
                parts.append(f"<p>{html_lib.escape(str(blk.get('text', '')))}</p>")
        elif btype == "verification_check":
            lbl = html_lib.escape(str(blk.get("label") or "Verification Check:"))
            body_txt = html_lib.escape(str(blk.get("text", "")))
            parts.append(f"<p><strong>{lbl}</strong> <span style=\"font-weight:400\">{body_txt}</span></p>")
        elif btype == "raw_evidence":
            title_txt = html_lib.escape(str(blk.get("title") or "Raw Evidence (Headers & HTML)"))
            body_txt = html_lib.escape(str(blk.get("text", "")))
            parts.append(f"<details class=\"diag-details\"><summary>{title_txt}</summary><pre>{body_txt}</pre></details>")
        elif btype == "table":
            rows = blk.get("rows") or []
            if not rows:
                continue
            parts.append("<table><thead><tr>")
            for cell in rows[0]:
                parts.append(f"<th>{html_lib.escape(str(cell))}</th>")
            parts.append("</tr></thead><tbody>")
            for row in rows[1:]:
                parts.append("<tr>")
                for cell in row:
                    cell_str = str(cell)
                    cell_split = split_colon_label(cell_str)
                    if cell_split is not None:
                        c_lbl, c_rest = cell_split
                        parts.append(
                            f"<td><strong>{html_lib.escape(c_lbl)}</strong> <span style=\"font-weight:400\">{html_lib.escape(c_rest.lstrip())}</span></td>"
                        )
                    else:
                        parts.append(f"<td>{html_lib.escape(cell_str)}</td>")
                parts.append("</tr>")
            parts.append("</tbody></table>")
    _close_list()
    return "\n".join(parts)


def generate_pdf_bytes_from_docx(docx_path: Path) -> bytes:
    """Render a clean downloadable PDF from a .docx report using pure-Python fpdf2."""
    try:
        import fpdf  # noqa: F401
    except ImportError as exc:
        raise HTTPException(
            status_code=501,
            detail="PDF export unavailable (fpdf2 is not installed). Run: pip install fpdf2",
        ) from exc

    blocks = parse_docx_blocks(docx_path)
    return render_pdf_from_blocks(blocks)


@app.get("/api/reports/{report_id}/preview")
def preview_report(report_id: str) -> dict[str, Any]:
    """Parse a generated .docx report into clean structured JSON + HTML for in-app viewing."""
    target = _resolve_safe_report_path(report_id)
    blocks = parse_docx_blocks(target)
    return {
        "report_id": target.name,
        "filename": target.name,
        "blocks": blocks,
        "html": render_docx_preview_html(blocks),
    }


@app.get("/api/reports/{report_id}/pdf")
def export_report_pdf(report_id: str) -> Response:
    """Convert and stream a downloadable PDF from a generated .docx report."""
    target = _resolve_safe_report_path(report_id)
    pdf_bytes = generate_pdf_bytes_from_docx(target)
    pdf_name = f"{target.stem}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{pdf_name}"'},
    )


@app.get("/api/reports/{filename}")
def download_report(filename: str) -> FileResponse:
    """Download a generated .docx report safely by basename."""
    target = _resolve_safe_report_path(filename)
    return FileResponse(
        path=str(target),
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        filename=target.name,
    )


@app.get("/api/feedback")
def list_feedback() -> dict[str, Any]:
    """Return all stored feedback notes in memory/agent_feedback.json."""
    entries = load_feedback_entries()
    return {"count": len(entries), "entries": entries}


@app.post("/api/feedback")
def submit_feedback(req: FeedbackRequest) -> dict[str, Any]:
    """Persist user feedback/correction into memory/agent_feedback.json without modifying weights."""
    saved = save_feedback_entry(req.model_dump())
    return {
        "status": "saved",
        "entry": saved,
        "total_feedback": len(load_feedback_entries()),
    }


@app.get("/api/lessons")
def list_lessons() -> dict[str, Any]:
    """Return all user lessons in memory/lessons.json."""
    items = load_lessons_entries()
    return {"count": len(items), "lessons": items}


@app.post("/api/lessons")
def create_lesson(req: LessonCreateRequest) -> dict[str, Any]:
    """Add a toggleable user lesson into memory/lessons.json."""
    saved = add_lesson_entry(req.model_dump())
    return {"status": "saved", "lesson": saved, "count": len(load_lessons_entries())}


@app.patch("/api/lessons/{lesson_id}")
def toggle_lesson(lesson_id: str, req: LessonToggleRequest) -> dict[str, Any]:
    """Enable or disable a stored lesson in memory/lessons.json."""
    items = load_lessons_entries()
    for item in items:
        if item.get("id") == lesson_id:
            item["enabled"] = req.enabled
            save_lessons_entries(items)
            return {"status": "updated", "lesson": item}
    raise HTTPException(status_code=404, detail=f"Lesson {lesson_id!r} not found.")


@app.delete("/api/lessons/{lesson_id}")
def delete_lesson(lesson_id: str) -> dict[str, Any]:
    """Delete a stored lesson from memory/lessons.json."""
    items = load_lessons_entries()
    kept = [item for item in items if item.get("id") != lesson_id]
    if len(kept) == len(items):
        raise HTTPException(status_code=404, detail=f"Lesson {lesson_id!r} not found.")
    save_lessons_entries(kept)
    return {"status": "deleted", "id": lesson_id, "count": len(kept)}


@app.post("/api/stop")
def stop_active_run(req: StopRequest | None = None) -> dict[str, Any]:
    """Request graceful stop of an in-flight pipeline run."""
    with SESSIONS_LOCK:
        if req and req.session_id:
            sess = SESSIONS.get(req.session_id)
            if sess is not None:
                sess["cancel_event"].set()
        else:
            for sess in SESSIONS.values():
                if sess.get("running"):
                    sess["cancel_event"].set()
    return {"status": "stop_requested"}


@app.post("/api/chat")
def handle_chat(req: ChatRequest, request: Request) -> dict[str, Any]:
    """Session-scoped chat router: strict link-gated audit vs plain LLM chat."""
    sess = get_session_or_404(req.session_id)
    session_id = sess["session_id"]
    audit_id = sess["audit_id"]
    msg = req.message.strip()
    low = msg.lower()
    now_str = datetime.now(timezone.utc).strftime("%H:%M:%S")

    with SESSIONS_LOCK:
        if sess["title"] in ("New Chat", "New Audit Chat"):
            sess["title"] = msg[:46] + ("…" if len(msg) > 46 else "")
        sess["messages"].append({"id": f"u-{uuid.uuid4().hex[:8]}", "role": "user", "text": msg, "timestamp": now_str})
        session_events = list(sess["events"])
        session_raw_json = dict(sess["raw_json"])
        session_last_url = sess["last_target_url"]
        session_has_findings = bool(sess.get("findings"))
        session_tz = str(sess.get("timezone") or get_local_timezone_label())

    # 1. On-demand collapsible Live Event Log / Raw JSON inspection (strictly session-scoped)
    asks_events = any(k in low for k in ("live event", "event log", "events", "timeline"))
    asks_json = any(k in low for k in ("raw json", "json payload", "payloads", "show json"))
    if asks_events or asks_json:
        details: list[dict[str, str]] = []
        if asks_events:
            log_lines = [
                f"[{e['timestamp']}] {e['agent_name']} ({e['status']}): {e['message']}"
                for e in session_events
            ] or ["No events recorded in this chat session yet."]
            details.append({"title": f"Live Event Log ({len(session_events)} events)", "content": "\n".join(log_lines)})
        if asks_json:
            details.append({"title": "Raw JSON Payloads (6 Agents)", "content": json.dumps(session_raw_json, indent=2, ensure_ascii=False)})
        reply_text = "Session diagnostics (expand below):"
        append_session_message(
            session_id,
            {
                "id": f"a-{uuid.uuid4().hex[:8]}",
                "role": "assistant",
                "text": reply_text,
                "details": details,
                "report_filename": None,
                "audit_id": audit_id,
                "status": "done",
                "timestamp": now_str,
            },
        )
        return {
            "session_id": session_id,
            "audit_id": audit_id,
            "reply": reply_text,
            "action": "inspect",
            "details": details,
        }

    # 2. Inline chat feedback / lesson persistence
    if low.startswith(("feedback:", "remember:", "learn:", "correct:")):
        prefix = low.split(":", 1)[0]
        note_body = msg.split(":", 1)[1].strip()
        url_match = URL_RE.search(note_body)
        override_cat = "Benign/No_Issue" if any(k in low for k in ("benign", "false positive", "ignore")) else None
        pref_sev = None
        for sev in ("critical", "high", "medium", "low", "info"):
            if f"severity {sev}" in low or f"sev={sev}" in low or f"mark {sev}" in low:
                pref_sev = sev
                break
        payload = {
            "target": url_match.group(0) if url_match else (session_last_url or "*"),
            "agent": "archivist",
            "note": note_body,
            "override_category": override_cat,
            "preferred_severity": pref_sev,
        }
        if prefix in ("remember", "learn"):
            saved = add_lesson_entry(payload)
            reply_text = f"Saved lesson [{saved['id']}] in memory/lessons.json: \"{saved['note']}\""
            append_session_message(
                session_id,
                {
                    "id": f"a-{uuid.uuid4().hex[:8]}",
                    "role": "assistant",
                    "text": reply_text,
                    "details": [],
                    "report_filename": None,
                    "audit_id": audit_id,
                    "status": "done",
                    "timestamp": now_str,
                },
            )
            return {
                "session_id": session_id,
                "audit_id": audit_id,
                "reply": reply_text,
                "action": "lesson_saved",
                "lesson": saved,
                "details": [],
            }
        saved = save_feedback_entry(payload)
        reply_text = f"Saved learned note [{saved['id']}] for future Sentinel/Archivist runs: \"{saved['note']}\""
        append_session_message(
            session_id,
            {
                "id": f"a-{uuid.uuid4().hex[:8]}",
                "role": "assistant",
                "text": reply_text,
                "details": [],
                "report_filename": None,
                "audit_id": audit_id,
                "status": "done",
                "timestamp": now_str,
            },
        )
        return {
            "session_id": session_id,
            "audit_id": audit_id,
            "reply": reply_text,
            "action": "feedback_saved",
            "feedback": saved,
            "details": [],
        }

    # 3. Strict link-gated routing: audit ONLY if a URL/host link is present; else deterministic pre-router -> LLM chat
    target_url = extract_target_link(msg)
    if target_url is None:
        decision = route_chat(msg, session_has_findings=session_has_findings)
        if decision.route != "llm":
            append_session_message(
                session_id,
                {
                    "id": f"a-{uuid.uuid4().hex[:8]}",
                    "role": "assistant",
                    "text": decision.reply or "",
                    "details": [],
                    "report_filename": None,
                    "audit_id": audit_id,
                    "status": "done",
                    "timestamp": now_str,
                },
            )
            return {
                "session_id": session_id,
                "audit_id": audit_id,
                "intent": "chat",
                "reply": decision.reply or "",
                "action": "chat_reply",
                "backend": "deterministic_router",
                "router": decision.route,
                "latency_ms": 0.0,
                "details": [],
            }

        if not broker.run_lock.acquire(blocking=False):
            busy_text = "Another LLM task is active (concurrency=1). Please retry in a moment."
            append_session_message(
                session_id,
                {"id": f"a-{uuid.uuid4().hex[:8]}", "role": "assistant", "text": busy_text, "details": [], "report_filename": None, "audit_id": audit_id, "status": "done", "timestamp": now_str},
            )
            return {"session_id": session_id, "audit_id": audit_id, "intent": "chat", "reply": busy_text, "action": "busy", "details": []}

        try:
            with SESSIONS_LOCK:
                sess_now = SESSIONS.get(session_id)
                prior_msgs = list(sess_now["messages"][:-1]) if sess_now else []
                sess_findings = list(sess_now.get("findings") or []) if sess_now else []
                if sess_now is not None:
                    sess_now["running"] = True

            local_host = get_local_hostname()
            system_content = (
                f"{CHAT_SYSTEM_PROMPT} "
                f"Local system hostname: {local_host}. Session timezone: {session_tz}. Local time: {get_formatted_server_time()}. "
                f"{untrusted.PROMPT_NOTE}"
            )
            if sess_findings:
                sanitized_findings_ctx = [
                    {
                        "id": f.get("id"),
                        "category": f.get("category"),
                        "severity": f.get("severity"),
                        "headers": untrusted.sanitize_headers(f.get("headers") or {}),
                        "evidence": untrusted.clean_remote_text(f.get("evidence_summary") or "", 140),
                    }
                    for f in sess_findings[:5]
                ]
                system_content += " " + untrusted.wrap_untrusted(
                    "session_findings",
                    json.dumps(sanitized_findings_ctx, ensure_ascii=False),
                    600,
                )
            if any(k in low for k in ("location", "where am i", "which city", "my city", "geolocation", "region")):
                client_ip = request.client.host if request.client else None
                geo = resolve_approximate_location(client_ip=client_ip)
                system_content += f" {geo['note']}"

            # Include up to the last 6 prior user/assistant turns from this session only, bounded for n_ctx=2048
            history_turns: list[dict[str, str]] = []
            char_budget = 2200
            for prev in reversed(prior_msgs):
                if len(history_turns) >= 6:
                    break
                role = prev.get("role")
                text_val = str(prev.get("text") or "").strip()
                if role in ("user", "assistant") and text_val and prev.get("status") != "running":
                    cleaned_turn = re.sub(r"</?untrusted_[^>]*>", "", text_val)
                    cleaned_turn = redact_untrusted_text(cleaned_turn).replace("<", "&lt;").replace(">", "&gt;")
                    cleaned_turn = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", cleaned_turn).strip()
                    clipped = cleaned_turn if len(cleaned_turn) <= 400 else cleaned_turn[:400] + "..."
                    if char_budget - len(clipped) < 0 and history_turns:
                        break
                    char_budget -= len(clipped)
                    history_turns.append({"role": role, "content": clipped})
            history_turns.reverse()

            llm_messages: list[dict[str, str]] = [{"role": "system", "content": system_content}]
            llm_messages.extend(history_turns)
            llm_messages.append({"role": "user", "content": msg[:1200]})

            t0 = time.perf_counter()
            llm = broker.get_resident_llm()
            if not llm._ensure_loaded():
                raise HTTPException(status_code=503, detail=f"Local GGUF model not loaded at {llm.model_path}.")

            is_bullet_req = detect_bullet_count(msg) is not None
            if is_bullet_req:
                llm_messages[0]["content"] += " Write concise single-sentence bullets (max 20 words per bullet)."
            chat_kwargs: dict[str, Any] = {
                "messages": llm_messages,
                "max_tokens": 512 if is_bullet_req else 384,
                "temperature": 0.65,
                "top_p": 0.9,
                "repeat_penalty": 1.1,
            }
            chat_grammar = _grammar(grammar_text_for_message(msg))
            if chat_grammar is not None:
                chat_kwargs["grammar"] = chat_grammar
            output = llm._llm.create_chat_completion(**chat_kwargs)
            reply_text = str(output["choices"][0]["message"]["content"] or "").strip()
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        finally:
            with SESSIONS_LOCK:
                if session_id in SESSIONS:
                    SESSIONS[session_id]["running"] = False
            broker.run_lock.release()

        append_session_message(
            session_id,
            {
                "id": f"a-{uuid.uuid4().hex[:8]}",
                "role": "assistant",
                "text": reply_text,
                "details": [],
                "report_filename": None,
                "audit_id": audit_id,
                "status": "done",
                "timestamp": now_str,
            },
        )
        return {
            "session_id": session_id,
            "audit_id": audit_id,
            "intent": "chat",
            "reply": reply_text,
            "action": "chat_reply",
            "backend": "qwen05b_gguf",
            "router": decision.route,
            "latency_ms": latency_ms,
            "details": [],
        }

    # 4. Scope gate before ANY outbound request or worker start
    scope_dec = scope.check_url(target_url)
    try:
        get_audit_log().scope_decision(audit_id, target_url, scope_dec.allowed, scope_dec.reason, scope_dec.authorization)
    except Exception as exc:
        if scope.mode() == "strict":
            raise HTTPException(status_code=500, detail=f"Audit log error (strict fail-closed): {exc}") from exc
    if not scope_dec.allowed:
        with SESSIONS_LOCK:
            s_now = SESSIONS.get(session_id)
            if s_now is not None:
                s_now["running"] = False
        append_session_message(
            session_id,
            {
                "id": f"a-{uuid.uuid4().hex[:8]}",
                "role": "assistant",
                "text": scope_dec.reason,
                "details": [],
                "report_filename": None,
                "audit_id": audit_id,
                "status": "done",
                "timestamp": now_str,
            },
        )
        return {
            "session_id": session_id,
            "audit_id": audit_id,
            "intent": "audit",
            "action": "scope_refused",
            "reply": scope_dec.reason,
            "details": [],
        }

    # 5. Link found & in-scope -> automatically enable probe + run full Sentinel -> Auditor pipeline
    learned_preview = find_matching_feedback(f"{target_url}\n{msg}")

    if not broker.run_lock.acquire(blocking=False):
        busy_text = "Another sequential pipeline run is active (concurrency=1). Please wait."
        append_session_message(
            session_id,
            {"id": f"a-{uuid.uuid4().hex[:8]}", "role": "assistant", "text": busy_text, "details": [], "report_filename": None, "audit_id": audit_id, "status": "done", "timestamp": now_str},
        )
        return {"session_id": session_id, "audit_id": audit_id, "intent": "audit", "reply": busy_text, "action": "busy", "details": []}

    assistant_msg_id = f"a-{uuid.uuid4().hex[:8]}"
    fb_note = f" (injecting {len(learned_preview)} learned note(s))" if learned_preview else ""
    mode_bits = ["Probe=ON", f"Profile={req.scan_profile}"]
    if req.deep_think:
        mode_bits.append("DeepThink")
    mode_str = f" [{' · '.join(mode_bits)}]"
    reply_text = f"Auditing {target_url}{mode_str}{fb_note}..."

    append_session_message(
        session_id,
        {"id": assistant_msg_id, "role": "assistant", "text": reply_text, "details": [], "report_filename": None, "audit_id": audit_id, "status": "running", "timestamp": now_str},
    )

    threading.Thread(
        target=_live_worker,
        args=(session_id, target_url, None, req.deep_think, True, assistant_msg_id, req.scan_profile),
        daemon=True,
    ).start()

    return {
        "session_id": session_id,
        "audit_id": audit_id,
        "intent": "audit",
        "scan_profile": req.scan_profile,
        "message_id": assistant_msg_id,
        "reply": reply_text,
        "action": "started_live",
        "target_url": target_url,
        "details": [],
    }
