"""Comprehensive unit & integration tests for TRINETRA.ai (offline, CPU-only)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit_logger import AuditLogger
from app.cve_client import ReadOnlyCVEClient
from app.main import app
from app.rules import run_deterministic_checks
from app.skill_router import SkillRouter, get_distilled_playbook
from ato_agents.agents import process_ato_event
from ato_agents.meko_client import MekoAdapter
from scripts.generate_synthetic_dataset import write_splits
from scripts.index_skills import index_skills_directory


def test_skill_indexer_and_distilled_playbook(tmp_path: Path) -> None:
    skills_root = tmp_path / "skills_repo"
    # Normal OWASP skill
    owasp_dir = skills_root / "anthropic-cybersecurity-skills" / "api-security" / "bola"
    owasp_dir.mkdir(parents=True)
    (owasp_dir / "SKILL.md").write_text(
        "---\nname: OWASP BOLA Triage\ndescription: Check object ownership on API1 endpoints.\n---\n"
        "# OWASP BOLA Triage\n## Prerequisites\n- Authorized API scope\n"
        "## Checklist\n1. Compare token user_id to resource owner_user_id.\n2. Confirm 403 on mismatch.\n",
        encoding="utf-8",
    )

    # Offensive Claude-Red skill (must be tagged lab_only=True)
    red_dir = skills_root / "Claude-Red" / "recon"
    red_dir.mkdir(parents=True)
    (red_dir / "SKILL.md").write_text(
        "# Lab Recon\n## Steps\n1. Enumerate authorized lab scope only.\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "skills.db"
    stats = index_skills_directory(skills_dir=skills_root, db_path=db_path)
    assert stats["total_indexed"] == 2
    assert stats["lab_only_count"] == 1

    # Default search excludes lab_only skills
    res_safe = get_distilled_playbook("BOLA owner_user_id recon", db_path=db_path)
    assert len(res_safe["skill_ids"]) == 1
    assert "anthropic-cybersecurity-skills" in res_safe["skill_ids"][0]
    assert res_safe["estimated_tokens"] < 1200

    # Explicit include_lab_only=True finds Claude-Red
    router = SkillRouter(db_path=db_path)
    res_lab = router.search_skills("recon", repo_filter="Claude-Red", include_lab_only=True)
    assert len(res_lab) == 1
    assert res_lab[0]["lab_only"] is True


def test_cve_client_read_only_and_validation() -> None:
    client = ReadOnlyCVEClient(enabled=False)
    res = client.triage_cve("cve-2024-3094")
    assert res["read_only"] is True
    assert res["source"] == "offline_fallback"
    assert res["data"]["in_kev"] is True

    with pytest.raises(ValueError):
        client.lookup_cve("CVE-BAD; rm -rf /")


def test_audit_logger_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    reports_dir = tmp_path / "reports"
    logger = AuditLogger(db_path=db_path, reports_dir=reports_dir)

    tid = logger.new_trace_id()
    logger.append_stage(tid, "trigger", {"http_summary": "GET /api/v1/orders/1", "scope_id": "test"})
    logger.append_stage(tid, "context", {"skill_ids": ["s1"], "cve_ids": []})
    logger.append_stage(tid, "agent_step", {"backend": "mock", "latency_ms": 1.2, "parsed_output": {"category": "BOLA/IDOR"}})
    logger.append_stage(tid, "expected_scenario", {"affected_asset": "/api/v1/orders/1", "attack_path": "IDOR"})
    logger.record_hitl_verdict(tid, "confirmed", "Verified in staging")

    assert logger.verify_chain()["valid"] is True
    dossier = logger.render_trace_markdown(tid, write_file=True)
    assert Path(dossier["report_path"]).exists()
    assert "VERIFIED" in dossier["markdown"]

    # Tamper with row 1 payload directly in SQLite and verify detection
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE seq_id = 1")
    conn.commit()
    conn.close()

    check = logger.verify_chain()
    assert check["valid"] is False
    assert check["broken_seq_id"] == 1


def test_meko_circuit_breaker_non_blocking_and_datapack_separation(tmp_path: Path) -> None:
    db_path = tmp_path / "ato.db"
    # Point MEKO_ENABLED=true to closed port with tiny timeout; must never block or raise
    adapter = MekoAdapter(
        db_path=db_path,
        meko_enabled=True,
        meko_api_url="http://127.0.0.1:59999",
        timeout_seconds=0.1,
        cb_threshold=2,
        cb_cooldown_sec=30.0,
    )

    # Benign event should NOT write anything into raw_signals
    benign_trace = process_ato_event(
        {
            "event_id": "e1",
            "account_id": "acct-clean",
            "event_type": "login",
            "payload": {"impossible_travel_kmh": 10, "failed_attempts_15m": 0},
        },
        adapter=adapter,
        mode="shared",
    )
    assert benign_trace["decision"] == "allow"
    assert benign_trace["memory_backend"] == "local_fallback"
    sigs, _ = adapter.read_account_signals("acct-clean")
    assert len(sigs) == 0

    # After consecutive unreachable Meko calls, breaker opens and stays fast
    assert adapter.breaker.state == "open"

    # Multi-step ATO chain across LoginAgent -> DeviceAgent -> SupportAgent
    t1 = process_ato_event(
        {
            "event_id": "e2",
            "account_id": "acct-victim",
            "event_type": "login",
            "payload": {"impossible_travel_kmh": 3100, "failed_attempts_15m": 1},
        },
        adapter=adapter,
        mode="shared",
    )
    assert t1["decision"] == "step_up"

    t2 = process_ato_event(
        {
            "event_id": "e3",
            "account_id": "acct-victim",
            "event_type": "device",
            "payload": {"is_new_device": True},
        },
        adapter=adapter,
        mode="shared",
    )
    assert t2["decision"] in ("step_up", "block")
    assert "impossible_travel" in t2["corroborated_signals"]

    t3 = process_ato_event(
        {
            "event_id": "e4",
            "account_id": "acct-victim",
            "event_type": "support",
            "payload": {"action": "mfa_reset", "from_known_device": False},
        },
        adapter=adapter,
        mode="shared",
    )
    assert t3["decision"] == "block"

    promoted = adapter.promote_confirmed_pattern(trace_id=t3["trace_id"], promoted_by="sec-lead")
    assert promoted["source_trace_id"] == t3["trace_id"]


def test_deterministic_rules_benign_lookalike() -> None:
    denied_probe = (
        "METHOD: GET\nPATH: /api/v1/orders/98421\n"
        "AUTH: Bearer [REDACTED] (user_id=1042)\nSTATUS: 403 Forbidden\n"
        "RESPONSE_SUMMARY: {\"error\": \"access_denied\"}"
    )
    res = run_deterministic_checks(denied_probe)
    assert res["recommended_category"] == "Benign/No_Issue"
    assert res["denied_by_server"] is True


def test_fastapi_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("ATO_DB_PATH", str(tmp_path / "ato.db"))
    monkeypatch.setenv("SKILLS_DB_PATH", str(tmp_path / "missing_skills.db"))
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "no_model.gguf"))
    monkeypatch.setenv("MEKO_ENABLED", "false")

    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["hitl_enforced"] is True

    # OWASP Triage endpoint
    triage_resp = client.post(
        "/triage",
        json={
            "http_summary": (
                "METHOD: GET\nPATH: /api/v1/orders/999\n"
                "AUTH: Bearer [REDACTED] (user_id=10, role=customer)\n"
                "STATUS: 200 OK\nRESPONSE_SUMMARY: {\"order_id\": 999, \"owner_user_id\": 88}"
            ),
            "cve_ids": ["CVE-2024-3094"],
        },
    )
    assert triage_resp.status_code == 200
    body = triage_resp.json()
    assert body["triage"]["category"] == "BOLA/IDOR"
    assert body["route"] == "tier1_rules"
    assert isinstance(body["latency_ms"], float)
    assert body["needs_human_review"] is True
    trace_id = body["trace_id"]

    # Record HITL verdict & generate Markdown report
    verdict_resp = client.post(
        f"/traces/{trace_id}/verdict",
        json={"verdict": "confirmed", "reviewer_note": "Confirmed IDOR", "reviewer_id": "rohit"},
    )
    assert verdict_resp.status_code == 200

    report_resp = client.get(f"/traces/{trace_id}/report")
    assert report_resp.status_code == 200
    assert Path(report_resp.json()["report_path"]).exists()

    timeline_resp = client.get(f"/traces/{trace_id}")
    assert timeline_resp.status_code == 200
    assert timeline_resp.json()["chain_integrity"]["valid"] is True

    # Skill search endpoint
    sk_resp = client.get("/skills/search", params={"q": "BOLA"})
    assert sk_resp.status_code == 200
    assert sk_resp.json()["count"] >= 1

    # ATO endpoints
    ato_resp = client.post(
        "/ato/event",
        json={
            "account_id": "acct-api-1",
            "event_type": "login",
            "payload": {"impossible_travel_kmh": 2500, "failed_attempts_15m": 7},
        },
    )
    assert ato_resp.status_code == 200
    ato_data = ato_resp.json()
    assert ato_data["memory_backend"] == "local_fallback"
    assert ato_data["decision"] in ("step_up", "block")

    ato_trace = client.get(f"/ato/traces/{ato_data['trace_id']}")
    assert ato_trace.status_code == 200

    promo = client.post("/ato/patterns/promote", json={"trace_id": ato_data["trace_id"]})
    assert promo.status_code == 200


def test_synthetic_dataset_generation(tmp_path: Path) -> None:
    stats = write_splits(tmp_path)
    assert stats["total"] == 35
    assert (tmp_path / "train.jsonl").exists()
    assert (tmp_path / "val.jsonl").exists()
    assert (tmp_path / "golden_test.jsonl").exists()
    first_line = json.loads((tmp_path / "golden_test.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert first_line["output"]["needs_human_review"] is True


def test_tiered_routing_fast_path_and_llm_escalation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.llm_inference import LocalTriageLLM

    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("ATO_DB_PATH", str(tmp_path / "ato.db"))
    monkeypatch.setenv("SKILLS_DB_PATH", str(tmp_path / "missing_skills.db"))
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("MEKO_ENABLED", "false")

    llm_calls: list[str] = []

    def fake_classify(self, http_summary: str, distilled_playbook: str = "", deterministic_result=None, **kwargs):
        llm_calls.append(http_summary)
        return {
            "backend": "qwen05b_gguf",
            "latency_ms": 12.5,
            "json_valid": True,
            "raw_output": '{"category":"BOLA/IDOR"}',
            "parsed": {
                "category": "BOLA/IDOR",
                "severity_hint": "medium",
                "confidence": "medium",
                "reasoning": "Escalated ambiguous 2xx response.",
                "verification_step": "Check ownership manually.",
                "needs_human_review": True,
            },
        }

    monkeypatch.setattr(LocalTriageLLM, "classify", fake_classify)
    client = TestClient(app)

    # 1. 401/403/404 must hit Tier 1 fast-path and NEVER invoke LLM
    for status in ("401 Unauthorized", "403 Forbidden", "404 Not Found"):
        resp = client.post(
            "/triage",
            json={
                "http_summary": (
                    f"METHOD: GET\nPATH: /api/v1/orders/55\n"
                    f"AUTH: Bearer [REDACTED] (user_id=10)\nSTATUS: {status}\n"
                    'RESPONSE_SUMMARY: {"error": "denied"}'
                )
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["route"] == "tier1_rules"
        assert data["triage"]["category"] == "Benign/No_Issue"

    # 2. Clean caller_id == owner_id must hit Tier 1 fast-path and NEVER invoke LLM
    owner_ok = client.post(
        "/triage",
        json={
            "http_summary": (
                "METHOD: GET\nPATH: /api/v1/orders/55\n"
                "AUTH: Bearer [REDACTED] (user_id=1042, role=customer)\n"
                "STATUS: 200 OK\n"
                'RESPONSE_SUMMARY: {"order_id": 55, "owner_user_id": 1042}'
            )
        },
    )
    assert owner_ok.status_code == 200
    assert owner_ok.json()["route"] == "tier1_rules"
    assert owner_ok.json()["triage"]["category"] == "Benign/No_Issue"
    assert len(llm_calls) == 0

    # 3. Ambiguous 2xx without ownership fields must escalate to tier2_llm
    ambig = client.post(
        "/triage",
        json={
            "http_summary": (
                "METHOD: GET\nPATH: /api/v1/records/7712\n"
                "AUTH: Bearer [REDACTED] (user_id=1042, role=user)\n"
                "STATUS: 200 OK\n"
                'RESPONSE_SUMMARY: {"record_id": 7712, "note": "shared"}'
            )
        },
    )
    assert ambig.status_code == 200
    ambig_data = ambig.json()
    assert ambig_data["route"] == "tier2_llm"
    assert ambig_data["latency_ms"] == 12.5
    assert len(llm_calls) == 1


def test_tier1_public_static_html_and_skill_filtering(tmp_path: Path) -> None:
    from app.rules import evaluate_tier1_gate

    # Public static/HTML 200 OK without leaks hits Tier 1 benign fast-path
    for path, ct in [("/", "text/html; charset=utf-8"), ("/login.php", "text/html"), ("/robots.txt", "text/plain"), ("/favicon.ico", "text/plain")]:
        snip = (
            f"METHOD: GET\nPATH: {path}\nAUTH: none\nSTATUS: 200 OK\n"
            f"RESPONSE_HEADERS: server: nginx/1.31.10 | content-type: {ct}\n"
            'RESPONSE_SUMMARY: {"content_snippet": "<html>Welcome</html>"}'
        )
        res = evaluate_tier1_gate(snip)
        assert res is not None and res["category"] == "Benign/No_Issue"

    # Public path WITH stack trace or PII must NOT hit benign fast-path
    leaked = (
        "METHOD: GET\nPATH: /login.php\nAUTH: none\nSTATUS: 200 OK\n"
        "RESPONSE_HEADERS: content-type: text/html\n"
        'RESPONSE_SUMMARY: Traceback (most recent call last): "password_hash": "$2b$12$..."'
    )
    res_leaked = evaluate_tier1_gate(leaked)
    assert res_leaked is not None and res_leaked["category"] == "Misconfiguration"

    # SkillRouter filters out CJK skills & drops unrelated generic HTTP queries
    skills_root = tmp_path / "skills_repo"
    zh_dir = skills_root / "reverse-skill" / "web" / "robots"
    zh_dir.mkdir(parents=True)
    (zh_dir / "SKILL.md").write_text(
        "# 任意文件读取与反序列化\n## Steps\n1. 测试反序列化漏洞。\n",
        encoding="utf-8",
    )
    jwt_dir = skills_root / "anthropic-cybersecurity-skills" / "auth" / "jwt"
    jwt_dir.mkdir(parents=True)
    (jwt_dir / "SKILL.md").write_text(
        "# JWT HS256 RS256 Auth Audit\n## Steps\n1. Verify JWT signature algorithm.\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "skills.db"
    index_skills_directory(skills_dir=skills_root, db_path=db_path)

    # Generic landing page query should NOT pull Chinese skill or unrelated JWT skill
    pb = get_distilled_playbook(
        "METHOD: GET\nPATH: /\nAUTH: none\nSTATUS: 200 OK\nRESPONSE_HEADERS: content-type: text/html",
        db_path=db_path,
    )
    assert pb["skill_ids"] == []
    assert pb["distilled_text"] == ""


def test_docx_audit_report_generator(tmp_path: Path) -> None:
    from docx import Document
    from app.report_generator import generate_audit_docx

    out_docx = tmp_path / "audit_sample.docx"
    findings = [
        {
            "id": "F-01",
            "url": "https://lab.example.invalid/api/v1/orders/98421",
            "reachable": True,
            "http_status": 200,
            "headers": {"content-type": "application/json"},
            "body_preview": '{"order_id": 98421, "owner_user_id": 8810}',
            "route": "tier1_rules",
            "category": "BOLA/IDOR",
            "severity": "high",
            "confidence": "high",
            "triage_ms": 0.95,
            "json_valid": True,
            "reasoning": "Caller user_id=1042 retrieved order owned by 8810.",
            "exploit_analysis": "Attacker enumerates order IDs to read foreign customer orders.",
            "remediation": ["Enforce owner_user_id == current_user.id in SQL filter"],
            "verification_check": "Confirm HTTP 403/404 for cross-user order access.",
        },
        {
            "id": "F-02",
            "url": "https://lab.example.invalid/robots.txt",
            "reachable": True,
            "http_status": 200,
            "route": "tier1_rules",
            "category": "Benign/No_Issue",
            "severity": "info",
            "triage_ms": 0.42,
            "json_valid": True,
            "reasoning": "Public static robots.txt with no sensitive leaks.",
        },
        {
            "id": "F-03",
            "url": "http://timeout.example.invalid/",
            "reachable": False,
            "error": "ConnectTimeout: timed out",
        },
    ]

    result_path = generate_audit_docx(
        scan_meta={
            "target": "lab.example.invalid",
            "timestamp": "2026-12-19 15:22:00 UTC",
            "scope": "Read-Only Low-Rate HTTP Audit",
            "engine": "TRINETRA.ai v1.0-distill",
        },
        findings=findings,
        output_path=out_docx,
    )
    assert result_path.exists()
    assert result_path.stat().st_size > 5000

    doc = Document(str(result_path))
    all_text = "\n".join(p.text for p in doc.paragraphs)
    table_text = "\n".join(
        cell.text
        for tbl in doc.tables
        for row in tbl.rows
        for cell in row.cells
    )
    combined = all_text + "\n" + table_text
    assert "TRINETRA.ai Security Audit Report" in combined
    assert "BOLA/IDOR" in combined
    assert "Unreachable / Scan Incomplete" in combined
    assert "ConnectTimeout: timed out" in combined
    assert "Enforce owner_user_id == current_user.id" in combined
