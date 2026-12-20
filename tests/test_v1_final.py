import ipaddress, json, sqlite3
import pytest
try:
    from app import scope, format_grammars as fg, coverage, audit_log, verify_domain as vd
except ImportError:
    import scope, format_grammars as fg, coverage, audit_log, verify_domain as vd


# ---------- grammars ----------
@pytest.mark.parametrize("msg,n", [
    ("Summarize the findings in exactly 4 bullets.", 4),
    ("Give me a 4-bullet executive summary of the findings.", 4),
    ("In 4 bullets: what should I fix first?", 4),
    ("Summarize the CORS risk in exactly 4 flat bullets (no nesting).", 4),
    ("give me three bullet points", 3),
    ("What does HSTS do?", None),
    ("Summarize in 40 bullets", None),
])
def test_detect_bullets(msg, n):
    assert fg.detect_bullet_count(msg) == n


def test_grammar_text():
    g = fg.grammar_text_for_message("exactly 4 bullets")
    assert g.splitlines()[0] == "root ::= line line line line" and 'line ::= "- " text' in g
    assert fg.grammar_text_for_message("hello") == fg.ASCII_GRAMMAR
    assert r"\x20-\x7E" in fg.ASCII_GRAMMAR and "\u4e00" not in fg.ASCII_GRAMMAR


def test_grammar_compiles_with_llama_cpp():
    llama_cpp = pytest.importorskip("llama_cpp")
    for text in (fg.ASCII_GRAMMAR, fg.bullets_grammar(4), fg.bullets_grammar(2)):
        llama_cpp.LlamaGrammar.from_string(text)   # raises on a syntax error


# ---------- coverage ----------
def test_coverage_states_limits():
    sec = coverage.coverage_section(tier2_used=True, authorization="SOW-1", scope_mode="strict")
    txt = " ".join(t for _, t in coverage.coverage_lines(sec))
    assert "Port scanning" in txt and "absence of a finding" in txt and "SOW-1" in txt
    assert "Model commentary (unverified)" in txt
    assert "Active scanners were enabled" not in txt


def test_coverage_active_changes_statement():
    sec = coverage.coverage_section(scan_profile="active", active_enabled=True)
    txt = " ".join(t for _, t in coverage.coverage_lines(sec))
    assert "Active scanners were enabled" in txt and "Only passive requests" not in txt


def test_coverage_docx_if_available():
    docx = pytest.importorskip("docx")
    d = docx.Document()
    coverage.add_to_docx(d, coverage.coverage_section())
    assert any("Not covered" in p.text for p in d.paragraphs)


# ---------- audit log ----------
def test_audit_log_roundtrip_and_tamper(tmp_path):
    p = str(tmp_path / "a.sqlite3")
    log = audit_log.AuditLog(p)
    log.scan_started("AUD-1", "s1", "http://127.0.0.1:8099/", "passive", "dev")
    log.scope_decision("AUD-1", "http://127.0.0.1:8099/", True, "dev mode: loopback target", "SOW-1")
    audit_log.bind("AUD-1")
    log.request_current("GET", "http://127.0.0.1:8099/", 200)
    log.scan_finished("AUD-1", "Low risk: Plaintext HTTP", "low", {"low": 1}, "r.docx")
    ev = log.export("AUD-1")
    assert [e["event"] for e in ev] == ["scan_started", "scope_decision", "request", "scan_finished"]
    assert ev[1]["authorization"] == "SOW-1" and ev[2]["status"] == 200
    assert log.verify_chain() == (True, None)
    with pytest.raises(sqlite3.DatabaseError):
        log.db.execute("UPDATE events SET payload='x' WHERE id=1")
    with pytest.raises(sqlite3.DatabaseError):
        log.db.execute("DELETE FROM events WHERE id=1")
    raw = sqlite3.connect(p, isolation_level=None)          # attacker with file access drops the trigger
    raw.execute("DROP TRIGGER events_no_update")
    raw.execute("UPDATE events SET payload='{\"allowed\": true, \"tampered\": 1}' WHERE id=2")
    ok, bad = audit_log.AuditLog(p).verify_chain()
    assert ok is False and bad == 2


# ---------- scope expiry / authorization ----------
def res(m):
    def r(host, port):
        if host not in m:
            raise OSError("nx")
        return [ipaddress.ip_address(x) for x in m[host]]
    return r


def test_expired_and_malformed_entries_ignored(tmp_path, monkeypatch):
    f = tmp_path / "al.json"
    f.write_text(json.dumps([
        {"target": "a.com", "verified": True, "expires": "2999-01-01T00:00:00+00:00", "contract": "SOW-A"},
        {"target": "b.com", "verified": True, "expires": "2000-01-01T00:00:00+00:00"},
        {"target": "c.com", "verified": True, "expires": "not-a-date"},
        {"target": "d.com", "verified": False}]))
    got = [e["target"] for e in scope.load_allowlist(str(f))]
    assert got == ["a.com"]
    d = scope.check_url("https://a.com/", allowlist=scope.load_allowlist(str(f)),
                        resolver=res({"a.com": ["93.184.216.34"]}), scope_mode="strict")
    assert d.allowed and d.authorization == "SOW-A"


# ---------- domain verification ----------
def test_verify_http_flow(tmp_path):
    pend, allow = str(tmp_path / "p.json"), str(tmp_path / "a.json")
    ch = vd.new_challenge("Customer.com.", "SOW-9", "rohit", pending_path=pend)
    assert ch["dns"]["name"] == "_trinetra-verify.customer.com" and ch["http"]["url"].endswith(vd.WELL_KNOWN)
    bad = vd.verify_and_add("customer.com", allowlist_path=allow, pending_path=pend, fetch=lambda d: "wrong",
                            txt_lookup=lambda n: [])
    assert bad["verified"] is False
    ok = vd.verify_and_add("customer.com", allowlist_path=allow, pending_path=pend,
                           fetch=lambda d: ch["token"], txt_lookup=lambda n: [])
    assert ok["verified"] and ok["method"] == "http" and ok["targets"] == ["customer.com"]
    entries = scope.load_allowlist(allow)
    assert entries[0]["contract"] == "SOW-9" and entries[0]["method"] == "http" and entries[0]["expires"]
    d = scope.check_url("https://customer.com/", allowlist=entries, resolver=res({"customer.com": ["93.184.216.34"]}),
                        scope_mode="strict")
    assert d.allowed and d.authorization == "SOW-9"
    assert vd.verify_and_add("customer.com", allowlist_path=allow, pending_path=pend)["verified"] is False  # consumed


def test_subdomains_need_dns(tmp_path):
    pend, allow = str(tmp_path / "p.json"), str(tmp_path / "a.json")
    ch = vd.new_challenge("customer.com", "SOW-9", pending_path=pend)
    r = vd.verify_and_add("customer.com", include_subdomains=True, allowlist_path=allow, pending_path=pend,
                          fetch=lambda d: ch["token"], txt_lookup=lambda n: [])
    assert r["verified"] is False and "DNS" in r["reason"]
    r = vd.verify_and_add("customer.com", include_subdomains=True, allowlist_path=allow, pending_path=pend,
                          fetch=lambda d: "", txt_lookup=lambda n: [f"trinetra-verify={ch['token']}"])
    assert r["verified"] and r["targets"] == ["customer.com", "*.customer.com"]
    assert vd.revoke("customer.com", allowlist_path=allow) is True and scope.load_allowlist(allow) == []


@pytest.mark.parametrize("bad", ["http://customer.com", "customer.com/path", "10.0.0.1", "localhost", "*.customer.com", ""])
def test_domain_validation(bad):
    with pytest.raises(ValueError):
        vd.normalize_domain(bad)


def test_challenge_requires_contract_and_default_fetch_refuses_internal(tmp_path):
    with pytest.raises(ValueError):
        vd.new_challenge("customer.com", "", pending_path=str(tmp_path / "p.json"))
    assert vd._default_fetch("intra.customer.com", resolver=res({"intra.customer.com": ["10.0.0.7"]})) == ""


# ---------- external scoring helper ----------
def test_external_score_mapping(tmp_path):
    import importlib.util, pathlib
    root = pathlib.Path(__file__).parent.parent
    cand = [c for c in (root / "bench" / "external_score.py", root / "external_score.py") if c.exists()]
    if not cand:
        pytest.skip("external_score.py not found (expected in bench/)")
    spec = importlib.util.spec_from_file_location("external_score", cand[0])
    es = importlib.util.module_from_spec(spec); spec.loader.exec_module(es)
    zap = tmp_path / "z.json"
    zap.write_text(json.dumps({"site": [{"alerts": [
        {"alert": "Content Security Policy (CSP) Header Not Set", "riskdesc": "Medium (High)", "instances": [{"uri": "http://h:3000/"}]},
        {"alert": "Cookie No HttpOnly Flag", "riskdesc": "Low (Medium)", "instances": [{"uri": "http://h:3000/"}]},
        {"alert": "X-Content-Type-Options Header Missing", "riskdesc": "Low", "instances": [{"uri": "http://h:3000/other"}]}]}]}))
    runs = tmp_path / "runs"; runs.mkdir()
    (runs / "p601_r1.json").write_text(json.dumps({"request": {"id": 601}, "session": {"findings": [
        {"route": "tier1_rules", "category": "Misconfiguration", "severity": "low",
         "title": "Missing security headers", "missing_security_headers": ["Content-Security-Policy"],
         "headers": {"x-frame-options": "SAMEORIGIN"}},
        {"route": "scanner_passive", "category": "CORS", "severity": "medium", "title": "Permissive CORS"},
        {"route": "tier2_llm", "category": "BOLA/IDOR", "severity": "low", "title": "x"}]}}))
    ref = es.zap_reference(str(zap), {"/"})
    got = es.trinetra_cats(str(runs), {601})
    r = es.score(ref, got)
    assert set(ref) == {"CSP", "COOKIE-HTTPONLY"} and r["caught"] == ["CSP"] and r["missed"] == ["COOKIE-HTTPONLY"]
    assert r["extras"] == ["CORS"] and r["extras_medium_plus"] == ["CORS"] and r["recall"] == 0.5
