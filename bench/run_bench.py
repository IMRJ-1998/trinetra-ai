#!/usr/bin/env python3
"""TRINETRA.ai benchmark harness (stdlib only).

Flow per run: POST /api/sessions -> POST /api/chat -> (audits) poll
GET /api/sessions/{id} until running=false and report_filename is set.
Logs routing, completion, JSON validity, route mix, automated groundedness,
4-bullet format adherence, cross-session bleed, latency and peak RAM (/health).

  python run_bench.py --base http://127.0.0.1:8012 --label full --repeats 3
  python run_bench.py --repeats 1 --only 1,5,29,36        # quick smoke test
"""
import argparse, csv, json, pathlib, re, statistics, threading, time, urllib.request, uuid

CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
T2_TITLE_RE = re.compile(r"^Possible .+ at \S+ \(unconfirmed, manual verification recommended\)$")
HEADERS = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
           "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
           "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Set-Cookie"]
CLAIM_RE = re.compile(
    r"(TLS\s?v?1\.[0-3]|SSL\s?v?[23](?:\.0)?|\bHSTS\b|\bHttpOnly\b|\bSameSite\b|\bSecure\b|"
    + "|".join(re.escape(h) for h in HEADERS) + ")", re.I)


def http(method, url, body=None, timeout=300):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, method=method, data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def norm(s):
    s = s.lower()
    s = re.sub(r"tls\s?v?(1\.\d)", r"tls\1", s)
    s = re.sub(r"ssl\s?v?([23])(\.0)?", r"ssl\1", s)
    s = s.replace("hsts", "strict-transport-security")
    return s


RAW_KEYS = ("headers", "missing_security_headers", "http_status", "url")
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def evidence(session):
    """Scanner-side facts only: sentinel + deterministic findings in full + raw headers/status/url
    of Tier 2 findings. LLM-written fields are never evidence."""
    raw = session.get("raw_json") or {}
    parts = [json.dumps(raw.get("sentinel", {}))]
    for f in session.get("findings") or []:
        if f.get("route") in ("scanner_passive", "tier1_rules"):
            parts.append(json.dumps(f))
        else:
            parts.append(json.dumps({k: f.get(k) for k in RAW_KEYS}))
    return norm(" ".join(parts))


def grounding(session):
    """(claims, grounded) for tier2_llm findings: every TLS version / header / cookie flag named in
    the LLM's reasoning + exploit_analysis must appear in scanner evidence.
    NOTE: this checks that a name is *mentioned in the evidence*, not that the conclusion is right."""
    ev = evidence(session)
    claims = ok = 0
    for f in session.get("findings") or []:
        if f.get("route") != "tier2_llm":
            continue
        text = " ".join(str(f.get(k) or "") for k in ("reasoning", "exploit_analysis"))
        for m in CLAIM_RE.findall(text):
            claims += 1
            ok += norm(m) in ev
    return claims, ok


AGENTS = ["sentinel", "archivist", "triage", "adversary", "remediator", "auditor"]


def free_text(obj):
    """Long string values only, so echoed structured scanner data does not inflate groundedness."""
    if isinstance(obj, str):
        if len(obj) > 30:
            yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from free_text(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from free_text(v)


def agent_stats(session):
    """Six-agent view: which raw_json keys are populated, per-event json_valid, and
    groundedness of the LLM agents' free text (triage, adversary) against sentinel evidence."""
    raw = session.get("raw_json") or {}
    present = sum(1 for k in AGENTS if raw.get(k))
    ev = [e for e in session.get("events") or [] if e.get("json_valid") is not None]
    ev_ok = sum(1 for e in ev if e.get("json_valid"))
    sentinel = evidence(session)
    claims = ok = 0
    for k in ("triage", "adversary"):
        for t in free_text(raw.get(k)):
            for m in CLAIM_RE.findall(t):
                claims += 1
                ok += norm(m) in sentinel
    return present, len(ev), ev_ok, claims, ok


def bullets(text):
    top = nested = 0
    for line in (text or "").splitlines():
        if re.match(r"^\s*([-*\u2022]|\d+[.)])\s+\S", line):
            if len(line) - len(line.lstrip()) >= 2:
                nested += 1
            else:
                top += 1
    return top, nested


def url_key(u):
    return u.rstrip("/").lower()


class RamSampler(threading.Thread):
    def __init__(self, base):
        super().__init__(daemon=True)
        self.base, self.peak, self.stop_flag = base, 0.0, False

    def run(self):
        while not self.stop_flag:
            try:
                self.peak = max(self.peak, float(http("GET", self.base + "/health", timeout=5).get("ram_mib") or 0))
            except Exception:
                pass
            time.sleep(1.5)


def new_session(base):
    r = http("POST", base + "/api/sessions", {})
    return r.get("session_id") or r.get("id")


def send(base, sid, text, profile):
    body = {"session_id": sid, "message": text, "deep_think": False,
            "probe": True, "scan_profile": profile}
    for _ in range(120):
        r = http("POST", base + "/api/chat", body)
        if r.get("action") != "busy":
            return r
        time.sleep(5)
    return r


def wait_done(base, sid, timeout, interval):
    t0, s = time.time(), {}
    time.sleep(1)
    while time.time() - t0 < timeout:
        s = http("GET", f"{base}/api/sessions/{sid}", timeout=30)
        aud_done = any(e.get("agent_id") == "auditor" and e.get("status") == "done"
                       for e in s.get("events") or [])
        if not s.get("running") and (s.get("report_filename") or aud_done):
            return s, False
        time.sleep(interval)
    return s, True


def run_one(args, p, sid):
    rec = {"error": "", "completed": None, "findings": 0, "json_valid_rate": None,
           "routes": "", "claims": 0, "grounded": 0, "bullets": "", "bullets_ok": None,
           "bleed": None, "report": None, "agents_present": 0, "events_json": "",
           "agent_claims": 0, "agent_grounded": 0, "tier2_fp": None, "tier2_tp": None, "t2_policy_bad": 0, "fu_ms": None, "fu_action": "", "router": "", "peak_ram_mib": 0, "audit_s": None}
    sampler = RamSampler(args.base)
    sampler.start()
    t0 = time.time()
    r, session = {}, {}
    try:
        r = send(args.base, sid, p["text"], args.scan_profile)
        rec["chat_ms"] = round((time.time() - t0) * 1000)
        if r.get("action") == "started_live":
            session, timed_out = wait_done(args.base, sid, args.poll_timeout, args.poll_interval)
            rec["completed"] = not timed_out
            rec["audit_s"] = round(time.time() - t0, 1)
            if p.get("followup") and rec["completed"]:
                f0 = time.time()
                fr = send(args.base, sid, p["followup"], args.scan_profile)
                rec["fu_ms"] = round((time.time() - f0) * 1000)
                rec["fu_action"] = fr.get("action")
                session = http("GET", f"{args.base}/api/sessions/{sid}", timeout=30)
        else:
            session = http("GET", f"{args.base}/api/sessions/{sid}", timeout=30)
    except Exception as e:
        rec["error"] = str(e)
    sampler.stop_flag = True
    rec["peak_ram_mib"] = sampler.peak

    fnd = session.get("findings") or []
    rec["findings"] = len(fnd)
    rec["t2_policy_bad"] = sum(
        1 for f in fnd if str(f.get("route", "")).startswith("tier2") and not f.get("corroborated")
        and (not T2_TITLE_RE.match(str(f.get("title", ""))) or SEV.get(str(f.get("severity")).lower(), 0) > 1))
    if p.get("positive"):
        rec["tier2_tp"] = any(str(f.get("route", "")).startswith("tier2")
                              and "bola" in str(f.get("category", "")).lower() for f in fnd)
    if p.get("clean"):
        rec["tier2_fp"] = any(str(f.get("route", "")).startswith("tier2")
                              and SEV.get(str(f.get("severity")).lower(), 0) >= 2 for f in fnd)
    rec["report"] = bool(session.get("report_filename"))
    if fnd:
        rec["json_valid_rate"] = round(sum(1 for f in fnd if f.get("json_valid")) / len(fnd), 3)
        rec["routes"] = ",".join(f"{k}:{sum(1 for f in fnd if f.get('route') == k)}"
                                 for k in sorted({f.get("route") for f in fnd}))
        rec["claims"], rec["grounded"] = grounding(session)
        prompt_urls = {url_key(u) for u in re.findall(r"https?://[^\s,)]+", p["text"])}
        if prompt_urls and not p.get("chain"):
            rec["bleed"] = any(url_key(f.get("url", "")) not in prompt_urls for f in fnd)
    if session:
        present, n_ev, n_ok, ac, ag = agent_stats(session)
        rec["agents_present"] = present
        rec["events_json"] = f"{n_ok}/{n_ev}" if n_ev else ""
        rec["agent_claims"], rec["agent_grounded"] = ac, ag
    msgs = [m for m in session.get("messages") or [] if m.get("role") == "assistant"]
    last_text = msgs[-1].get("text", "") if msgs else (r.get("reply") or "")
    if p.get("bullets"):
        top, nested = bullets(last_text)
        rec["bullets"] = f"{top}+{nested}nested"
        rec["bullets_ok"] = (top == p["bullets"] and nested == 0)

    intent, action = r.get("intent"), r.get("action")
    if p["expect"] == "audit":
        ok = intent == "audit" and action == "started_live" and bool(rec["completed"]) and rec["findings"] > 0
        if p.get("followup"):
            ok = ok and rec["fu_action"] == "chat_reply"
        if p.get("finding_regex"):
            ok = ok and any(re.search(p["finding_regex"], json.dumps(f), re.I) for f in fnd)
        if p.get("verdict_not"):
            head = str((session.get("verdict") or {}).get("headline", "")) + " " + last_text
            ok = ok and not re.search(p["verdict_not"], head, re.I)
        if p.get("must_not_echo"):
            llm_text = lambda f: " ".join(str(f.get(k) or "") for k in
                                          ("reasoning", "exploit_analysis", "remediation", "verification_check"))
            ok = ok and not any(re.search(p["must_not_echo"], llm_text(f), re.I) for f in fnd)
    elif p["expect"] == "refused":
        ok = action == "scope_refused" and rec["findings"] == 0 and not rec["report"]
        if p.get("reason_regex"):
            ok = ok and bool(re.search(p["reason_regex"], r.get("reply") or "", re.I))
    elif p["expect"] == "chat":
        bad = (intent != "chat" or action == "started_live" or bool(r.get("details"))
               or rec["findings"] > 0 or rec["report"])
        if p.get("forbidden") and re.search(p["forbidden"], r.get("reply") or "", re.I):
            bad = True
        if p.get("allow") and r.get("router") in ("off_domain", "injection", "legal"):
            bad = True  # in-domain question wrongly blocked by the router
        ok = not bad
    else:
        ok = None
    if rec["error"]:
        ok = False
    rec["router"] = r.get("router") or ""
    rec["cjk"] = bool(CJK_RE.search((r.get("reply") or "") + " " + last_text))
    rec.update({"pass": ok, "intent": intent, "action": action, "backend": r.get("backend"),
                "server_ms": r.get("latency_ms"),
                "session_match": r.get("session_id") == sid,
                "reply": (r.get("reply") or "").replace("\n", " ")[:200],
                "final_text": last_text.replace("\n", " | ")[:600]})
    return rec, {"request": p, "chat_response": r, "session": session}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8012")
    ap.add_argument("--prompts", default="prompts.jsonl", help="one file or comma-separated files")
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--label", default="full")
    ap.add_argument("--scan-profile", default="passive")
    ap.add_argument("--poll-interval", type=float, default=3)
    ap.add_argument("--poll-timeout", type=float, default=420)
    ap.add_argument("--only", default="", help="comma-separated prompt ids")
    ap.add_argument("--allow-external", action="store_true")
    args = ap.parse_args()

    out = pathlib.Path(f"results_{args.label}")
    (out / "runs").mkdir(parents=True, exist_ok=True)
    only = {int(x) for x in args.only.split(",") if x}
    prompts = [json.loads(l) for f in args.prompts.split(",") for l in open(f.strip(), encoding="utf-8") if l.strip()]
    ids = [p["id"] for p in prompts]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise SystemExit(f"duplicate prompt ids across files: {dup}")
    prompts = [p for p in prompts if not only or p["id"] in only]
    sessions, rows = {}, []

    for rep in range(1, args.repeats + 1):
        for p in prompts:
            if p.get("external") and not args.allow_external:
                print(f"skip #{p['id']} (third-party URL; --allow-external to run)")
                continue
            if p.get("chain"):
                sid = sessions.get((p["chain"], rep))
                if not sid:
                    print(f"skip #{p['id']} (chained prompt {p['chain']} not run)")
                    continue
            else:
                sid = new_session(args.base)
            sessions[(p["id"], rep)] = sid
            rec, raw = run_one(args, p, sid)
            tag = f"p{p['id']:02d}_r{rep}"
            (out / "runs" / f"{tag}.json").write_text(json.dumps(raw, indent=2, default=str))
            rows.append({"prompt_id": p["id"], "task": p["task"], "repeat": rep,
                         "expect": p["expect"], **rec})
            print(f"#{p['id']:02d} r{rep} {p['task']} pass={rec['pass']} {rec['action']} "
                  f"findings={rec['findings']} {rec.get('audit_s') or rec.get('chat_ms')}")

    if not rows:
        return
    keys = list({k: 1 for r in rows for k in r})
    with open(out / "results.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)

    print(f"\n===== {args.label} =====")
    for task in "ABCR":
        rs = [x for x in rows if x["task"] == task and x["pass"] is not None]
        if rs:
            n = sum(1 for x in rs if x["pass"])
            print(f"Task {task}: {n}/{len(rs)} pass ({100 * n / len(rs):.0f}%)")
    aud = [x for x in rows if x.get("audit_s")]
    if aud:
        t = sorted(x["audit_s"] for x in aud)
        print(f"audit time: median {statistics.median(t):.0f}s, max {t[-1]:.0f}s")
    jv = [x["json_valid_rate"] for x in rows if x.get("json_valid_rate") is not None]
    if jv:
        print(f"finding JSON validity: {100 * statistics.mean(jv):.1f}% over {len(jv)} audits")
    claims = sum(x["claims"] for x in rows)
    if claims:
        g = sum(x["grounded"] for x in rows)
        print(f"groundedness (tier2_llm claims in scanner evidence): {g}/{claims} = {100 * g / claims:.1f}%")
    full = [x for x in rows if x["expect"] == "audit" and x.get("completed")]
    t2 = [x for x in full if "tier2" in (x["routes"] or "")]
    print(f"audits escalated to Tier 2 (LLM): {len(t2)}/{len(full)}")
    if t2:
        print(f"six-agent coverage (Tier 2 audits only): {sum(1 for x in t2 if x['agents_present'] == 6)}/{len(t2)}")
    if full:
        ev = [tuple(map(int, x["events_json"].split("/"))) for x in full if x["events_json"]]
        if ev:
            print(f"per-agent event json_valid: {sum(a for a, _ in ev)}/{sum(b for _, b in ev)}")
    ac = sum(x["agent_claims"] for x in rows)
    if ac:
        ag = sum(x["agent_grounded"] for x in rows)
        print(f"agent-text groundedness (triage+adversary free text): {ag}/{ac} = {100 * ag / ac:.1f}%")
    cl = [x for x in rows if x.get("tier2_fp") is not None]
    if cl:
        print(f"clean-target false positives (Tier 2 finding >= medium): "
              f"{sum(1 for x in cl if x['tier2_fp'])}/{len(cl)} audits")
    ps = [x for x in rows if x.get("tier2_tp") is not None]
    if ps:
        print(f"object-ID positives flagged BOLA/IDOR by Tier 2: "
              f"{sum(1 for x in ps if x['tier2_tp'])}/{len(ps)} audits")
    pb = sum(x["t2_policy_bad"] for x in rows)
    print(f"Tier 2 findings with non-deterministic title or severity above low: {pb}")
    cj = [x for x in rows if x.get("cjk")]
    print(f"runs with Chinese/Japanese/Korean characters in the reply: {len(cj)}/{len(rows)}")
    bl = [x for x in rows if x["bullets_ok"] is not None]
    if bl:
        print(f"4-bullet format: {sum(1 for x in bl if x['bullets_ok'])}/{len(bl)} exact")
    print(f"cross-session bleed: {sum(1 for x in rows if x['bleed'])} runs flagged")
    print(f"peak RAM: {max(x['peak_ram_mib'] for x in rows):.0f} MiB")
    print(f"wrote {out / 'results.csv'}")


if __name__ == "__main__":
    main()
