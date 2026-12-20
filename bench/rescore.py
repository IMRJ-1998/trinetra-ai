#!/usr/bin/env python3
"""Re-score saved runs offline (no server needed). Run from the bench/ folder:

    python rescore.py results_before results_after

Prints (1) which prompts escalate to Tier 2 and what severity the LLM tier reported,
(2) every claim in the triage/adversary text with grounded yes/no, using a fairer
evidence set: sentinel + deterministic findings (scanner_passive/tier1_rules) in full
+ raw headers/status/url of Tier 2 findings. LLM-written fields are never evidence.
"""
import collections, glob, json, pathlib, sys
import run_bench as b

evidence = b.evidence


def claims(session):
    ev, out = evidence(session), []
    raw = session.get("raw_json") or {}
    for agent in ("triage", "adversary"):
        for text in b.free_text(raw.get(agent)):
            for m in b.CLAIM_RE.findall(text):
                out.append((agent, m, b.norm(m) in ev))
    return out


def side_checks(d):
    """Two offline checks over every saved run: CJK leakage and contradictory headlines."""
    cjk, contra, with_f = [], collections.Counter(), 0
    for fp in sorted(glob.glob(f"{d}/runs/*.json")):
        j = json.loads(pathlib.Path(fp).read_text())
        s, r = j.get("session") or {}, j.get("chat_response") or {}
        stem = pathlib.Path(fp).stem
        texts = [r.get("reply") or ""] + [m.get("text", "") for m in s.get("messages") or []
                                          if m.get("role") == "assistant"]
        if any(b.CJK_RE.search(t) for t in texts):
            cjk.append(stem)
        fnd = s.get("findings") or []
        if fnd:
            with_f += 1
            benign = any(f.get("route") == "tier1_rules" and "benign" in str(f.get("category", "")).lower()
                         for f in fnd)
            other = any(f.get("route") == "scanner_passive"
                        and b.SEV.get(str(f.get("severity")).lower(), 0) >= 1 for f in fnd)
            if benign and other:
                contra[stem.split("_")[0]] += 1
    print(f"\nreplies containing CJK characters: {len(cjk)} runs {cjk[:12]}")
    print(f"headline says Benign/No_Issue but a passive scanner found low+ issue: "
          f"{sum(contra.values())}/{with_f} audits  by prompt: {dict(contra)}")


def main(dirs):
    for d in dirs:
        per_prompt = collections.defaultdict(lambda: {"runs": 0, "t2": 0, "sev": collections.Counter()})
        allc = []
        for fp in sorted(glob.glob(f"{d}/runs/*.json")):
            j = json.loads(pathlib.Path(fp).read_text())
            req, s = j["request"], j.get("session") or {}
            if req.get("expect") != "audit":
                continue
            pp = per_prompt[req["id"]]
            pp["runs"] += 1
            t2 = [f for f in s.get("findings") or [] if str(f.get("route", "")).startswith("tier2")]
            if t2:
                pp["t2"] += 1
                for f in t2:
                    pp["sev"][f"{f.get('category')}|{f.get('severity')}"] += 1
            for a, m, g in claims(s):
                allc.append((req["id"], a, m, g))
        print(f"\n===== {d} =====")
        print("prompt  runs  tier2_runs  tier2 findings (category|severity)")
        for pid in sorted(per_prompt):
            p = per_prompt[pid]
            if p["t2"]:
                print(f"#{pid:<6} {p['runs']:<5} {p['t2']:<11} {dict(p['sev'])}")
        g = sum(1 for *_, ok in allc if ok)
        print(f"\nagent-text claims grounded (fairer evidence): {g}/{len(allc)}")
        for pid, a, m, ok in allc:
            print(f"  #{pid} {a:9} {m!r:34} {'grounded' if ok else 'NOT in scanner evidence'}")
        side_checks(d)


if __name__ == "__main__":
    main(sys.argv[1:] or ["results_before", "results_after"])
