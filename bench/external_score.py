#!/usr/bin/env python3
"""Score TRINETRA against an OWASP ZAP baseline report (passive-detectable categories only).

  python external_score.py --zap zap_juice.json --runs results_external/runs --ids 601 --paths /
Reference set  = categories ZAP's JSON report lists for the chosen URL path(s).
Caught         = TRINETRA reported that category (title/category/evidence/missing-headers/remediation only,
                 never the raw headers dict, so present headers don't count as findings).
Extras         = TRINETRA categories ZAP did not report: review by hand (possible false positive OR ZAP miss).
"""
import argparse, glob, json, pathlib, re
from urllib.parse import urlparse

CATS = [
    ("CSP", r"content security policy|content-security-policy|\bcsp\b"),
    ("X-FRAME-OPTIONS", r"anti-clickjacking|x-frame-options|clickjacking"),
    ("X-CONTENT-TYPE-OPTIONS", r"x-content-type-options|content type options"),
    ("PERMISSIONS-POLICY", r"permissions policy|permissions-policy|feature policy|feature-policy"),
    ("HSTS", r"strict-transport-security|\bhsts\b"),
    ("REFERRER-POLICY", r"referrer-policy|referrer policy"),
    ("COOKIE-HTTPONLY", r"httponly"),
    ("COOKIE-SECURE", r"cookie without secure|cookie no secure|secure flag|secure attribute"),
    ("COOKIE-SAMESITE", r"samesite"),
    ("CORS", r"cross-domain misconfiguration|\bcors\b|access-control-allow-origin"),
    ("BANNER", r"server leaks|x-powered-by|version information|version disclos|server banner|server header"),
]
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def cats_of(text):
    t = text.lower()
    return {name for name, rx in CATS if re.search(rx, t)}


def zap_reference(path, paths):
    data = json.load(open(path, encoding="utf-8"))
    ref = {}
    for site in data.get("site", []):
        for al in site.get("alerts", []):
            name = f"{al.get('alert') or al.get('name', '')} {al.get('riskdesc', '')}"
            hit = any((urlparse(i.get("uri", "")).path or "/") in paths for i in al.get("instances", []))
            if hit:
                for c in cats_of(name):
                    ref[c] = al.get("riskdesc", "")
    return ref


def trinetra_cats(runs_dir, ids):
    out = {}
    for fp in glob.glob(f"{runs_dir}/*.json"):
        j = json.loads(pathlib.Path(fp).read_text())
        if j["request"]["id"] not in ids:
            continue
        for f in (j.get("session") or {}).get("findings", []):
            if str(f.get("route", "")).startswith("tier2") or f.get("route") == "unreachable":
                continue
            text = " ".join([str(f.get("title", "")), str(f.get("category", "")), str(f.get("evidence_summary", "")),
                             " ".join(map(str, f.get("missing_security_headers") or [])),
                             " ".join(map(str, f.get("remediation") or []))])
            for c in cats_of(text):
                out[c] = max(out.get(c, "info"), str(f.get("severity", "info")).lower(), key=lambda s: SEV.get(s, 0))
    return out


def score(ref, got):
    caught = sorted(set(ref) & set(got))
    missed = sorted(set(ref) - set(got))
    extras = sorted(set(got) - set(ref))
    recall = len(caught) / len(ref) if ref else None
    return {"reference": len(ref), "caught": caught, "missed": missed, "extras": extras,
            "recall": recall, "extras_medium_plus": [c for c in extras if SEV.get(got[c], 0) >= 2]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--zap", required=True); ap.add_argument("--runs", required=True)
    ap.add_argument("--ids", required=True, help="comma-separated prompt ids for this target")
    ap.add_argument("--paths", default="/", help="comma-separated URL paths to compare")
    a = ap.parse_args()
    ref = zap_reference(a.zap, {p.strip() for p in a.paths.split(",")})
    got = trinetra_cats(a.runs, {int(i) for i in a.ids.split(",")})
    r = score(ref, got)
    print(f"ZAP reference categories: {r['reference']}  {sorted(ref)}")
    print(f"caught : {r['caught']}\nmissed : {r['missed']}\nextras (review by hand): {r['extras']}")
    print("recall : " + ("n/a" if r["recall"] is None else f"{r['recall']:.0%}"))
    print(f"extras at medium or above: {r['extras_medium_plus']}")


if __name__ == "__main__":
    main()
