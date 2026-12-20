"""Domain-ownership verification flow for the scope allowlist. Plain code, no LLM.

1. Customer signs the engagement. Operator:  python -m app.verify_domain new customer.com --contract SOW-2026-014
2. Customer proves control with EITHER
     DNS TXT   _trinetra-verify.customer.com   =  trinetra-verify=<token>        (needed for subdomains)
     HTTPS file https://customer.com/.well-known/trinetra-verify.txt  containing <token>
3. Operator:   python -m app.verify_domain check customer.com [--subdomains]
   On success an entry with "verified": true and an expiry is written to the allowlist that scope.py reads.
Only this narrow, pinned, no-redirect GET is ever sent to an unverified domain (to fetch the proof file).
"""
import argparse, hmac, http.client, json, os, re, secrets, socket, ssl, sys, tempfile
from datetime import datetime, timedelta, timezone

try:
    from app import scope
except ImportError:  # running as a plain module next to scope.py
    import scope

WELL_KNOWN = "/.well-known/trinetra-verify.txt"
TXT_LABEL = "_trinetra-verify"
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _now():
    return datetime.now(timezone.utc)


def _pending_path(p=None):
    return p or os.environ.get("TRINETRA_PENDING_FILE", "scope_pending.json")


def _allow_path(p=None):
    return p or os.environ.get("TRINETRA_SCOPE_FILE", "scope_allowlist.json")


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return []


def _save(path, data):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, path)


def normalize_domain(domain):
    d = str(domain).strip().lower().rstrip(".")
    if not _DOMAIN.match(d):
        raise ValueError("expected a bare registrable hostname such as customer.com (no scheme, path, port or IP)")
    return d


def new_challenge(domain, contract_ref, operator="", pending_path=None, ttl_hours=72):
    domain = normalize_domain(domain)
    if not contract_ref:
        raise ValueError("a contract / authorization reference is required")
    rec = {"domain": domain, "token": secrets.token_urlsafe(24), "contract": contract_ref, "operator": operator,
           "created": _now().isoformat(timespec="seconds"),
           "expires": (_now() + timedelta(hours=ttl_hours)).isoformat(timespec="seconds")}
    path = _pending_path(pending_path)
    _save(path, [r for r in _load(path) if r.get("domain") != domain] + [rec])
    return {**rec,
            "dns": {"name": f"{TXT_LABEL}.{domain}", "type": "TXT", "value": f"trinetra-verify={rec['token']}"},
            "http": {"url": f"https://{domain}{WELL_KNOWN}", "content": rec["token"]}}


def _default_fetch(domain, resolver=None):
    """HTTPS GET of the proof file: public IPs only, connection pinned to the vetted IP, valid cert,
    no redirects, 5 s timeout, at most 256 bytes read."""
    resolver = resolver or scope._resolve
    ips = resolver(domain, 443)
    if not ips or any(scope.classify_ip(i) != "public" for i in ips):
        return ""
    sock = socket.create_connection((str(ips[0]), 443), timeout=5)
    tls = ssl.create_default_context().wrap_socket(sock, server_hostname=domain)
    conn = http.client.HTTPSConnection(domain, timeout=5)
    conn.sock = tls
    try:
        conn.request("GET", WELL_KNOWN, headers={"User-Agent": "TRINETRA-verify/1"})
        r = conn.getresponse()
        return r.read(257)[:256].decode("utf-8", "ignore").strip() if r.status == 200 else ""
    finally:
        conn.close()


def _default_txt(name):
    import dns.resolver  # optional dependency (dnspython)
    return ["".join(s.decode() if isinstance(s, bytes) else s for s in r.strings)
            for r in dns.resolver.resolve(name, "TXT")]


def check_http(domain, token, fetch=None):
    try:
        return hmac.compare_digest((fetch or _default_fetch)(domain).encode(), token.encode())
    except Exception:
        return False


def check_dns(domain, token, txt_lookup=None):
    try:
        vals = (txt_lookup or _default_txt)(f"{TXT_LABEL}.{domain}")
    except Exception:
        return False
    want = f"trinetra-verify={token}".encode()
    return any(hmac.compare_digest(v.strip().encode(), want) for v in vals)


def verify_and_add(domain, include_subdomains=False, allowlist_path=None, pending_path=None,
                   fetch=None, txt_lookup=None, valid_days=365):
    domain = normalize_domain(domain)
    ppath, apath = _pending_path(pending_path), _allow_path(allowlist_path)
    pend = next((r for r in _load(ppath) if r.get("domain") == domain), None)
    if not pend:
        return {"verified": False, "reason": "no pending challenge; run 'new' first"}
    if datetime.fromisoformat(pend["expires"]) < _now():
        return {"verified": False, "reason": "challenge expired; create a new one"}
    method = "dns" if check_dns(domain, pend["token"], txt_lookup) else (
        "http" if check_http(domain, pend["token"], fetch) else "")
    if not method:
        return {"verified": False, "reason": "proof not found (DNS TXT or HTTPS file); wait for DNS propagation and retry"}
    if include_subdomains and method != "dns":
        return {"verified": False, "reason": "subdomain scope requires the DNS TXT proof (a file proves one host only)"}
    base = {"verified": True, "contract": pend["contract"], "operator": pend["operator"], "method": method,
            "verified_at": _now().isoformat(timespec="seconds"),
            "expires": (_now() + timedelta(days=valid_days)).isoformat(timespec="seconds")}
    targets = [domain] + ([f"*.{domain}"] if include_subdomains else [])
    allow = [e for e in _load(apath) if e.get("target") not in targets] + [{"target": t, **base} for t in targets]
    _save(apath, allow)
    _save(ppath, [r for r in _load(ppath) if r.get("domain") != domain])
    return {"verified": True, "method": method, "targets": targets, "expires": base["expires"]}


def revoke(domain, allowlist_path=None):
    domain = normalize_domain(domain)
    apath = _allow_path(allowlist_path)
    current = _load(apath)
    keep = [e for e in current if e.get("target") not in (domain, f"*.{domain}")]
    _save(apath, keep)
    return len(keep) != len(current)


def _main(argv):
    ap = argparse.ArgumentParser(prog="verify_domain")
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new"); n.add_argument("domain"); n.add_argument("--contract", required=True)
    n.add_argument("--operator", default="")
    c = sub.add_parser("check"); c.add_argument("domain"); c.add_argument("--subdomains", action="store_true")
    r = sub.add_parser("revoke"); r.add_argument("domain")
    a = ap.parse_args(argv)
    if a.cmd == "new":
        print(json.dumps(new_challenge(a.domain, a.contract, a.operator), indent=2)); return 0
    if a.cmd == "check":
        res = verify_and_add(a.domain, a.subdomains); print(json.dumps(res, indent=2))
        return 0 if res["verified"] else 1
    revoke(a.domain); print("revoked"); return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
