"""Scope gate: decides, in plain code, whether a URL may be scanned. No LLM involved.

TRINETRA_SCOPE_MODE (env):
  dev    (default) loopback targets + verified allowlist entries are allowed
  strict only verified allowlist entries are allowed
  off    no scope restriction (your own testing), EXCEPT link-local/metadata/multicast/
         unspecified addresses, which are refused in every mode

Allowlist file (TRINETRA_SCOPE_FILE, default scope_allowlist.json):
  [{"target": "customer.com", "verified": true, "contract": "SOW-2026-014"},
   {"target": "*.customer.com", "verified": true},
   {"target": "203.0.113.0/28", "verified": true, "allow_private": false, "ports": [443]}]
Only entries with "verified": true count. A "*.x" entry does not cover the apex "x".
Call check_url() for the first request AND for every redirect hop (see check_redirect).
"""
import ipaddress, json, os, socket
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

MAX_REDIRECTS = 3
DEFAULT_PORTS = {80, 443, 8080, 8443}


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    host: str = ""
    authorization: str = ""   # contract / SOW reference of the matched allowlist entry (for the audit log)


def mode():
    return os.environ.get("TRINETRA_SCOPE_MODE", "dev").strip().lower()


def load_allowlist(path=None):
    path = path or os.environ.get("TRINETRA_SCOPE_FILE", "scope_allowlist.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    return [e for e in data if isinstance(e, dict) and e.get("verified") is True
            and e.get("target") and _not_expired(e)]


def _not_expired(entry):
    """Entries may carry an ISO 'expires'. Past or malformed expiry => ignored (fail closed)."""
    exp = entry.get("expires")
    if not exp:
        return True
    try:
        dt = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
    except ValueError:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt > datetime.now(timezone.utc)


def _unmap(ip):
    return ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip


def classify_ip(ip):
    ip = _unmap(ip)
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified or ip.is_multicast:
        return "blocked"
    if ip.is_link_local:
        return "link_local"      # includes the 169.254.169.254 cloud-metadata address
    if ip.is_reserved:
        return "blocked"
    if not ip.is_global:
        return "private"
    return "public"


def _resolve(host, port):
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return sorted({ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos})


def _matches(entry, host, ips):
    t = str(entry["target"]).strip().lower().rstrip(".")
    if "/" in t or _is_ip(t):
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            return False
        return bool(ips) and all(_unmap(i) in net for i in ips)
    if t.startswith("*."):
        return host.endswith(t[1:]) and host != t[2:]
    return host == t


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def check_url(url, allowlist=None, resolver=_resolve, scope_mode=None):
    scope_mode = scope_mode or mode()
    allowlist = load_allowlist() if allowlist is None else allowlist
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return ScopeDecision(False, "only http and https targets are supported")
    if not p.hostname:
        return ScopeDecision(False, "no host in URL")
    if p.username or p.password:
        return ScopeDecision(False, "URLs with embedded credentials are refused")
    host = p.hostname.lower().rstrip(".")
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        return ScopeDecision(False, "invalid port", host)
    try:
        ips = resolver(host, port)
    except Exception:
        return ScopeDecision(False, "host could not be resolved", host)
    if not ips:
        return ScopeDecision(False, "host could not be resolved", host)
    classes = {classify_ip(i) for i in ips}
    if classes & {"blocked", "link_local"}:
        return ScopeDecision(False, "target resolves to a reserved, link-local or metadata address", host)
    if scope_mode == "off":
        return ScopeDecision(True, "scope checks disabled (TRINETRA_SCOPE_MODE=off)", host)
    entry = next((e for e in allowlist if _matches(e, host, ips)), None)
    if entry:
        internal = classes & {"private", "loopback"}
        if internal and not entry.get("allow_private"):
            return ScopeDecision(False, "verified domain resolves to an internal address (possible DNS trick); "
                                        "set allow_private only for internal assessments", host)
        allowed_ports = set(entry.get("ports") or DEFAULT_PORTS)
        if "loopback" not in classes and port not in allowed_ports:
            return ScopeDecision(False, f"port {port} is not in the verified scope", host)
        return ScopeDecision(True, f"verified scope entry: {entry['target']}", host,
                             str(entry.get("contract", "")))
    if scope_mode == "dev" and classes == {"loopback"}:
        return ScopeDecision(True, "dev mode: loopback target", host)
    return ScopeDecision(False, "target is not in the verified scope. Add it to the allowlist after "
                                "domain-ownership verification and a signed authorization.", host)


def check_redirect(current_url, location, hop, **kw):
    """Check one redirect hop. Refuses after MAX_REDIRECTS and when the new target is out of scope."""
    if hop > MAX_REDIRECTS:
        return ScopeDecision(False, f"more than {MAX_REDIRECTS} redirects")
    return check_url(urljoin(current_url, location), **kw)
