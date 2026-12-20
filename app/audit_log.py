"""Append-only, hash-chained audit log (SQLite, stdlib only).

Answers, for any scan: what was tested, when, under which authorization, which requests were made.
Rows cannot be updated or deleted (triggers), and each row's hash covers the previous row's hash,
so edits made outside the app are detectable with verify_chain().

    from app.audit_log import get_log, bind
    log = get_log()                                    # path: TRINETRA_AUDIT_DB or reports/audit_log.sqlite3
    log.scope_decision(audit_id, url, d.allowed, d.reason, d.authorization)
    bind(audit_id)                                     # first line of _live_worker (new thread)
    log.request_current("GET", url, status)            # inside the scanners' single HTTP helper
    log.scan_finished(audit_id, v["headline"], v["overall_severity"], v["counts"], report_filename)

CLI:  python -m app.audit_log verify | show AUD-XXXX | csv AUD-XXXX out.csv
"""
import contextvars, csv, hashlib, json, os, sqlite3, sys, threading
from datetime import datetime, timezone

_GENESIS = "0" * 64
_current = contextvars.ContextVar("trinetra_audit_id", default="")


def bind(audit_id):
    _current.set(audit_id)


class AuditLog:
    def __init__(self, path=None):
        path = path or os.environ.get("TRINETRA_AUDIT_DB", os.path.join("reports", "audit_log.sqlite3"))
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self.path = path
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS events(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, audit_id TEXT NOT NULL,
              event TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_events_audit ON events(audit_id);
            CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
              BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
              BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;""")

    @staticmethod
    def _h(prev, ts, audit_id, event, payload):
        return hashlib.sha256(f"{prev}|{ts}|{audit_id}|{event}|{payload}".encode()).hexdigest()

    def _append(self, audit_id, event, payload):
        payload = json.dumps(payload, sort_keys=True, default=str)
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        with self._lock:
            row = self.db.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev = row[0] if row else _GENESIS
            self.db.execute("INSERT INTO events(ts,audit_id,event,payload,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                            (ts, audit_id, event, payload, prev, self._h(prev, ts, audit_id, event, payload)))

    def scan_started(self, audit_id, session_id, target_url, scan_profile, scope_mode, operator=""):
        self._append(audit_id, "scan_started", {"session_id": session_id, "target_url": target_url,
                     "scan_profile": scan_profile, "scope_mode": scope_mode, "operator": operator})

    def scope_decision(self, audit_id, target_url, allowed, reason, authorization=""):
        self._append(audit_id, "scope_decision", {"target_url": target_url, "allowed": bool(allowed),
                     "reason": reason, "authorization": authorization})

    def request(self, audit_id, method, url, status=None):
        self._append(audit_id, "request", {"method": method, "url": url, "status": status})

    def request_current(self, method, url, status=None):
        self.request(_current.get() or "unbound", method, url, status)

    def scan_finished(self, audit_id, headline, overall_severity, counts, report_filename=""):
        self._append(audit_id, "scan_finished", {"headline": headline, "overall_severity": overall_severity,
                     "counts": counts, "report_filename": report_filename})

    def export(self, audit_id):
        rows = self.db.execute("SELECT id,ts,event,payload FROM events WHERE audit_id=? ORDER BY id", (audit_id,))
        return [{"id": i, "ts": ts, "event": e, **json.loads(p)} for i, ts, e, p in rows]

    def verify_chain(self):
        prev = _GENESIS
        for i, ts, aid, ev, pl, ph, h in self.db.execute(
                "SELECT id,ts,audit_id,event,payload,prev_hash,hash FROM events ORDER BY id"):
            if ph != prev or h != self._h(ph, ts, aid, ev, pl):
                return False, i
            prev = h
        return True, None


_singleton = None


def get_log():
    global _singleton
    if _singleton is None:
        _singleton = AuditLog()
    return _singleton


def _main(argv):
    if not argv:
        print(__doc__); return 2
    log = AuditLog()
    if argv[0] == "verify":
        ok, bad = log.verify_chain()
        print("chain OK" if ok else f"CHAIN BROKEN at row {bad}")
        return 0 if ok else 1
    if argv[0] == "show" and len(argv) > 1:
        for r in log.export(argv[1]):
            print(json.dumps(r))
        return 0
    if argv[0] == "csv" and len(argv) > 2:
        rows = log.export(argv[1])
        keys = list({k: 1 for r in rows for k in r})
        with open(argv[2], "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(rows)
        return 0
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
