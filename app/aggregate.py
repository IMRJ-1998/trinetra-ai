"""Single source of truth for severity, headline and counts. Plain code, no LLM.

Call build_verdict(findings) AFTER every scanner and tier has finished, then render the
report header, executive summary and counts from its return value only.
"""
from urllib.parse import urlparse

SEV_ORDER = ["info", "low", "medium", "high", "critical"]
UNCONFIRMED_CAP = "low"   # a model-only guess is never reported above this
SEV_LABEL = {"info": "Informational", "low": "Low risk", "medium": "Medium risk",
             "high": "High risk", "critical": "Critical risk"}


def _sev(f):
    return str(f.get("severity", "info")).lower()


def _is_benign(f):
    return "benign" in str(f.get("category", "")).lower() or "no_issue" in str(f.get("category", "")).lower()


def _is_unreachable(f):
    return f.get("route") == "unreachable" or _sev(f) == "unreachable"


def _is_model_only(f):
    return str(f.get("route", "")).startswith("tier2") and not f.get("corroborated")


def _display(f):
    """Model-only (Tier 2, no deterministic rule behind it) findings get a deterministic title,
    a severity cap and an 'unconfirmed' flag. The model's own prose never becomes a title or headline."""
    f = dict(f)
    if _is_model_only(f):
        cat = f.get("category") or "issue"
        path = urlparse(f.get("url") or "").path or "/"
        f["title_original"] = f.get("title")
        f["title"] = f"Possible {cat} at {path} (unconfirmed, manual verification recommended)"
        f["unconfirmed"] = True
        if _sev(f) in SEV_ORDER and SEV_ORDER.index(_sev(f)) > SEV_ORDER.index(UNCONFIRMED_CAP):
            f["severity_original"] = f.get("severity")
            f["severity"] = UNCONFIRMED_CAP
    return f


def build_verdict(findings):
    findings = [_display(f) for f in (findings or [])]
    unreachable = [f for f in findings if _is_unreachable(f)]
    live = [f for f in findings if not _is_unreachable(f)]
    issues = [f for f in live if not _is_benign(f) and _sev(f) in SEV_ORDER]
    ranked = sorted(issues, key=lambda f: SEV_ORDER.index(_sev(f)), reverse=True)
    real = [f for f in ranked if _sev(f) != "info"]
    # Benign/No_Issue is only allowed to stand when nothing at low+ was found.
    kept = list(unreachable) + ([f for f in live] if not real else [f for f in live if not _is_benign(f)])
    dropped = [f for f in live if _is_benign(f)] if real else []
    counts = {s: sum(1 for f in issues if _sev(f) == s) for s in SEV_ORDER}
    if not live and unreachable:
        return {"overall_severity": "unknown", "headline": "Scan incomplete: target was unreachable",
                "counts": counts, "top_finding_id": unreachable[0].get("id"),
                "findings": kept, "dropped_benign": dropped}
    if not real:
        return {"overall_severity": "none",
                "headline": "No issues found by the passive checks that were run",
                "counts": counts, "top_finding_id": None, "findings": kept, "dropped_benign": dropped}
    top = real[0]
    others = len(real) - 1
    title = top.get("title") or top.get("category") or "finding"
    extra = f" (+{others} more)" if others else ""
    return {"overall_severity": _sev(top), "headline": f"{SEV_LABEL[_sev(top)]}: {title}{extra}",
            "counts": counts, "top_finding_id": top.get("id"),
            "findings": kept, "dropped_benign": dropped}
