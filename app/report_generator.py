"""Lightweight Word (.docx) Audit Report Generator for TRINETRA.ai.

Generates clean, submission-ready security audit reports using `python-docx` only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any
from urllib.parse import unquote_plus

from app import coverage, scope, untrusted

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info", "Unreachable")

# Soft cell background fills (hex without '#') and dark readable text colors
SEVERITY_COLORS: dict[str, tuple[str, RGBColor]] = {
    "Critical": ("FADBD8", RGBColor(0x92, 0x2B, 0x21)),
    "High": ("FDEBD0", RGBColor(0xA0, 0x40, 0x00)),
    "Medium": ("FCF3CF", RGBColor(0x7D, 0x66, 0x08)),
    "Low": ("D6EAF8", RGBColor(0x1B, 0x4F, 0x72)),
    "Info": ("E8F8F5", RGBColor(0x11, 0x78, 0x64)),
    "Unreachable": ("EBEDEF", RGBColor(0x56, 0x65, 0x73)),
}

HEADER_FILL = "1B365D"
ALT_ROW_FILL = "F8F9FA"


def _set_cell_shading(cell: Any, hex_fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tc_pr.append(shd)


def _set_table_borders(table: Any, color: str = "D5D8DC") -> None:
    tbl_pr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        borders.append(el)
    tbl_pr.append(borders)


def _set_cell_margins(cell: Any, top: int = 80, bottom: int = 80, left: int = 120, right: int = 120) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tc_mar.append(node)
    tc_pr.append(tc_mar)


def redact_untrusted_text(value: Any) -> str:
    """Strip XML-illegal characters and redact prompt-injection phrases from remote text."""
    s = untrusted.xml_safe("" if value is None else value)
    s = untrusted._INJ.sub("[redacted-untrusted-text]", s)
    if "%" in s:
        decoded = unquote_plus(s)
        if decoded != s and untrusted._INJ.search(decoded):
            s = untrusted._INJ.sub("[redacted-untrusted-text]", decoded)
    return s


def _xs(value: Any) -> str:
    """Strip illegal XML 1.0 characters and injection markers from remote-derived strings before DOCX/PDF export."""
    return redact_untrusted_text(value)


def add_model_commentary(doc: Any, finding: dict[str, Any]) -> None:
    """Render unverified LLM commentary for Tier 2 findings cleanly under its required label."""
    if not str(finding.get("route", "")).startswith("tier2"):
        return
    txt = _xs(((finding.get("reasoning") or "") + " " + (finding.get("exploit_analysis") or ""))).strip()
    if not txt:
        return
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(4)
    r_lbl = p.add_run("Model commentary (unverified): ")
    r_lbl.font.name = "Calibri"
    r_lbl.bold = True
    r_body = p.add_run(txt)
    r_body.font.name = "Calibri"
    r_body.italic = True
    r_body.bold = False


def _format_cell_text(
    cell: Any,
    text: str,
    bold: bool = False,
    size_pt: float = 9.5,
    color: RGBColor | None = None,
) -> None:
    safe_text = _xs(text)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after = Pt(1)
    if not bold:
        apply_colon_label_runs(p, safe_text, size_pt=size_pt, color=color)
        return
    run = p.add_run(safe_text)
    run.font.name = "Calibri"
    run.font.size = Pt(size_pt)
    run.bold = True
    if color is not None:
        run.font.color.rgb = color


_VERIFICATION_PREFIX_RE = re.compile(r"^\s*verification\s+check\s*:\s*", re.IGNORECASE)
_COLON_LABEL_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 _/&()-]{0,40}):(?=\s|$)")
_NON_LABEL_PREFIX_RE = re.compile(
    r"^(?:https?|ftp|ws|wss|file|mailto|data|javascript)$",
    re.IGNORECASE,
)


def split_colon_label(text: str) -> tuple[str, str] | None:
    """Split leading 'Label: value' only for real field labels (never URLs, timestamps, or JSON)."""
    s = str(text or "")
    stripped = s.lstrip()
    if not stripped or stripped.startswith(("{", "[", '"', "'", "<", "//", "#")):
        return None
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", stripped):
        return None
    if re.match(r"^\d{1,4}[:.-]\d{1,2}", stripped):
        return None

    m = _COLON_LABEL_RE.match(stripped)
    if not m:
        return None
    label_body = m.group(1).strip()
    if not label_body or _NON_LABEL_PREFIX_RE.match(label_body):
        return None
    rest = stripped[m.end():]
    return f"{label_body}:", rest


def apply_colon_label_runs(
    paragraph: Any,
    text: str,
    size_pt: float | None = None,
    color: RGBColor | None = None,
) -> bool:
    """Replace paragraph runs so leading 'Label:' is bold and remaining text is non-bold."""
    text = _xs(text)
    for run in list(paragraph.runs):
        run._r.getparent().remove(run._r)

    split = split_colon_label(text)
    if split is not None:
        label_with_colon, rest = split
        r_label = paragraph.add_run(label_with_colon)
        r_label.font.name = "Calibri"
        r_label.bold = True
        if size_pt is not None:
            r_label.font.size = Pt(size_pt)
        if color is not None:
            r_label.font.color.rgb = color

        if rest.startswith("\n"):
            body_text = "\n" + rest.lstrip("\n")
        elif rest.strip():
            body_text = " " + rest.lstrip()
        else:
            body_text = ""

        if body_text:
            r_body = paragraph.add_run(body_text)
            r_body.font.name = "Calibri"
            r_body.bold = False
            if size_pt is not None:
                r_body.font.size = Pt(size_pt)
            if color is not None:
                r_body.font.color.rgb = color
        return True

    r_plain = paragraph.add_run(str(text or ""))
    r_plain.font.name = "Calibri"
    r_plain.bold = False
    if size_pt is not None:
        r_plain.font.size = Pt(size_pt)
    if color is not None:
        r_plain.font.color.rgb = color
    return False


def add_verification_check_paragraph(doc: Any, text: str) -> Any | None:
    """Append a normalized 'Verification Check:' paragraph with bold label and regular body."""
    cleaned = _VERIFICATION_PREFIX_RE.sub("", str(text or "")).strip()
    if not cleaned:
        return None
    ver_p = doc.add_paragraph()
    ver_p.paragraph_format.space_after = Pt(8)
    apply_colon_label_runs(ver_p, f"Verification Check: {cleaned.lstrip()}")
    return ver_p


def truncate_text_boundary(text: str, max_chars: int = 280) -> str:
    """Truncate text cleanly at word or HTML tag boundaries without mid-word cuts."""
    cleaned = " ".join(str(text or "").split()).strip()
    if len(cleaned) <= max_chars:
        return cleaned
    limit = max(1, max_chars - 3)
    head = cleaned[:limit].rstrip()
    next_char = cleaned[len(head)] if len(head) < len(cleaned) else " "

    # Never stop inside an open HTML tag (e.g., '<div cl')
    last_lt = head.rfind("<")
    last_gt = head.rfind(">")
    if last_lt > last_gt:
        cut = head[:last_lt].rstrip(" ,;:-")
        if cut:
            return f"{cut}..."

    if next_char not in (" ", "\t", "\n", "<"):
        # Walk back to the nearest word/tag boundary
        boundary = max(head.rfind(" "), head.rfind(">"), head.rfind(", "), head.rfind("; "))
        if boundary > 0:
            cut = head[:boundary].rstrip(" ,;:-")
            if cut:
                return f"{cut}..."
    return f"{head.rstrip(' ,;:-')}..."


def _normalize_finding(idx: int, raw_in: Any) -> dict[str, Any]:
    """Normalize a raw Finding dataclass or dict while never labeling unreachable endpoints Benign."""
    raw = raw_in.to_report_dict() if hasattr(raw_in, "to_report_dict") else dict(raw_in)
    reachable = raw.get("reachable", True)
    route = str(raw.get("route") or ("unreachable" if not reachable else "tier2_llm"))
    raw_cat = str(raw.get("category") or "")
    raw_sev = str(raw.get("severity") or raw.get("severity_hint") or "").strip().lower()

    is_unreachable = (
        (not reachable)
        or route == "unreachable"
        or "unreachable" in raw_cat.lower()
        or "timeout" in str(raw.get("error", "")).lower()
    )

    if is_unreachable:
        category = "Unreachable / Scan Incomplete"
        severity = "Unreachable"
        http_status = "ERR"
        route = "unreachable"
        latency = "-"
        json_valid = None
    else:
        category = raw_cat or "Benign/No_Issue"
        sev_map = {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Info",
        }
        severity = sev_map.get(raw_sev, "Info")
        http_status = str(raw.get("http_status") or raw.get("status_code") or "-")
        lat_val = raw.get("triage_ms", raw.get("latency_ms"))
        latency = f"{float(lat_val):.2f}" if isinstance(lat_val, (int, float)) else "-"
        json_valid = bool(raw.get("json_valid", True))

    raw_headers_safe = {
        _xs(k): _xs(v)
        for k, v in dict(raw.get("headers") or {}).items()
    }
    raw_all_headers_safe = {
        _xs(k): _xs(v)
        for k, v in dict(raw.get("raw_headers") or {}).items()
    }
    ev_in = raw.get("evidence") or {}
    if isinstance(ev_in, dict):
        ev_safe = {
            _xs(k): (_xs(v) if isinstance(v, str) else v)
            for k, v in ev_in.items()
        }
    else:
        ev_safe = _xs(ev_in)
    rem_in = raw.get("remediation") or raw.get("fix_steps")
    if isinstance(rem_in, list):
        rem_safe: Any = [_xs(x) for x in rem_in]
    elif rem_in:
        rem_safe = _xs(rem_in)
    else:
        rem_safe = rem_in

    return {
        "id": _xs(raw.get("id") or f"F-{idx:02d}"),
        "title": _xs(raw.get("title") or ""),
        "endpoint": _xs(raw.get("url") or raw.get("endpoint") or raw.get("path") or "-"),
        "http": _xs(http_status),
        "category": _xs(category),
        "severity": _xs(severity),
        "route": _xs(route),
        "latency_ms": _xs(latency),
        "json_valid": json_valid,
        "is_unreachable": is_unreachable,
        "headers": raw_headers_safe,
        "raw_headers": raw_all_headers_safe,
        "raw_html": _xs(raw.get("raw_html") or ""),
        "evidence": ev_safe,
        "missing_security_headers": [_xs(h) for h in (raw.get("missing_security_headers") or [])],
        "body_preview": _xs(raw.get("body_preview") or raw.get("evidence") or ""),
        "error": _xs(raw.get("error") or ""),
        "reasoning": _xs(raw.get("reasoning") or ""),
        "confidence": _xs(raw.get("confidence") or ""),
        "exploit_analysis": _xs(raw.get("exploit_analysis")) if raw.get("exploit_analysis") else None,
        "remediation": rem_safe,
        "verification_check": _xs(raw.get("verification_check") or raw.get("verification_step") or ""),
    }


def generate_audit_docx(
    scan_meta: dict[str, Any],
    findings: list[dict[str, Any]],
    output_path: str | Path,
    verdict: dict[str, Any] | None = None,
) -> Path:
    """Render a formal Word (.docx) security audit report to `output_path`."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    normalized = [_normalize_finding(i, f) for i, f in enumerate(findings, start=1)]
    verdict_obj = verdict if isinstance(verdict, dict) else (
        scan_meta.get("verdict") if isinstance(scan_meta.get("verdict"), dict) else None
    )

    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.75)
        section.bottom_margin = Inches(0.75)
        section.left_margin = Inches(0.75)
        section.right_margin = Inches(0.75)

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Calibri"
    normal_style.font.size = Pt(10.5)
    normal_style.font.color.rgb = RGBColor(0x21, 0x25, 0x29)

    # --- 1. Header / Metadata Block ---
    title_p = doc.add_paragraph()
    title_p.paragraph_format.space_after = Pt(2)
    title_run = title_p.add_run("TRINETRA.ai Security Audit Report")
    title_run.font.name = "Calibri"
    title_run.font.size = Pt(20)
    title_run.bold = True
    title_run.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    headline_txt = _xs(
        scan_meta.get("headline")
        or (verdict_obj.get("headline") if verdict_obj else "")
        or "Automated Read-Only Triage & Tiered Routing Assessment"
    )
    sub_p = doc.add_paragraph()
    sub_p.paragraph_format.space_after = Pt(10)
    sub_run = sub_p.add_run(headline_txt)
    sub_run.font.size = Pt(10.5)
    sub_run.bold = bool(verdict_obj or scan_meta.get("headline"))
    sub_run.font.color.rgb = RGBColor(0x56, 0x65, 0x73)

    ts = _xs(scan_meta.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    unique_endpoints = {
        item["endpoint"].strip()
        for item in normalized
        if item["endpoint"] and item["endpoint"].strip() != "-"
    }
    raw_total_ep = scan_meta.get("total_endpoints")
    endpoints_scanned = (
        int(raw_total_ep)
        if raw_total_ep is not None
        else (len(unique_endpoints) if unique_endpoints else len(normalized))
    )
    meta_rows = [
        ("Target", _xs(scan_meta.get("target", "N/A"))),
        ("Scan Timestamp", ts),
        ("Scope", _xs(scan_meta.get("scope", "Read-Only Low-Rate HTTP Audit"))),
        ("Engine", _xs(scan_meta.get("engine", "TRINETRA.ai v1.0-distill"))),
        ("Total Endpoints Scanned", str(endpoints_scanned)),
    ]
    meta_tbl = doc.add_table(rows=len(meta_rows), cols=2)
    meta_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(meta_tbl)
    for row_idx, (k, v) in enumerate(meta_rows):
        row = meta_tbl.rows[row_idx]
        _set_cell_margins(row.cells[0], top=60, bottom=60)
        _set_cell_margins(row.cells[1], top=60, bottom=60)
        _set_cell_shading(row.cells[0], "F2F4F7")
        _format_cell_text(row.cells[0], k, bold=True, size_pt=9.5, color=RGBColor(0x1B, 0x36, 0x5D))
        _format_cell_text(row.cells[1], v, bold=False, size_pt=9.5)

    # --- 2. Executive Summary ---
    h_exec = doc.add_heading("1. Executive Summary", level=1)
    h_exec.runs[0].font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    sev_counts = {s: 0 for s in SEVERITY_ORDER}
    tier1_count = 0
    passive_plugin_count = 0
    active_plugin_count = 0
    tier2_count = 0
    unreachable_count = 0
    triaged_json_total = 0
    triaged_json_valid = 0

    for item in normalized:
        sev_counts[item["severity"]] = sev_counts.get(item["severity"], 0) + 1
        if item["is_unreachable"]:
            unreachable_count += 1
        else:
            triaged_json_total += 1
            if item["json_valid"]:
                triaged_json_valid += 1
            route = item["route"]
            if route == "tier1_rules":
                tier1_count += 1
            elif route == "scanner_passive":
                passive_plugin_count += 1
            elif route == "scanner_active":
                active_plugin_count += 1
            else:
                tier2_count += 1

    if verdict_obj and isinstance(verdict_obj.get("counts"), dict):
        v_counts = verdict_obj["counts"]
        for sev_key, agg_key in (
            ("Critical", "critical"),
            ("High", "high"),
            ("Medium", "medium"),
            ("Low", "low"),
            ("Info", "info"),
        ):
            sev_counts[sev_key] = int(v_counts.get(agg_key, 0))
        sev_counts["Unreachable"] = unreachable_count

    json_rate_str = (
        f"{triaged_json_valid}/{triaged_json_total} ({triaged_json_valid / triaged_json_total * 100:.1f}%)"
        if triaged_json_total
        else "N/A (0 reachable endpoints)"
    )

    exec_p = doc.add_paragraph()
    exec_parts = [
        f"Endpoints Scanned: {endpoints_scanned}",
        f"Total Findings: {len(normalized)}",
        f"Tier 1 (Deterministic): {tier1_count}",
        f"Passive Plugins: {passive_plugin_count}",
    ]
    if active_plugin_count:
        exec_parts.append(f"Active Plugins: {active_plugin_count}")
    exec_parts.extend([
        f"Tier 2 (LLM / Fallback): {tier2_count}",
        f"Unreachable: {unreachable_count}",
        f"JSON Validity Rate: {json_rate_str}",
    ])
    apply_colon_label_runs(exec_p, "  |  ".join(exec_parts))

    sev_tbl = doc.add_table(rows=2, cols=len(SEVERITY_ORDER))
    sev_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(sev_tbl)
    for col_idx, sev_name in enumerate(SEVERITY_ORDER):
        hdr_cell = sev_tbl.rows[0].cells[col_idx]
        val_cell = sev_tbl.rows[1].cells[col_idx]
        _set_cell_margins(hdr_cell, top=60, bottom=60)
        _set_cell_margins(val_cell, top=60, bottom=60)
        fill, txt_col = SEVERITY_COLORS[sev_name]
        _set_cell_shading(hdr_cell, fill)
        _format_cell_text(hdr_cell, sev_name, bold=True, size_pt=9.0, color=txt_col)
        _format_cell_text(val_cell, str(sev_counts[sev_name]), bold=True, size_pt=10.5)

    # --- Assessment Coverage Section (right after Executive Summary) ---
    cov_sec = scan_meta.get("coverage_section")
    if not isinstance(cov_sec, dict):
        cov_targets = scan_meta.get("targets")
        if cov_targets is None:
            cov_targets = sorted(unique_endpoints) if unique_endpoints else []
        cov_sec = coverage.coverage_section(
            scan_profile=str(scan_meta.get("scan_profile", "passive")),
            active_enabled=bool(scan_meta.get("active_enabled", False)),
            tier2_used=any(str(item.get("route", "")).startswith("tier2") for item in normalized),
            scope_mode=str(scan_meta.get("scope_mode") or scope.mode()),
            authorization=_xs(scan_meta.get("authorization", "")),
            targets=[_xs(t) for t in cov_targets],
        )
    coverage.add_to_docx(doc, cov_sec)

    # --- 3. Summary Findings Table ---
    h_sum = doc.add_heading("2. Summary Findings Table", level=1)
    h_sum.runs[0].font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    cols = ("ID", "Endpoint", "HTTP", "Category", "Severity", "Route", "Latency (ms)")
    sum_tbl = doc.add_table(rows=1 + len(normalized), cols=len(cols))
    sum_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(sum_tbl)

    for c_idx, col_title in enumerate(cols):
        cell = sum_tbl.rows[0].cells[c_idx]
        _set_cell_margins(cell, top=70, bottom=70, left=80, right=80)
        _set_cell_shading(cell, HEADER_FILL)
        _format_cell_text(cell, col_title, bold=True, size_pt=9.0, color=RGBColor(0xFF, 0xFF, 0xFF))

    for r_idx, item in enumerate(normalized, start=1):
        row_cells = sum_tbl.rows[r_idx].cells
        values = (
            item["id"],
            item["endpoint"],
            item["http"],
            item["category"],
            item["severity"],
            item["route"],
            item["latency_ms"],
        )
        for c_idx, val in enumerate(values):
            cell = row_cells[c_idx]
            _set_cell_margins(cell, top=55, bottom=55, left=80, right=80)
            if c_idx == 4:
                fill, txt_col = SEVERITY_COLORS.get(val, SEVERITY_COLORS["Info"])
                _set_cell_shading(cell, fill)
                _format_cell_text(cell, val, bold=True, size_pt=8.5, color=txt_col)
            else:
                if r_idx % 2 == 0:
                    _set_cell_shading(cell, ALT_ROW_FILL)
                _format_cell_text(cell, val, bold=False, size_pt=8.5)

    # --- 4. Detailed Findings ---
    h_det = doc.add_heading("3. Detailed Findings", level=1)
    h_det.runs[0].font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    actionable = [
        item for item in normalized
        if (not item["is_unreachable"]) and item["category"] != "Benign/No_Issue"
    ]
    unreachable_items = [item for item in normalized if item["is_unreachable"]]

    if not actionable:
        doc.add_paragraph("No actionable security findings (non-Benign / reachable) were detected during this scan.")
    else:
        for item in actionable:
            sub = doc.add_heading(_xs(f"{item['id']}: {item['category']} — {item['endpoint']}"), level=2)
            sub.runs[0].font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

            if item["title"] and item["title"] != item["category"]:
                title_p = doc.add_paragraph()
                title_p.paragraph_format.space_after = Pt(2)
                apply_colon_label_runs(title_p, f"Finding Title: {item['title']}", size_pt=9.5)

            meta_line = doc.add_paragraph()
            meta_line.paragraph_format.space_after = Pt(4)
            apply_colon_label_runs(
                meta_line,
                f"Severity: {item['severity']} | HTTP Status: {item['http']} | "
                f"Route: {item['route']} | Latency: {item['latency_ms']} ms"
                + (f" | Confidence: {item['confidence']}" if item["confidence"] else ""),
                size_pt=9.5,
            )

            ev_meta = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
            if item["headers"] or item["missing_security_headers"] or item["body_preview"] or ev_meta:
                ev_p = doc.add_paragraph()
                ev_p.paragraph_format.space_after = Pt(4)
                parts: list[str] = []
                if ev_meta.get("title"):
                    dup_note = " (duplicate title detected)" if ev_meta.get("duplicate_title") else ""
                    parts.append(f"Title: {ev_meta['title']}{dup_note}")
                elif ev_meta.get("duplicate_title"):
                    parts.append("Duplicate Title: Yes")
                if ev_meta.get("meta_description"):
                    parts.append(f"Meta Description: {truncate_text_boundary(ev_meta['meta_description'], 180)}")
                if item["missing_security_headers"]:
                    parts.append(f"Missing Security Headers: {', '.join(item['missing_security_headers'])}")
                if item["headers"]:
                    hdr_summary = "; ".join(f"{k}: {v}" for k, v in list(item["headers"].items())[:4])
                    parts.append(f"Headers Summary: {truncate_text_boundary(hdr_summary, 200)}")
                snippet_src = ev_meta.get("snippet") or (
                    item["body_preview"] if isinstance(item["body_preview"], str) else ""
                )
                if snippet_src:
                    parts.append(f"Snippet: {truncate_text_boundary(str(snippet_src), 280)}")
                apply_colon_label_runs(ev_p, "Captured Evidence:\n" + "\n".join(parts), size_pt=9.0)

                raw_hdrs = item.get("raw_headers") or item["headers"]
                raw_html = str(item.get("raw_html") or "")
                if raw_hdrs or raw_html:
                    raw_p = doc.add_paragraph()
                    raw_p.paragraph_format.space_after = Pt(4)
                    raw_lines: list[str] = []
                    if raw_hdrs:
                        raw_lines.append(f"Headers: {raw_hdrs}")
                    if raw_html:
                        raw_lines.append(f"HTML/Body: {truncate_text_boundary(raw_html, 600)}")
                    apply_colon_label_runs(
                        raw_p,
                        "Raw Evidence (Headers & HTML):\n" + "\n".join(raw_lines),
                        size_pt=8.5,
                    )

            if str(item.get("route", "")).startswith("tier2"):
                add_model_commentary(doc, item)
            else:
                if item["reasoning"]:
                    rs_p = doc.add_paragraph()
                    rs_p.paragraph_format.space_after = Pt(4)
                    apply_colon_label_runs(rs_p, f"Triage Reasoning: {item['reasoning']}")

                if item["exploit_analysis"]:
                    ex_p = doc.add_paragraph()
                    ex_p.paragraph_format.space_after = Pt(4)
                    apply_colon_label_runs(ex_p, f"Exploit Analysis: {item['exploit_analysis']}")

            if item["remediation"]:
                rem_p = doc.add_paragraph()
                rem_p.paragraph_format.space_after = Pt(4)
                rem_body = (
                    "; ".join(str(x) for x in item["remediation"])
                    if isinstance(item["remediation"], list)
                    else str(item["remediation"])
                )
                apply_colon_label_runs(rem_p, f"Remediation Steps: {rem_body}")

            if item["verification_check"]:
                add_verification_check_paragraph(doc, str(item["verification_check"]))

    if unreachable_items:
        u_head = doc.add_heading("Unreachable / Scan Incomplete Endpoints", level=2)
        u_head.runs[0].font.color.rgb = RGBColor(0x56, 0x65, 0x73)
        for item in unreachable_items:
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(2)
            apply_colon_label_runs(
                p,
                f"{item['id']} ({item['endpoint']}): {item['error'] or 'Target timed out or did not respond.'}",
            )

    # --- 5. Appendix / Audit Trail ---
    h_app = doc.add_heading("4. Appendix & Audit Trail", level=1)
    h_app.runs[0].font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    app_notes = [
        ("Methodology", "Read-only, low-rate HTTP GET inspection with deterministic Tier 1 rules and local CPU Tier 2 triage. No fuzzing, brute forcing, or destructive payloads were sent."),
        ("Model & Runtime", str(scan_meta.get("model_version", "Qwen/Qwen2.5-0.5B-Instruct q4_k_m GGUF (TRINETRA.ai v1.0-distill, n_gpu_layers=0)"))),
        ("Human Verification Disclaimer", "All automated triage classifications and severity hints require confirmation by a qualified security analyst before remediation or closure (needs_human_review=true)."),
    ]
    for label, text in app_notes:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(4)
        apply_colon_label_runs(p, f"{label}: {text}")

    doc.save(str(out_file))
    return out_file


def _pdf_safe_text(text: str) -> str:
    """Normalize text for built-in core PDF fonts cleanly without Unicode or XML control errors."""
    replaced = (
        untrusted.xml_safe(str(text or ""))
        .replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u2022", "*")
        .replace("\u00b7", "|")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
    )
    return replaced.encode("latin-1", "replace").decode("latin-1")


def compute_pdf_column_widths(rows: list[list[str]], usable_w: float) -> list[float]:
    """Return proportional PDF column widths so Category/Route labels avoid mid-word wraps."""
    if not rows:
        return []
    ncols = max(len(r) for r in rows)
    if ncols <= 0:
        return []
    hdr = [str(c).strip().lower() for c in rows[0]]
    if ncols == 7 and hdr[:3] == ["id", "endpoint", "http"] and "category" in hdr and "route" in hdr:
        # Proportions sum to 186mm (A4 with 12mm margins): Category=37mm & Route=32mm prevent mid-word wraps.
        base = [12.0, 51.0, 12.0, 37.0, 20.0, 32.0, 22.0]
        scale = usable_w / sum(base)
        return [round(w * scale, 2) for w in base]
    if ncols == 2:
        key_w = min(48.0, usable_w * 0.32)
        return [key_w, usable_w - key_w]
    return [usable_w / ncols] * ncols


def render_pdf_from_blocks(blocks: list[dict[str, Any]]) -> bytes:
    """Render parsed report blocks into downloadable PDF bytes using pure-Python fpdf2."""
    from fpdf import FPDF

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.set_margins(12, 14, 12)
    pdf.add_page()
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin

    for blk in blocks:
        btype = blk.get("type")
        if btype == "heading":
            lvl = int(blk.get("level", 2))
            if lvl == 1:
                pdf.set_font("Helvetica", "B", 15)
                pdf.set_text_color(27, 54, 93)
                pdf.ln(2)
                pdf.multi_cell(usable_w, 7, _pdf_safe_text(blk.get("text", "")))
                pdf.ln(2)
            elif lvl == 2:
                pdf.set_font("Helvetica", "B", 12)
                pdf.set_text_color(27, 54, 93)
                pdf.ln(3)
                pdf.multi_cell(usable_w, 6, _pdf_safe_text(blk.get("text", "")))
                pdf.ln(1)
            else:
                pdf.set_font("Helvetica", "B", 10.5)
                pdf.set_text_color(30, 41, 59)
                pdf.ln(2)
                pdf.multi_cell(usable_w, 5.5, _pdf_safe_text(blk.get("text", "")))
        elif btype == "paragraph":
            if blk.get("label"):
                pdf.set_text_color(30, 41, 59)
                pdf.set_font("Helvetica", "B", 10)
                pdf.write(5, _pdf_safe_text(str(blk["label"])))
                is_commentary = str(blk["label"]).lower().startswith("model commentary")
                pdf.set_font("Helvetica", "I" if is_commentary else "", 10)
                body_val = str(blk.get("body", "")).lstrip()
                if body_val:
                    pdf.write(5, _pdf_safe_text(f" {body_val}"))
                pdf.ln(6.0)
            else:
                pdf.set_font("Helvetica", "", 10)
                pdf.set_text_color(30, 41, 59)
                pdf.multi_cell(usable_w, 5, _pdf_safe_text(blk.get("text", "")))
                pdf.ln(1.5)
        elif btype == "verification_check":
            pdf.set_text_color(30, 41, 59)
            pdf.set_font("Helvetica", "B", 10)
            pdf.write(5, _pdf_safe_text(str(blk.get("label") or "Verification Check:")))
            pdf.set_font("Helvetica", "", 10)
            pdf.write(5, _pdf_safe_text(f" {str(blk.get('text', '')).lstrip()}"))
            pdf.ln(6.5)
        elif btype == "raw_evidence":
            pdf.set_font("Helvetica", "I", 8.5)
            pdf.set_text_color(100, 116, 139)
            concise_raw = truncate_text_boundary(str(blk.get("text", "")), 280)
            pdf.multi_cell(usable_w, 4.5, _pdf_safe_text(f"Raw Evidence Excerpt: {concise_raw}"))
            pdf.ln(1.0)
        elif btype == "list_item":
            pdf.set_font("Helvetica", "", 10)
            pdf.set_text_color(30, 41, 59)
            pdf.set_x(pdf.l_margin + 4)
            pdf.multi_cell(usable_w - 4, 5, f"* {_pdf_safe_text(blk.get('text', ''))}")
            pdf.ln(0.5)
        elif btype == "table":
            rows = blk.get("rows") or []
            if not rows:
                continue
            ncols = max(len(r) for r in rows)
            if ncols <= 0:
                continue
            col_widths = compute_pdf_column_widths(rows, usable_w)
            tbl_font_pt = 8.0 if ncols >= 7 else 8.5
            line_h = 4.8
            pdf.ln(1.5)
            for r_idx, row in enumerate(rows):
                padded = [str(row[c]) if c < len(row) else "" for c in range(ncols)]
                is_hdr = r_idx == 0
                max_lines = 1
                pdf.set_font("Helvetica", "B" if is_hdr else "", tbl_font_pt)
                for c_idx, txt in enumerate(padded):
                    cw = col_widths[c_idx]
                    est = max(
                        1,
                        len(pdf.multi_cell(cw - 2, line_h, _pdf_safe_text(txt), dry_run=True, output="LINES")),
                    )
                    if est > max_lines:
                        max_lines = est
                row_h = max_lines * line_h + 2.2
                if pdf.get_y() + row_h > pdf.h - pdf.b_margin:
                    pdf.add_page()
                y_start = pdf.get_y()
                x_cursor = pdf.l_margin
                for c_idx, txt in enumerate(padded):
                    cw = col_widths[c_idx]
                    if is_hdr:
                        pdf.set_fill_color(27, 54, 93)
                        pdf.set_text_color(255, 255, 255)
                        pdf.set_font("Helvetica", "B", tbl_font_pt)
                    else:
                        if r_idx % 2 == 1:
                            pdf.set_fill_color(248, 250, 252)
                        else:
                            pdf.set_fill_color(255, 255, 255)
                        pdf.set_text_color(30, 41, 59)
                        pdf.set_font("Helvetica", "", tbl_font_pt)
                    pdf.rect(x_cursor, y_start, cw, row_h, style="DF")
                    pdf.set_xy(x_cursor + 1, y_start + 1)
                    pdf.multi_cell(cw - 2, line_h, _pdf_safe_text(txt))
                    x_cursor += cw
                pdf.set_y(y_start + row_h)
            pdf.ln(2.5)

    return bytes(pdf.output())
