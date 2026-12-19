"""Lightweight Word (.docx) Audit Report Generator for TRINETRA.ai.

Generates clean, submission-ready security audit reports using `python-docx` only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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


def _format_cell_text(
    cell: Any,
    text: str,
    bold: bool = False,
    size_pt: float = 9.5,
    color: RGBColor | None = None,
) -> None:
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after = Pt(1)
    run = p.add_run(text)
    run.font.name = "Calibri"
    run.font.size = Pt(size_pt)
    run.bold = bold
    if color is not None:
        run.font.color.rgb = color


def _normalize_finding(idx: int, raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw scan/UT result while never labeling unreachable endpoints Benign."""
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

    return {
        "id": str(raw.get("id") or f"F-{idx:02d}"),
        "endpoint": str(raw.get("url") or raw.get("endpoint") or raw.get("path") or "-"),
        "http": http_status,
        "category": category,
        "severity": severity,
        "route": route,
        "latency_ms": latency,
        "json_valid": json_valid,
        "is_unreachable": is_unreachable,
        "headers": raw.get("headers") or {},
        "missing_security_headers": raw.get("missing_security_headers") or [],
        "body_preview": raw.get("body_preview") or raw.get("evidence") or "",
        "error": raw.get("error") or "",
        "reasoning": raw.get("reasoning") or "",
        "confidence": raw.get("confidence") or "",
        "exploit_analysis": raw.get("exploit_analysis"),
        "remediation": raw.get("remediation") or raw.get("fix_steps"),
        "verification_check": raw.get("verification_check") or raw.get("verification_step") or "",
    }


def generate_audit_docx(
    scan_meta: dict[str, Any],
    findings: list[dict[str, Any]],
    output_path: str | Path,
) -> Path:
    """Render a formal Word (.docx) security audit report to `output_path`."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    normalized = [_normalize_finding(i, f) for i, f in enumerate(findings, start=1)]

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

    sub_p = doc.add_paragraph()
    sub_p.paragraph_format.space_after = Pt(10)
    sub_run = sub_p.add_run("Automated Read-Only Triage & Tiered Routing Assessment")
    sub_run.font.size = Pt(10.5)
    sub_run.font.color.rgb = RGBColor(0x56, 0x65, 0x73)

    ts = scan_meta.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    meta_rows = [
        ("Target", str(scan_meta.get("target", "N/A"))),
        ("Scan Timestamp", str(ts)),
        ("Scope", str(scan_meta.get("scope", "Read-Only Low-Rate HTTP Audit"))),
        ("Engine", str(scan_meta.get("engine", "TRINETRA.ai v1.0-distill"))),
        ("Total Endpoints Scanned", str(scan_meta.get("total_endpoints", len(normalized)))),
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
            if item["route"] == "tier1_rules":
                tier1_count += 1
            else:
                tier2_count += 1

    json_rate_str = (
        f"{triaged_json_valid}/{triaged_json_total} ({triaged_json_valid / triaged_json_total * 100:.1f}%)"
        if triaged_json_total
        else "N/A (0 reachable endpoints)"
    )

    exec_p = doc.add_paragraph()
    exec_p.add_run(
        f"Endpoints Scanned: {len(normalized)}  |  "
        f"Tier 1 (Deterministic): {tier1_count}  |  "
        f"Tier 2 (LLM / Fallback): {tier2_count}  |  "
        f"Unreachable: {unreachable_count}  |  "
        f"JSON Validity Rate: {json_rate_str}"
    )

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
            sub = doc.add_heading(f"{item['id']}: {item['category']} — {item['endpoint']}", level=2)
            sub.runs[0].font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

            meta_line = doc.add_paragraph()
            meta_line.paragraph_format.space_after = Pt(4)
            r_meta = meta_line.add_run(
                f"Severity: {item['severity']} | HTTP Status: {item['http']} | "
                f"Route: {item['route']} | Latency: {item['latency_ms']} ms"
                + (f" | Confidence: {item['confidence']}" if item["confidence"] else "")
            )
            r_meta.bold = True
            r_meta.font.size = Pt(9.5)

            if item["headers"] or item["missing_security_headers"] or item["body_preview"]:
                ev_p = doc.add_paragraph()
                ev_p.paragraph_format.space_after = Pt(4)
                ev_p.add_run("Captured Evidence:\n").bold = True
                parts: list[str] = []
                if item["headers"]:
                    parts.append(f"Headers: {item['headers']}")
                if item["missing_security_headers"]:
                    parts.append(f"Missing Security Headers: {', '.join(item['missing_security_headers'])}")
                if item["body_preview"]:
                    parts.append(f"Snippet: {str(item['body_preview'])[:280]}")
                ev_run = ev_p.add_run("\n".join(parts))
                ev_run.font.size = Pt(9.0)

            if item["reasoning"]:
                rs_p = doc.add_paragraph()
                rs_p.paragraph_format.space_after = Pt(4)
                rs_p.add_run("Triage Reasoning: ").bold = True
                rs_p.add_run(str(item["reasoning"]))

            if item["exploit_analysis"]:
                ex_p = doc.add_paragraph()
                ex_p.paragraph_format.space_after = Pt(4)
                ex_p.add_run("Exploit Analysis: ").bold = True
                ex_p.add_run(str(item["exploit_analysis"]))

            if item["remediation"]:
                rem_p = doc.add_paragraph()
                rem_p.paragraph_format.space_after = Pt(4)
                rem_p.add_run("Remediation Steps: ").bold = True
                if isinstance(item["remediation"], list):
                    rem_p.add_run("; ".join(str(x) for x in item["remediation"]))
                else:
                    rem_p.add_run(str(item["remediation"]))

            if item["verification_check"]:
                ver_p = doc.add_paragraph()
                ver_p.paragraph_format.space_after = Pt(8)
                ver_p.add_run("Verification Check: ").bold = True
                ver_p.add_run(str(item["verification_check"]))

    if unreachable_items:
        u_head = doc.add_heading("Unreachable / Scan Incomplete Endpoints", level=2)
        u_head.runs[0].font.color.rgb = RGBColor(0x56, 0x65, 0x73)
        for item in unreachable_items:
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(2)
            p.add_run(f"{item['id']} ({item['endpoint']}): ").bold = True
            p.add_run(item["error"] or "Target timed out or did not respond.")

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
        p.add_run(f"{label}: ").bold = True
        p.add_run(text)

    doc.save(str(out_file))
    return out_file
