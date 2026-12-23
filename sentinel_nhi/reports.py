"""Render authorized inventory, audit and finding reports."""

import csv
from io import BytesIO, StringIO
import json
from pathlib import Path
from xml.sax.saxutils import escape

from fastapi import Response
from sentinel_nhi.engine import ENGINE_VERSION
from sentinel_nhi.lifecycle import RULE_VERSION
from sentinel_nhi.risk import MODEL_VERSION


INVENTORY_FIELDS = (
    "name", "arn", "kind", "types", "classification", "policy_status", "lifecycle", "provisional",
    "last_use_utc", "current_bindings", "historical_bindings", "coverage_notes",
    "risk_band", "risk_possible_bands", "risk_lower", "risk_upper", "missing_factors",
)
AUDIT_FIELDS = ("operation", "identity_arn", "actor", "utc_time", "reason", "scan_version", "baseline_version",
                "prior_baseline_version", "finding_id", "expires_utc", "source_event_ids", "observed_scan_utc", "observed_coverage", "observed_errors")


def csv_value(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        value = json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and (value[:1] in ("\t", "\r", "\n") or
                                   value.lstrip()[:1] in ("=", "+", "-", "@", "＝", "＋", "－", "＠")):
        return "'" + value
    return value


def attachment(body, filename, media_type):
    return Response(body, media_type=media_type, headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store",
    })


def csv_report(filename, metadata, fields, rows):
    buffer = StringIO(newline="")
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL)
    writer.writerow(["record", *metadata, *fields])
    values = list(map(csv_value, metadata.values()))
    writer.writerow(["metadata", *values, *["" for _ in fields]])
    for row in rows:
        writer.writerow(["evidence", *values, *[csv_value(row.get(key)) for key in fields]])
    return attachment(buffer.getvalue().encode("utf-8-sig"), filename, "text/csv")


def inventory_rows(rows):
    for row in rows:
        lifecycle, risk = row["lifecycle"] or {}, row["risk"] or {}
        bindings = lifecycle.get("bindings", [])
        yield {
            "name": row["name"], "arn": row["arn"], "kind": row["kind"], "types": row["types"],
            "classification": row.get("classification"), "policy_status": row["policy_status"],
            "lifecycle": lifecycle.get("state"), "provisional": lifecycle.get("provisional"),
            "last_use_utc": (lifecycle.get("last_use") or {}).get("event_time"),
            "current_bindings": [item["label"] for item in bindings if item["live"]],
            "historical_bindings": [item["label"] for item in bindings if not item["live"]],
            "coverage_notes": lifecycle.get("coverage_notes"),
            "risk_band": (risk.get("display_band") or risk.get("band") or "Uncertain") if risk else "Unavailable",
            "risk_possible_bands": (risk.get("presentation") or {}).get("possible_bands"),
            "risk_lower": risk.get("lower"), "risk_upper": risk.get("upper"), "missing_factors": risk.get("missing"),
        }


def metadata(snapshot, scan, filters, version):
    return {
        "project_id": snapshot["project_id"], "region": snapshot["region"],
        "scan_collected_utc": scan["collected_at"], "scan_version": version,
        "coverage": scan["collection_status"], "stale": scan["stale"],
        "data_origin": scan.get("data_origin", "live_scan"),
        "synthetic": bool(scan.get("synthetic")),
        "coverage_errors": scan["errors"], "filters": filters,
        "engine_version": ENGINE_VERSION, "lifecycle_version": RULE_VERSION, "risk_version": MODEL_VERSION,
    }


def findings_pdf(meta, rows, summary=(), executive=()):
    """Findings PDF; ``summary`` lines (audit bundle) render under the
    matching-findings count, before the per-finding blocks.

    ``executive`` is an iterable of ``(heading, lines)`` sections (audit
    bundle) rendered as the first page(s), before the findings report;
    an empty heading renders its lines without a section title."""
    from reportlab import __file__ as reportlab_path
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer

    fonts = Path(reportlab_path).parent / "fonts"
    regular, bold = "SentinelReportRegular", "SentinelReportBold"
    pdfmetrics.registerFont(TTFont(regular, str(fonts / "Vera.ttf")))
    pdfmetrics.registerFont(TTFont(bold, str(fonts / "VeraBd.ttf")))
    out = BytesIO()
    ink, muted, green = map(colors.HexColor, ("#132C3B", "#3B5563", "#17604D"))
    title = ParagraphStyle("Title", fontName=bold, fontSize=25, leading=29, textColor=ink, spaceAfter=12)
    section = ParagraphStyle("Section", fontName=bold, fontSize=12, leading=16, textColor=green,
                             spaceBefore=11, spaceAfter=4, keepWithNext=True)
    detail = ParagraphStyle("Detail", fontName=regular, fontSize=9.5, leading=13.5, textColor=ink, spaceAfter=4)
    note = ParagraphStyle("Note", parent=detail, fontSize=8.5, leading=12, textColor=muted)
    document = SimpleDocTemplate(out, pagesize=A4, leftMargin=46, rightMargin=46, topMargin=60, bottomMargin=46,
                                 title="Sentinel-NHI findings", author="Sentinel-NHI")

    def paragraph(value, style=detail):
        cleaned = "".join(char if char in "\t\n\r" or ord(char) >= 32 else " " for char in str(value))
        return Paragraph(escape(cleaned), style)

    def decoration(canvas, doc):
        canvas.setFont(bold, 9)
        canvas.setFillColor(green)
        canvas.drawString(46, A4[1] - 33, "SENTINEL-NHI  /  GOVERNANCE")
        canvas.setStrokeColor(colors.HexColor("#D4E0DC"))
        canvas.line(46, A4[1] - 43, A4[0] - 46, A4[1] - 43)
        canvas.line(46, 34, A4[0] - 46, 34)
        canvas.setFont(regular, 8)
        canvas.setFillColor(muted)
        canvas.drawString(46, 22, "Authorized workspace evidence")
        canvas.drawRightString(A4[0] - 46, 22, f"Page {doc.page}")

    filters = ", ".join(f"{key} = {value}" for key, value in meta["filters"].items() if value) or "All visible findings"
    story = []
    if executive:
        story.append(paragraph("Executive summary", title))
        for heading, lines in executive:
            if heading:
                story.append(paragraph(heading, section))
            story.extend(paragraph(line) for line in lines)
        story.append(PageBreak())
    story += [
        paragraph("Findings report", title),
        paragraph(f"AWS project {meta['project_id']}  /  {meta['region']}"),
        *([paragraph("SYNTHETIC DEMO DATA \u2014 generated fixture, not live AWS evidence.")] if meta.get("synthetic") else []),
        paragraph(f"Saved scan {meta['scan_collected_utc']}  /  {meta['coverage']} coverage"
                  + ("  /  Stale" if meta["stale"] else "")),
        paragraph(f"Scan version {meta['scan_version']}", note),
        paragraph(f"Engine {meta['engine_version']}  /  Lifecycle {meta['lifecycle_version']}  /  Risk {meta['risk_version']}", note),
        paragraph(f"Filters  /  {filters}"),
        paragraph(f"{len(rows)} matching findings"),
        *[paragraph(line, note) for line in summary],
    ]
    if meta["coverage_errors"]:
        errors = ", ".join(f"{item.get('operation', 'Source')} ({item.get('code', 'unknown')})"
                           for item in meta["coverage_errors"])
        story.append(paragraph("Scan coverage errors  /  " + errors, note))
    story.append(Spacer(1, 8))
    if not rows:
        story.append(paragraph("No findings matched the selected filters."))
    for row in rows:
        evidence = row["evidence"]
        block = [
            paragraph(f"{row.get('finding_type') or row['kind']}  /  {row['severity']}  /  {row['state']}", section),
            paragraph(row["identity"], note),
            paragraph(evidence.get("summary", "Evidence summary unavailable.")),
            paragraph(f"First observed {row['first_seen']}  /  Last observed {row['last_seen']}", note),
            paragraph(f"Alert {row['delivery_state']}  /  Attempts {row.get('attempts') or 0}", note),
        ]
        if evidence.get("uncertainty"):
            block.append(paragraph("Evidence limits  /  " + evidence["uncertainty"], note))
        references = [f"{key.replace('_', ' ')} {evidence[key]}" for key in
                      ("scan_version", "baseline_version", "rule_version", "model_version") if key in evidence]
        if references:
            block.append(paragraph("Evidence versions  /  " + "  /  ".join(references), note))
        if row.get("suppressed_until"):
            block.append(paragraph("Suppressed until " + row["suppressed_until"], note))
        block.append(paragraph(f"Finding ID {row['id']}", note))
        story.append(KeepTogether(block))
    document.build(story, onFirstPage=decoration, onLaterPages=decoration)
    return attachment(out.getvalue(), "sentinel-findings.pdf", "application/pdf")
