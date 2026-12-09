"""PDF & Formula-Safe CSV Report Generator with Secret Redaction Gate (Module I: FR-100..102, FR-115, SEC-025)."""
from __future__ import annotations

import csv
import hashlib
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.security import contains_secret_pattern, redact_secrets, sanitize_csv_cell
from app.domain.risk_engine import STANDARD_LIMITATIONS


REPORT_TYPES = {
    "executive",
    "technical_vulnerability",
    "cbom_inventory",
    "quantum_risk",
    "pqc_migration",
    "benchmark",
}


def generate_csv_report(headers: List[str], rows: List[List[Any]]) -> Tuple[bytes, str]:
    """Generate UTF-8 formula-injection-safe CSV with redaction gate (FR-102, FR-115, SEC-025)."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([sanitize_csv_cell(h) for h in headers])
    for row in rows:
        safe_row = [sanitize_csv_cell(redact_secrets(str(c) if c is not None else "")) for c in row]
        writer.writerow(safe_row)
    text = buf.getvalue()
    if contains_secret_pattern(text):
        text = redact_secrets(text)
    raw = text.encode("utf-8")
    return raw, hashlib.sha256(raw).hexdigest()


def generate_pdf_report(
    *,
    report_type: str,
    organization_name: str,
    summary_metrics: Dict[str, Any],
    table_headers: List[str],
    table_rows: List[List[Any]],
    notes: List[str] | None = None,
) -> Tuple[bytes, str]:
    """Generate clean, audit-ready PDF report using ReportLab (no remote resource loading, SEC-025)."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"AntiQ {report_type.replace('_', ' ').title()} Report",
        author="AntiQ Post-Quantum Cryptography Framework",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AntiQTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "AntiQH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0e7490"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "AntiQBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
    )
    small_style = ParagraphStyle(
        "AntiQSmall",
        parent=styles["Normal"],
        fontSize=7.8,
        leading=10.5,
        textColor=colors.HexColor("#475569"),
    )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    pretty_type = report_type.replace("_", " ").title()

    elements: List[Any] = [
        Paragraph(f"AntiQ — {pretty_type} Report", title_style),
        Paragraph(
            f"<b>Organization:</b> {redact_secrets(organization_name)} &nbsp;|&nbsp; "
            f"<b>Generated:</b> {now_iso} &nbsp;|&nbsp; <b>Classification:</b> Internal Security Engineering",
            small_style,
        ),
        Spacer(1, 6 * mm),
    ]

    # Executive Summary Metrics Table
    elements.append(Paragraph("1. Posture Summary", h2_style))
    metric_rows = [[Paragraph("<b>Metric</b>", body_style), Paragraph("<b>Observed Value</b>", body_style)]]
    for k, v in summary_metrics.items():
        safe_v = redact_secrets(str(v))
        metric_rows.append([
            Paragraph(k.replace("_", " ").title(), body_style),
            Paragraph(safe_v, body_style),
        ])
    m_table = Table(metric_rows, colWidths=[68 * mm, 108 * mm])
    m_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(m_table)
    elements.append(Spacer(1, 5 * mm))

    # Main Data Table
    elements.append(Paragraph("2. Detailed Evidence & Records", h2_style))
    if table_headers and table_rows:
        col_count = len(table_headers)
        col_w = (176 * mm) / max(1, col_count)
        data = [[Paragraph(f"<b>{redact_secrets(str(h))}</b>", small_style) for h in table_headers]]
        for r in table_rows[:120]:
            data.append([Paragraph(redact_secrets(str(c if c is not None else ""))[:180], small_style) for c in r])
        d_table = Table(data, colWidths=[col_w] * col_count, repeatRows=1)
        d_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0e7490")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(d_table)
    else:
        elements.append(Paragraph("No records matched the selected report parameters.", body_style))

    # Additional Notes / Suppressions
    if notes:
        elements.append(Spacer(1, 4 * mm))
        elements.append(Paragraph("3. Suppressions, Assumptions & Notes", h2_style))
        for n in notes:
            elements.append(Paragraph(f"• {redact_secrets(n)}", body_style))

    # Mandatory Assessment Limitations & Non-Claims (FR-048, Section 7 & 26)
    elements.append(Spacer(1, 6 * mm))
    elements.append(Paragraph("Assessment Limitations & Non-Claims (SRS FR-048)", h2_style))
    elements.append(Paragraph(STANDARD_LIMITATIONS, small_style))
    elements.append(
        Paragraph(
            "Explicit Non-Claims: AntiQ reports observed handshake and certificate evidence against stated criteria. "
            "It never declares an asset 'quantum-safe', does not certify regulatory compliance, and flags all lab "
            "cryptographic outputs as lab-only.",
            small_style,
        )
    )

    doc.build(elements)
    pdf_bytes = buf.getvalue()
    sha256_hex = hashlib.sha256(pdf_bytes).hexdigest()
    return pdf_bytes, sha256_hex


def save_report_file(reports_dir: str, report_id: str, fmt: str, content: bytes) -> str:
    base = Path(reports_dir)
    base.mkdir(parents=True, exist_ok=True)
    safe_name = f"antiq_report_{report_id}.{fmt}"
    path = base / safe_name
    path.write_bytes(content)
    return str(path)
