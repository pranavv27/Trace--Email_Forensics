"""ReportLab PDF Forensic Investigation Report Generator."""

import io
from datetime import datetime, timezone
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.email import Email
from app.models.forensics import ForensicInvestigation


def generate_investigation_pdf(email_obj: Email, inv: ForensicInvestigation) -> bytes:
    """Generate a comprehensive PDF forensic investigation report."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=44,
        leftMargin=44,
        topMargin=44,
        bottomMargin=44,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleCustom",
        parent=styles["Title"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "H2Custom",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1e3a8a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = styles["BodyText"]
    small_style = ParagraphStyle(
        "SmallCustom",
        parent=styles["BodyText"],
        fontSize=8.5,
        textColor=colors.HexColor("#475569"),
    )

    elements = []
    elements.append(Paragraph("SentinelMail Forensics — Investigation Report", title_style))
    elements.append(
        Paragraph(
            f"Investigation ID: <b>{inv.investigation_uid}</b> &nbsp;|&nbsp; "
            f"Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            small_style,
        )
    )
    elements.append(Spacer(1, 10))

    # Disclaimer Box
    elements.append(Paragraph(f"<b>Notice:</b> {inv.disclaimer}", small_style))
    elements.append(Spacer(1, 12))

    # Threat Assessment Summary
    latest_scan = email_obj.scan_results[-1] if email_obj.scan_results else None
    elements.append(Paragraph("1. Threat Assessment Summary", h2_style))
    summary_rows = [
        ["Field", "Value"],
        ["Subject", (email_obj.subject or "")[:120]],
        ["Sender", email_obj.sender],
        ["Recipient", email_obj.recipient or "N/A"],
        ["Message-ID", (email_obj.message_id or "N/A")[:80]],
        ["Raw Email SHA-256", email_obj.raw_eml_sha256],
        ["Classification", latest_scan.category if latest_scan else "Unscanned"],
        ["Risk Score (0-100)", f"{latest_scan.risk_score}/100" if latest_scan else "N/A"],
        [
            "ML Confidence",
            f"{latest_scan.model_confidence:.1%}" if latest_scan and latest_scan.model_confidence is not None else "N/A",
        ],
        ["Authentication", f"SPF={email_obj.spf_result} | DKIM={email_obj.dkim_result} | DMARC={email_obj.dmarc_result}"],
    ]
    tbl = Table(summary_rows, colWidths=[140, 380])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ]
        )
    )
    elements.append(tbl)

    if latest_scan:
        elements.append(Spacer(1, 8))
        elements.append(Paragraph(f"<b>Explanation:</b> {latest_scan.explanation_summary}", body_style))
        if latest_scan.indicators:
            elements.append(Paragraph("2. Threat Indicators", h2_style))
            ind_rows = [["Severity", "Indicator", "Evidence"]]
            for ind in latest_scan.indicators[:15]:
                ind_rows.append([ind.severity.upper(), ind.title[:50], (ind.evidence_value or "")[:60]])
            itbl = Table(ind_rows, colWidths=[70, 210, 240])
            itbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ]
                )
            )
            elements.append(itbl)

    # URL Intelligence
    if email_obj.urls:
        elements.append(Paragraph("3. URL & Domain Threat Intelligence", h2_style))
        url_rows = [["Domain", "Risk", "VirusTotal", "URLhaus", "Resolved IP"]]
        for u in email_obj.urls[:15]:
            vt_txt = (
                f"{u.virustotal_status} ({u.virustotal_malicious_count}/{u.virustotal_total_engines})"
                if u.virustotal_malicious_count is not None
                else u.virustotal_status
            )
            url_rows.append([u.domain[:35], u.risk_level.upper(), vt_txt[:28], u.urlhaus_status, u.resolved_ip or "N/A"])
        utbl = Table(url_rows, colWidths=[140, 65, 130, 85, 100])
        utbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ]
            )
        )
        elements.append(utbl)

    # Evidence Records & Integrity
    elements.append(Paragraph("4. Forensic Evidence Records", h2_style))
    ev_rows = [["Type", "Title", "SHA-256 (Prefix)"]]
    for ev in inv.evidence_records:
        ev_rows.append([ev.record_type, ev.title[:55], ev.sha256_hash[:24] + "..."])
    etbl = Table(ev_rows, colWidths=[100, 260, 160])
    etbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ]
        )
    )
    elements.append(etbl)
    elements.append(Spacer(1, 8))
    elements.append(Paragraph(f"<b>Evidence Bundle SHA-256:</b> {inv.evidence_bundle_sha256}", small_style))

    doc.build(elements)
    return buffer.getvalue()
