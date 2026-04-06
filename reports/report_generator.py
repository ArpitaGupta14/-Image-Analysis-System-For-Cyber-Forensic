"""
PDF Forensic Report Generator
Generates professional court-ready PDF forensic reports using ReportLab.
"""
import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm, cm
from reportlab.lib import colors
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                 TableStyle, Image as RLImage, HRFlowable,
                                 PageBreak, KeepTogether)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.platypus.flowables import HRFlowable

# ─── COLOUR PALETTE ──────────────────────────────────────────────────────────
DARK_BLUE   = colors.HexColor('#1A2B4A')
MID_BLUE    = colors.HexColor('#2E5FA3')
LIGHT_BLUE  = colors.HexColor('#D6E4F7')
GREEN       = colors.HexColor('#1E7A3A')
AMBER       = colors.HexColor('#D97706')
RED         = colors.HexColor('#B91C1C')
LIGHT_GREY  = colors.HexColor('#F5F5F5')
MID_GREY    = colors.HexColor('#9CA3AF')
TEXT_DARK   = colors.HexColor('#1F2937')
WHITE       = colors.white


def verdict_color(verdict):
    mapping = {'AUTHENTIC': GREEN, 'SUSPICIOUS': AMBER, 'FORGED': RED}
    return mapping.get(verdict, MID_GREY)


def score_bar_color(score):
    if score <= 35:  return GREEN
    if score <= 65:  return AMBER
    return RED


def generate_pdf_report(img_record, case_record, image_path, report_dir):
    """
    Generate a complete forensic PDF report.
    
    Args:
        img_record: ForensicImage model instance
        case_record: ForensicCase model instance
        image_path: Absolute path to original image
        report_dir: Directory to save the PDF
    
    Returns:
        Path to generated PDF
    """
    os.makedirs(report_dir, exist_ok=True)
    filename = f"Forensic_Report_{case_record.case_id}_{img_record.id}.pdf"
    output_path = os.path.join(report_dir, filename)

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=20*mm,
        rightMargin=20*mm,
        topMargin=15*mm,
        bottomMargin=20*mm,
        title=f"Forensic Report — {case_record.case_id}"
    )

    story = []
    styles = _build_styles()

    # ── COVER PAGE ─────────────────────────────────────────────────────────
    story += _cover_page(case_record, img_record, styles)
    story.append(PageBreak())

    # ── SECTION 1: IMAGE DETAILS ──────────────────────────────────────────
    story += _section_image_details(img_record, image_path, styles)
    story.append(Spacer(1, 6*mm))

    # ── SECTION 2: HASH & CHAIN OF CUSTODY ───────────────────────────────
    story += _section_chain_of_custody(img_record, styles)
    story.append(Spacer(1, 6*mm))

    # ── SECTION 3: METADATA ANALYSIS ─────────────────────────────────────
    story += _section_metadata(img_record, styles)
    story.append(Spacer(1, 6*mm))

    # ── SECTION 4: ELA ANALYSIS ───────────────────────────────────────────
    story += _section_ela(img_record, image_path, styles)
    story.append(Spacer(1, 6*mm))

    # ── SECTION 5: FORGERY SCORE & VERDICT ───────────────────────────────
    story += _section_verdict(img_record, styles)
    story.append(Spacer(1, 6*mm))

    # ── SECTION 6: CONCLUSION ─────────────────────────────────────────────
    story += _section_conclusion(img_record, case_record, styles)

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return output_path


# ─── STYLES ───────────────────────────────────────────────────────────────────

def _build_styles():
    base = getSampleStyleSheet()
    return {
        'title': ParagraphStyle('title', parent=base['Normal'],
            fontSize=26, textColor=WHITE, fontName='Helvetica-Bold',
            alignment=TA_CENTER, spaceAfter=4),
        'subtitle': ParagraphStyle('subtitle', parent=base['Normal'],
            fontSize=13, textColor=LIGHT_BLUE, fontName='Helvetica',
            alignment=TA_CENTER, spaceAfter=2),
        'section_header': ParagraphStyle('section_header', parent=base['Normal'],
            fontSize=13, textColor=WHITE, fontName='Helvetica-Bold',
            alignment=TA_LEFT, leftIndent=4, spaceAfter=6),
        'body': ParagraphStyle('body', parent=base['Normal'],
            fontSize=9.5, textColor=TEXT_DARK, fontName='Helvetica',
            leading=14, spaceAfter=4),
        'label': ParagraphStyle('label', parent=base['Normal'],
            fontSize=9, textColor=MID_BLUE, fontName='Helvetica-Bold',
            spaceAfter=1),
        'value': ParagraphStyle('value', parent=base['Normal'],
            fontSize=9, textColor=TEXT_DARK, fontName='Helvetica',
            spaceAfter=1),
        'small_grey': ParagraphStyle('small_grey', parent=base['Normal'],
            fontSize=8, textColor=MID_GREY, fontName='Helvetica', spaceAfter=2),
        'verdict_big': ParagraphStyle('verdict_big', parent=base['Normal'],
            fontSize=22, fontName='Helvetica-Bold', alignment=TA_CENTER),
        'anomaly': ParagraphStyle('anomaly', parent=base['Normal'],
            fontSize=9, textColor=RED, fontName='Helvetica',
            leftIndent=10, spaceAfter=2),
        'mono': ParagraphStyle('mono', parent=base['Normal'],
            fontSize=7.5, textColor=TEXT_DARK, fontName='Courier',
            leading=11, spaceAfter=2),
    }


# ─── HELPERS ──────────────────────────────────────────────────────────────────

def _section_box(title, styles):
    """Blue header bar for a section."""
    header = Table([[Paragraph(f"▶  {title}", styles['section_header'])]],
                   colWidths=[170*mm])
    header.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), DARK_BLUE),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('ROUNDEDCORNERS', [4, 4, 4, 4]),
    ]))
    return [header, Spacer(1, 3*mm)]


def _kv_table(rows, col_widths=(60*mm, 110*mm)):
    """Key-value table with alternating row colors."""
    data = [[Paragraph(f"<b>{k}</b>", ParagraphStyle('kh', fontSize=9,
                textColor=DARK_BLUE, fontName='Helvetica-Bold')),
             Paragraph(str(v) if v else '—', ParagraphStyle('kv', fontSize=9,
                textColor=TEXT_DARK, fontName='Helvetica', leading=12))]
            for k, v in rows]

    style = TableStyle([
        ('GRID', (0,0), (-1,-1), 0.3, colors.HexColor('#E0E0E0')),
        ('ROWBACKGROUNDS', (0,0), (-1,-1), [LIGHT_GREY, WHITE]),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ])
    t = Table(data, colWidths=list(col_widths))
    t.setStyle(style)
    return t


def _header_footer(canvas, doc):
    """Draw header and footer on every page."""
    canvas.saveState()
    w, h = A4

    # Header line
    canvas.setFillColor(DARK_BLUE)
    canvas.rect(0, h - 12*mm, w, 12*mm, fill=True, stroke=False)
    canvas.setFillColor(WHITE)
    canvas.setFont('Helvetica-Bold', 9)
    canvas.drawString(20*mm, h - 8*mm, "DIGITAL FORENSIC REPORT — CONFIDENTIAL")
    canvas.setFont('Helvetica', 8)
    canvas.drawRightString(w - 20*mm, h - 8*mm, f"Page {doc.page}")

    # Footer line
    canvas.setFillColor(DARK_BLUE)
    canvas.rect(0, 0, w, 10*mm, fill=True, stroke=False)
    canvas.setFillColor(MID_GREY)
    canvas.setFont('Helvetica', 7)
    canvas.drawString(20*mm, 3.5*mm, "AI-Assisted Digital Forensic Image Analysis System")
    canvas.drawRightString(w - 20*mm, 3.5*mm,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    canvas.restoreState()


# ─── PAGE SECTIONS ────────────────────────────────────────────────────────────

def _cover_page(case, img, styles):
    elements = []
    elements.append(Spacer(1, 20*mm))

    # Cover background table
    verdict = img.verdict or 'PENDING'
    vc = verdict_color(verdict)

    cover_data = [[
        Paragraph("DIGITAL FORENSIC INVESTIGATION", styles['subtitle']),
    ]]
    cover = Table([[Paragraph("FORENSIC ANALYSIS REPORT", styles['title'])]],
                  colWidths=[170*mm])
    cover.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), DARK_BLUE),
        ('TOPPADDING', (0,0), (-1,-1), 16),
        ('BOTTOMPADDING', (0,0), (-1,-1), 16),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
    ]))
    elements.append(cover)
    elements.append(Spacer(1, 2*mm))

    subtitle = Table([[Paragraph("AI-Assisted Digital Forensic Image Analysis System", styles['subtitle'])]],
                     colWidths=[170*mm])
    subtitle.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), MID_BLUE),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
    ]))
    elements.append(subtitle)
    elements.append(Spacer(1, 12*mm))

    # Case info table
    case_data = [
        ['Case ID', case.case_id, 'Investigator', case.investigator_name],
        ['Report Date', datetime.now().strftime('%d %B %Y'), 'Report Time', datetime.now().strftime('%H:%M:%S')],
        ['Image File', img.original_filename, 'File Format', img.file_format or '—'],
    ]
    ct = Table(case_data, colWidths=[35*mm, 55*mm, 35*mm, 45*mm])
    ct.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (0,-1), LIGHT_BLUE),
        ('BACKGROUND', (2,0), (2,-1), LIGHT_BLUE),
        ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONTNAME', (2,0), (2,-1), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
        ('TOPPADDING', (0,0), (-1,-1), 7),
        ('BOTTOMPADDING', (0,0), (-1,-1), 7),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('TEXTCOLOR', (0,0), (-1,-1), TEXT_DARK),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    elements.append(ct)
    elements.append(Spacer(1, 10*mm))

    # VERDICT banner
    verdict_data = [[
        Paragraph(f"ANALYSIS VERDICT", ParagraphStyle('vl', fontSize=10,
            textColor=WHITE, fontName='Helvetica', alignment=TA_CENTER)),
        Paragraph(verdict, ParagraphStyle('vv', fontSize=18,
            textColor=WHITE, fontName='Helvetica-Bold', alignment=TA_CENTER)),
        Paragraph(f"Forgery Score: {img.forgery_score:.1f}%", ParagraphStyle('vs', fontSize=10,
            textColor=WHITE, fontName='Helvetica', alignment=TA_CENTER)),
    ]]
    vt = Table(verdict_data, colWidths=[55*mm, 60*mm, 55*mm])
    vt.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), vc),
        ('TOPPADDING', (0,0), (-1,-1), 14),
        ('BOTTOMPADDING', (0,0), (-1,-1), 14),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    elements.append(vt)

    if case.notes:
        elements.append(Spacer(1, 8*mm))
        elements.append(Paragraph(f"<b>Case Notes:</b> {case.notes}", styles['body']))

    return elements


def _section_image_details(img, image_path, styles):
    elements = []
    elements += _section_box("1. IMAGE DETAILS", styles)

    rows = [
        ("Original Filename", img.original_filename),
        ("File Format", img.file_format or '—'),
        ("File Size", f"{(img.file_size or 0) / 1024:.1f} KB"),
        ("Dimensions", f"{img.image_width} × {img.image_height} pixels"),
        ("Analysis Date", (img.analyzed_at or datetime.utcnow()).strftime('%Y-%m-%d %H:%M:%S UTC')),
    ]
    elements.append(_kv_table(rows))

    # Show original image if it exists
    if os.path.exists(image_path):
        try:
            max_w, max_h = 80*mm, 60*mm
            ri = RLImage(image_path, width=max_w, height=max_h, kind='bound')
            t = Table([[ri]], colWidths=[170*mm])
            t.setStyle(TableStyle([
                ('ALIGN', (0,0), (-1,-1), 'CENTER'),
                ('TOPPADDING', (0,0), (-1,-1), 6),
                ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ]))
            elements.append(Spacer(1, 3*mm))
            elements.append(t)
            elements.append(Paragraph("Figure 1: Original submitted image", styles['small_grey']))
        except Exception:
            pass

    return elements


def _section_chain_of_custody(img, styles):
    elements = []
    elements += _section_box("2. CHAIN OF CUSTODY — HASH VERIFICATION", styles)
    elements.append(Paragraph(
        "The following cryptographic hashes were computed immediately upon image submission, "
        "before any analysis. These values confirm the image was not altered during investigation.",
        styles['body']))
    elements.append(Spacer(1, 3*mm))

    rows = [
        ("MD5 Hash",    img.md5_hash or 'Not computed'),
        ("SHA-1 Hash",  img.sha1_hash or 'Not computed'),
        ("SHA-256 Hash", img.sha256_hash or 'Not computed'),
    ]
    elements.append(_kv_table(rows, col_widths=(40*mm, 130*mm)))
    return elements


def _section_metadata(img, styles):
    elements = []
    elements += _section_box("3. EXIF METADATA ANALYSIS", styles)

    meta = img.image_metadata
    rows = [
        ("EXIF Data Present",   "Yes" if meta.get('exif_present') else "No"),
        ("Camera Make",         meta.get('camera_make') or '—'),
        ("Camera Model",        meta.get('camera_model') or '—'),
        ("Image Software",      meta.get('image_software') or '—'),
        ("Date Taken",          meta.get('datetime_original') or '—'),
        ("Date Modified",       meta.get('datetime_modified') or '—'),
        ("GPS Coordinates",     f"{meta.get('gps_latitude')}, {meta.get('gps_longitude')}" if meta.get('gps_present') else 'Not present'),
        ("Flash Used",          meta.get('flash_used') or '—'),
        ("ISO Speed",           meta.get('iso') or '—'),
        ("Focal Length",        meta.get('focal_length') or '—'),
        ("Metadata Completeness", f"{meta.get('metadata_completeness_score', 0):.0f}%"),
        ("Editing Software Detected", "⚠ YES — " + str(meta.get('editing_software_name')) if meta.get('editing_software_detected') else "No"),
        ("Thumbnail Mismatch",  "⚠ YES" if meta.get('thumbnail_mismatch') else "No"),
        ("Date Inconsistency",  "⚠ YES" if meta.get('datetime_inconsistency') else "No"),
    ]
    elements.append(_kv_table(rows))

    anomalies = meta.get('anomalies', [])
    if anomalies:
        elements.append(Spacer(1, 3*mm))
        elements.append(Paragraph("<b>⚠ Metadata Anomalies Detected:</b>", styles['label']))
        for a in anomalies:
            elements.append(Paragraph(f"• {a}", styles['anomaly']))

    return elements


def _section_ela(img, image_path, styles):
    elements = []
    elements += _section_box("4. ERROR LEVEL ANALYSIS (ELA)", styles)

    elements.append(Paragraph(
        "Error Level Analysis re-saves the image at a known compression level and measures pixel "
        "differences. Authentic images show uniform error levels. Tampered regions exhibit "
        "significantly higher error levels due to different compression history.",
        styles['body']))
    elements.append(Spacer(1, 3*mm))

    ela = img.ela_results
    rows = [
        ("ELA Mean Intensity",        f"{ela.get('mean_ela', 0):.4f}"),
        ("ELA Maximum Intensity",     f"{ela.get('max_ela', 0):.4f}"),
        ("ELA Std Deviation",         f"{ela.get('std_ela', 0):.4f}"),
        ("High ELA Region %",         f"{ela.get('high_ela_percentage', 0):.2f}%"),
        ("Region Variance",           f"{ela.get('region_variance', 0):.4f}"),
        ("JPEG Quality Used",         str(ela.get('quality_used', 90))),
    ]
    elements.append(_kv_table(rows))

    # ELA image
    ela_path = img.ela_image_path
    if ela_path and os.path.exists(ela_path):
        try:
            ri_orig = RLImage(image_path, width=80*mm, height=60*mm, kind='bound')
            ri_ela  = RLImage(ela_path, width=80*mm, height=60*mm, kind='bound')
            img_table = Table(
                [[ri_orig, ri_ela],
                 [Paragraph("Original Image", styles['small_grey']),
                  Paragraph("ELA Visualization (brighter = higher error)", styles['small_grey'])]],
                colWidths=[85*mm, 85*mm]
            )
            img_table.setStyle(TableStyle([
                ('ALIGN', (0,0), (-1,-1), 'CENTER'),
                ('TOPPADDING', (0,0), (-1,-1), 4),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ]))
            elements.append(Spacer(1, 4*mm))
            elements.append(img_table)
        except Exception:
            pass

    return elements


def _section_verdict(img, styles):
    elements = []
    elements += _section_box("5. FORGERY SCORE & ML VERDICT", styles)

    score = img.forgery_score or 0
    verdict = img.verdict or 'PENDING'
    confidence = img.confidence or 0
    vc = verdict_color(verdict)

    # Score display
    verdict_p = Paragraph(verdict, ParagraphStyle('vbig', fontSize=24,
        fontName='Helvetica-Bold', textColor=vc, alignment=TA_CENTER))
    score_p   = Paragraph(f"Forgery Probability Score: <b>{score:.1f}%</b>",
        ParagraphStyle('sp', fontSize=12, fontName='Helvetica',
        textColor=TEXT_DARK, alignment=TA_CENTER))
    conf_p    = Paragraph(f"Model Confidence: {confidence:.1f}%",
        ParagraphStyle('cp', fontSize=9.5, textColor=MID_GREY,
        fontName='Helvetica', alignment=TA_CENTER))

    vbox = Table([[verdict_p], [score_p], [conf_p]], colWidths=[170*mm])
    vbox.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), LIGHT_GREY),
        ('TOPPADDING', (0,0), (-1,-1), 10),
        ('BOTTOMPADDING', (0,0), (-1,-1), 10),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('BOX', (0,0), (-1,-1), 1.5, vc),
    ]))
    elements.append(vbox)
    elements.append(Spacer(1, 4*mm))

    # Score interpretation
    interp = {
        'AUTHENTIC':  "Score 0–35%: The image shows no significant signs of digital manipulation. "
                      "ELA levels are uniform and metadata is consistent with an authentic photograph.",
        'SUSPICIOUS': "Score 36–65%: The image shows some indicators that warrant further investigation. "
                      "Manual expert review is recommended before drawing conclusions.",
        'FORGED':     "Score 66–100%: The image shows strong signs of digital manipulation. "
                      "Multiple forensic signals indicate tampering has occurred."
    }
    elements.append(Paragraph(interp.get(verdict, ''), styles['body']))

    # Feature importance
    fi = img.feature_importance
    if fi:
        elements.append(Spacer(1, 4*mm))
        elements.append(Paragraph("<b>Signal Contribution to Score:</b>", styles['label']))
        fi_rows = [[k, f"{v:.1f}%"] for k, v in sorted(fi.items(), key=lambda x: -x[1])]
        fi_table = Table(fi_rows, colWidths=[120*mm, 50*mm])
        fi_table.setStyle(TableStyle([
            ('GRID', (0,0), (-1,-1), 0.3, colors.HexColor('#E0E0E0')),
            ('ROWBACKGROUNDS', (0,0), (-1,-1), [LIGHT_GREY, WHITE]),
            ('FONTSIZE', (0,0), (-1,-1), 8.5),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 8),
            ('ALIGN', (1,0), (1,-1), 'RIGHT'),
            ('TEXTCOLOR', (0,0), (-1,-1), TEXT_DARK),
        ]))
        elements.append(fi_table)

    return elements


def _section_conclusion(img, case, styles):
    elements = []
    elements += _section_box("6. CONCLUSION & EXAMINER NOTES", styles)

    verdict = img.verdict or 'PENDING'
    conclusions = {
        'AUTHENTIC': (
            f"Based on comprehensive automated forensic analysis, the image "
            f"'{img.original_filename}' submitted under Case {case.case_id} "
            f"shows no significant indicators of digital manipulation. "
            f"The ELA analysis reveals uniform compression characteristics, "
            f"and the metadata is internally consistent. "
            f"The system assigns a forgery probability score of {img.forgery_score:.1f}%, "
            f"classifying the image as AUTHENTIC."
        ),
        'SUSPICIOUS': (
            f"The image '{img.original_filename}' (Case {case.case_id}) presents "
            f"some anomalies that could not be definitively attributed to natural "
            f"image processing. A forgery score of {img.forgery_score:.1f}% was assigned. "
            f"Manual review by a qualified forensic examiner is strongly recommended "
            f"before this evidence is used in legal proceedings."
        ),
        'FORGED': (
            f"The image '{img.original_filename}' (Case {case.case_id}) shows "
            f"strong forensic indicators of digital manipulation. "
            f"A forgery probability score of {img.forgery_score:.1f}% was assigned. "
            f"The ELA analysis and/or metadata examination revealed significant "
            f"anomalies inconsistent with an unaltered image. "
            f"This image should be treated as potentially tampered evidence and "
            f"subjected to further manual forensic examination."
        ),
    }
    elements.append(Paragraph(conclusions.get(verdict, 'Analysis pending.'), styles['body']))
    elements.append(Spacer(1, 5*mm))

    # Disclaimer
    disclaimer_style = ParagraphStyle('disc', fontSize=8, textColor=MID_GREY,
        fontName='Helvetica-Oblique', leading=12, borderPad=5)
    elements.append(HRFlowable(width="100%", thickness=0.5, color=MID_GREY))
    elements.append(Spacer(1, 2*mm))
    elements.append(Paragraph(
        "DISCLAIMER: This report is generated by an automated AI-assisted forensic analysis system. "
        "Results should be reviewed and verified by a qualified human forensic examiner before use in "
        "legal proceedings. The system's verdict is probabilistic, not absolute.",
        disclaimer_style))

    return elements
