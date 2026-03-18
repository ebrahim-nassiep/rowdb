#!/usr/bin/env python3
"""
Export ROW Member Deep Research reports as PDF.

Usage:
    python3 export_pdf.py                    # Export all members with research
    python3 export_pdf.py --id 42            # Export specific member
    python3 export_pdf.py --all              # Export all members (even without research)
    python3 export_pdf.py --output report.pdf # Custom output filename
"""

import sqlite3
import argparse
import re
import textwrap
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.colors import HexColor
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER

DB_PATH = Path(__file__).parent / "row_members.db"

# ── Styles ──────────────────────────────────────────────────────────────────

def get_styles():
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        'CompanyTitle', parent=styles['Heading1'],
        fontSize=18, textColor=HexColor('#6366f1'),
        spaceAfter=4, spaceBefore=0
    ))
    styles.add(ParagraphStyle(
        'SectionHead', parent=styles['Heading2'],
        fontSize=13, textColor=HexColor('#f59e0b'),
        spaceBefore=14, spaceAfter=6
    ))
    styles.add(ParagraphStyle(
        'SubHead', parent=styles['Heading3'],
        fontSize=11, textColor=HexColor('#06b6d4'),
        spaceBefore=10, spaceAfter=4
    ))
    styles.add(ParagraphStyle(
        'MetaText', parent=styles['Normal'],
        fontSize=9, textColor=HexColor('#64748b'),
        spaceAfter=2
    ))
    styles.add(ParagraphStyle(
        'BodyText2', parent=styles['Normal'],
        fontSize=10, leading=14, spaceAfter=6,
        textColor=HexColor('#1e293b')
    ))
    styles.add(ParagraphStyle(
        'ResearchText', parent=styles['Normal'],
        fontSize=9, leading=13, spaceAfter=4,
        textColor=HexColor('#334155')
    ))
    styles.add(ParagraphStyle(
        'Label', parent=styles['Normal'],
        fontSize=9, textColor=HexColor('#64748b'),
        spaceAfter=1
    ))
    return styles


# ── PDF Building ────────────────────────────────────────────────────────────

def clean_text(text):
    """Clean text for PDF rendering — escape XML special chars."""
    if not text:
        return ""
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;")
    text = text.replace(">", "&gt;")
    return text


def format_research_for_pdf(text, styles):
    """Convert deep research text into PDF flowable elements."""
    elements = []
    if not text:
        return elements

    lines = text.split('\n')
    current_paragraph = []

    for line in lines:
        stripped = line.strip()

        # Headers
        if stripped.startswith('### '):
            if current_paragraph:
                elements.append(Paragraph(' '.join(current_paragraph), styles['ResearchText']))
                current_paragraph = []
            elements.append(Paragraph(clean_text(stripped[4:]), styles['SubHead']))
        elif stripped.startswith('## '):
            if current_paragraph:
                elements.append(Paragraph(' '.join(current_paragraph), styles['ResearchText']))
                current_paragraph = []
            elements.append(Paragraph(clean_text(stripped[3:]), styles['SectionHead']))
        elif stripped.startswith('# '):
            if current_paragraph:
                elements.append(Paragraph(' '.join(current_paragraph), styles['ResearchText']))
                current_paragraph = []
            elements.append(Paragraph(clean_text(stripped[2:]), styles['CompanyTitle']))
        # Bold section headers (e.g. "Strengths:", "Weaknesses:")
        elif re.match(r'^[A-Z][a-zA-Z\s&]+:', stripped) and len(stripped) < 80:
            if current_paragraph:
                elements.append(Paragraph(' '.join(current_paragraph), styles['ResearchText']))
                current_paragraph = []
            parts = stripped.split(':', 1)
            text_content = f"<b>{clean_text(parts[0])}:</b>{clean_text(parts[1])}" if len(parts) > 1 else f"<b>{clean_text(stripped)}</b>"
            elements.append(Paragraph(text_content, styles['ResearchText']))
        # Bullets
        elif stripped.startswith(('- ', '• ', '* ')):
            if current_paragraph:
                elements.append(Paragraph(' '.join(current_paragraph), styles['ResearchText']))
                current_paragraph = []
            bullet_text = f"&bull; {clean_text(stripped[2:])}"
            elements.append(Paragraph(bullet_text, styles['ResearchText']))
        # Empty line = paragraph break
        elif not stripped:
            if current_paragraph:
                elements.append(Paragraph(' '.join(current_paragraph), styles['ResearchText']))
                current_paragraph = []
            elements.append(Spacer(1, 4))
        # Regular text
        else:
            current_paragraph.append(clean_text(stripped))

    if current_paragraph:
        elements.append(Paragraph(' '.join(current_paragraph), styles['ResearchText']))

    return elements


def build_member_section(member, styles):
    """Build PDF elements for a single member."""
    elements = []
    m = member

    # Company header
    elements.append(Paragraph(clean_text(m['company']), styles['CompanyTitle']))

    # Contact info table
    info_rows = []
    if m.get('country'):
        info_rows.append(['Country', m['country']])
    if m.get('hq_location'):
        info_rows.append(['HQ Location', m['hq_location']])
    if m.get('contact_name'):
        info_rows.append(['Contact', f"{m['contact_name']}{' — ' + m['contact_title'] if m.get('contact_title') else ''}"])
    if m.get('contact_email'):
        info_rows.append(['Email', m['contact_email']])
    if m.get('website'):
        info_rows.append(['Website', m['website']])
    if m.get('linkedin'):
        info_rows.append(['LinkedIn', m['linkedin']])
    if m.get('member_status'):
        info_rows.append(['Status', m['member_status']])

    if info_rows:
        tbl = Table(info_rows, colWidths=[80, 400])
        tbl.setStyle(TableStyle([
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('TEXTCOLOR', (0, 0), (0, -1), HexColor('#64748b')),
            ('TEXTCOLOR', (1, 0), (1, -1), HexColor('#1e293b')),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 2),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ]))
        elements.append(tbl)
        elements.append(Spacer(1, 8))

    # Description
    if m.get('company_description'):
        elements.append(Paragraph('<b>Description:</b>', styles['Label']))
        elements.append(Paragraph(clean_text(m['company_description']), styles['BodyText2']))

    # Market segment
    if m.get('market_segment'):
        elements.append(Paragraph('<b>Market Segment:</b>', styles['Label']))
        elements.append(Paragraph(clean_text(m['market_segment']), styles['BodyText2']))

    # Outreach angle
    if m.get('outreach_angle'):
        elements.append(Paragraph('<b>Outreach Angle:</b>', styles['Label']))
        elements.append(Paragraph(clean_text(m['outreach_angle']), styles['BodyText2']))

    # Deep Research
    if m.get('deep_research') and m['deep_research'].strip():
        elements.append(Spacer(1, 10))
        elements.append(HRFlowable(width="100%", color=HexColor('#f59e0b'), thickness=1))
        elements.append(Paragraph('ChatGPT Deep Research Report', styles['SectionHead']))
        research_elements = format_research_for_pdf(m['deep_research'], styles)
        elements.extend(research_elements)

    return elements


def export_pdf(members, output_path):
    """Generate PDF from member data."""
    styles = get_styles()

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
    )

    elements = []

    # Title page
    elements.append(Spacer(1, 60))
    elements.append(Paragraph('ROW Member OSINT Report', ParagraphStyle(
        'BigTitle', fontSize=28, textColor=HexColor('#6366f1'),
        alignment=TA_CENTER, spaceAfter=12
    )))
    elements.append(Paragraph(f'{len(members)} Members', ParagraphStyle(
        'SubTitle', fontSize=14, textColor=HexColor('#64748b'),
        alignment=TA_CENTER, spaceAfter=6
    )))

    has_research = sum(1 for m in members if m.get('deep_research') and m['deep_research'].strip())
    elements.append(Paragraph(
        f'{has_research} with Deep Research reports',
        ParagraphStyle('SubTitle2', fontSize=11, textColor=HexColor('#10b981'), alignment=TA_CENTER)
    ))
    elements.append(PageBreak())

    # Each member
    for i, member in enumerate(members):
        elements.extend(build_member_section(member, styles))
        if i < len(members) - 1:
            elements.append(PageBreak())

    doc.build(elements)
    return output_path


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Export ROW Member reports as PDF")
    parser.add_argument("--id", type=int, default=0, help="Export specific member ID")
    parser.add_argument("--all", action="store_true", help="Export all members (even without research)")
    parser.add_argument("--output", type=str, default="", help="Output PDF filename")
    args = parser.parse_args()

    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row

    if args.id:
        rows = conn.execute("SELECT * FROM members WHERE id = ?", (args.id,)).fetchall()
    elif args.all:
        rows = conn.execute("SELECT * FROM members ORDER BY company").fetchall()
    else:
        # Only members with deep research
        rows = conn.execute(
            "SELECT * FROM members WHERE deep_research != '' AND deep_research IS NOT NULL ORDER BY company"
        ).fetchall()

    conn.close()

    members = [dict(r) for r in rows]

    if not members:
        print("No members found matching criteria.")
        return

    output = args.output or f"ROW_OSINT_Report_{len(members)}_members.pdf"
    output_path = Path(__file__).parent / output

    print(f"Generating PDF for {len(members)} members...")
    export_pdf(members, output_path)
    print(f"PDF saved: {output_path}")
    print(f"  Members: {len(members)}")
    print(f"  With research: {sum(1 for m in members if m.get('deep_research') and m['deep_research'].strip())}")


if __name__ == "__main__":
    main()
