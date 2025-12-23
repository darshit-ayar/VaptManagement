
import os
from io import BytesIO
from django.conf import settings
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, PageBreak
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

def get_logo_images():
    """Retrieves logo images from media directory."""
    logo_left_path = os.path.join(settings.MEDIA_ROOT, "OTlogo.jpg")
    logo_right_path = os.path.join(settings.MEDIA_ROOT, "HomeIcon.png")
    
    left_img = None
    right_img = None

    if os.path.exists(logo_left_path):
        try:
            left_img = Image(logo_left_path, width=20*mm, height=20*mm)
        except Exception:
            pass

    if os.path.exists(logo_right_path):
        try:
            right_img = Image(logo_right_path, width=20*mm, height=20*mm)
        except Exception:
            pass
            
    return left_img, right_img

def header_footer(canvas, doc):
    """Draws the header and footer on every page."""
    canvas.saveState()
    
    # --- Footer ---
    page_width, page_height = doc.pagesize
    
    # Draw a colored strip at bottom
    canvas.setFillColor(colors.HexColor("#0f172a")) # Slate 900
    canvas.rect(0, 0, page_width, 15*mm, fill=1, stroke=0)
    
    # Text in footer
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica", 9)
    canvas.drawCentredString(page_width / 2, 6*mm, "Orange Technolab Pvt. Ltd. | www.orangetechnolab.com")
    
    # Page Number
    page_num = f"Page {doc.page}"
    canvas.drawRightString(page_width - 10*mm, 6*mm, page_num)
    
    canvas.restoreState()

def generate_pdf_report(scan_metadata, findings, output_buffer):
    """
    Generates a PDF report.
    
    scan_metadata: dict with 'target', 'date', 'scan_type'
    findings: list of dicts with keys: 'severity', 'title', 'url', 'description', 'solution'
    output_buffer: file-like object (BytesIO)
    """
    
    # Setup Document
    doc = SimpleDocTemplate(
        output_buffer,
        pagesize=A4, # Vertical A4
        topMargin=20*mm,
        bottomMargin=20*mm, # Space for footer
        leftMargin=15*mm,
        rightMargin=15*mm
    )
    
    story = []
    styles = getSampleStyleSheet()
    
    # Custom Styles
    style_title = ParagraphStyle(
        'ReportTitle',
        parent=styles['Title'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=30,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#1e293b"), # Slate 800
        spaceAfter=10*mm
    )
    
    style_heading = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#334155"), # Slate 700
        spaceBefore=5*mm,
        spaceAfter=5*mm,
        borderPadding=5,
        borderColor=colors.HexColor("#e2e8f0"),
        borderWidth=0,
        backColor=None
    )
    
    style_normal = ParagraphStyle(
        'NormalText',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#475569") # Slate 600
    )

    style_cell = ParagraphStyle(
        'CellText',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=11,
        textColor=colors.black
    )
    
    # --- Header Logos & Title ---
    left_logo, right_logo = get_logo_images()
    
    header_data = [
        [left_logo or "", Paragraph("<b>Security Scan Report</b><br/><font size=10>Confidential</font>", style_title), right_logo or ""]
    ]
    
    t_header = Table(header_data, colWidths=[30*mm, 120*mm, 30*mm])
    t_header.setStyle(TableStyle([
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(t_header)
    story.append(Spacer(1, 10*mm))
    
    # --- Scan Information Box ---
    # Create a nice looking box for metadata
    meta_style = ParagraphStyle('Meta', parent=style_normal, fontSize=11, leading=16)
    
    meta_data = [
        [Paragraph(f"<b>Target:</b> {scan_metadata.get('target')}", meta_style)],
        [Paragraph(f"<b>Date:</b> {scan_metadata.get('date')}", meta_style)],
        [Paragraph(f"<b>Scan Type:</b> {scan_metadata.get('scan_type', 'Vulnerability Scan')}", meta_style)],
        [Paragraph(f"<b>Total Findings:</b> {len(findings)}", meta_style)],
    ]
    
    t_meta = Table(meta_data, colWidths=[170*mm])
    t_meta.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f8fafc")), # Slate 50
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 12),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 10*mm))
    
    # --- Executive Summary (Risk Counts) ---
    story.append(Paragraph("Executive Summary", style_heading))
    
    high_count = len([f for f in findings if f['severity'].lower() == 'high'])
    medium_count = len([f for f in findings if f['severity'].lower() == 'medium'])
    low_count = len([f for f in findings if f['severity'].lower() == 'low'])
    info_count = len(findings) - (high_count + medium_count + low_count)
    
    # Colored boxes
    def create_stat_box(label, count, color_hex):
        text = f'''
            <para align=center>
                <font size=24 color={color_hex}><b>{count}</b></font><br/>
                <font size=10 color="#64748b"><b>{label}</b></font>
            </para>
        '''
        return Paragraph(text, style_normal)

    stats_data = [[
        create_stat_box("HIGH", high_count, "#ef4444"),   # Red
        create_stat_box("MEDIUM", medium_count, "#f59e0b"), # Amber
        create_stat_box("LOW", low_count, "#22c55e"),     # Green
        create_stat_box("INFO", info_count, "#3b82f6"),   # Blue
    ]]
    
    t_stats = Table(stats_data, colWidths=[42*mm]*4)
    t_stats.setStyle(TableStyle([
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOX', (0,0), (0,0), 0.5, colors.HexColor("#e5e7eb")),
        ('BOX', (1,0), (1,0), 0.5, colors.HexColor("#e5e7eb")),
        ('BOX', (2,0), (2,0), 0.5, colors.HexColor("#e5e7eb")),
        ('BOX', (3,0), (3,0), 0.5, colors.HexColor("#e5e7eb")),
        ('BACKGROUND', (0,0), (-1,-1), colors.white),
        ('PADDING', (0,0), (-1,-1), 10),
    ]))
    story.append(t_stats)
    story.append(Spacer(1, 10*mm))
    
    # --- Findings Details ---
    story.append(Paragraph("Detailed Findings", style_heading))
    
    if not findings:
        story.append(Paragraph("No vulnerabilities detected.", style_normal))
    else:
        # Table Header
        headers = ["Severity", "Vulnerability", "URL / Details", "Suggestion"]
        table_data = [[Paragraph(f"<b>{h}</b>", style_cell) for h in headers]]
        
        # Table Content
        for f in findings:
            # Colorize severity
            sev = f.get('severity', 'Info').title()
            sev_color = "black"
            if sev == "High": sev_color = "#ef4444"
            elif sev == "Medium": sev_color = "#f59e0b"
            elif sev == "Low": sev_color = "#22c55e"
            
            sev_para = Paragraph(f"<b><font color='{sev_color}'>{sev}</font></b>", style_cell)
            title_para = Paragraph(f"<b>{f.get('title','')}</b>", style_cell)
            
            # Combine URL and Description for compactness
            desc_text = f"<b>URL:</b> {f.get('url','')}<br/><br/>{f.get('description','')[:500]}"
            if len(f.get('description','')) > 500:
                desc_text += "..."
            url_desc_para = Paragraph(desc_text, style_cell)
            
            sol_para = Paragraph(f"{f.get('solution','')[:300]}", style_cell)
            
            table_data.append([sev_para, title_para, url_desc_para, sol_para])

        # Column Widths
        # Total A4 width ~210mm. Margins 15+15=30. Usable = 180mm.
        # Sev: 20mm, Title: 40mm, Desc: 70mm, Sol: 50mm
        cols = [20*mm, 45*mm, 65*mm, 50*mm]
        
        t_findings = Table(table_data, colWidths=cols, repeatRows=1)
        t_findings.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f1f5f9")), # Header BG
            ('LINEBELOW', (0,0), (-1,0), 1, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
            ('PADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(t_findings)

    # Build PDF
    doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
