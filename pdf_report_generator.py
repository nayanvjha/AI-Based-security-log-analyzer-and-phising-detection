"""
PDF Report Generator
Converts forensic reports to professional PDF format using ReportLab
"""

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle
from reportlab.platypus import KeepTogether
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from io import BytesIO
from datetime import datetime
import re


class PDFReportGenerator:
    """Generate professional PDF reports"""
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
    
    def _setup_custom_styles(self):
        """Setup custom paragraph styles for the report"""
        
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1e293b'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Section heading
        self.styles.add(ParagraphStyle(
            name='SectionHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2563eb'),
            spaceAfter=12,
            spaceBefore=20,
            fontName='Helvetica-Bold'
        ))
        
        # Subsection heading
        self.styles.add(ParagraphStyle(
            name='SubsectionHeading',
            parent=self.styles['Heading3'],
            fontSize=13,
            textColor=colors.HexColor('#475569'),
            spaceAfter=8,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        ))
        
        # Body text
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['BodyText'],
            fontSize=10,
            textColor=colors.HexColor('#0f172a'),
            alignment=TA_JUSTIFY,
            spaceAfter=8
        ))
        
        # Metadata style
        self.styles.add(ParagraphStyle(
            name='Metadata',
            parent=self.styles['Normal'],
            fontSize=9,
            textColor=colors.HexColor('#64748b'),
            spaceAfter=6
        ))
    
    def generate_pdf(self, report_data):
        """
        Generate PDF from report data
        
        Args:
            report_data (dict): Report data with text and metadata
            
        Returns:
            BytesIO: PDF file buffer
        """
        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=0.75*inch,
            leftMargin=0.75*inch,
            topMargin=0.75*inch,
            bottomMargin=0.75*inch
        )
        
        story = []
        
        # Add header
        story.extend(self._create_header(report_data))
        
        # Add report content
        story.extend(self._parse_and_format_report(report_data['report_text']))
        
        # Build PDF
        doc.build(story)
        
        buffer.seek(0)
        return buffer
    
    def _create_header(self, report_data):
        """Create report header with metadata"""
        elements = []
        
        # Title
        title = Paragraph("FORENSIC INVESTIGATION REPORT", self.styles['CustomTitle'])
        elements.append(title)
        elements.append(Spacer(1, 0.2*inch))
        
        # Metadata table
        metadata = report_data.get('metadata', {})
        case_id = report_data.get('case_id', 'N/A')
        generated_at = report_data.get('generated_at', datetime.now().isoformat())
        
        data = [
            ['Case ID:', case_id],
            ['Generated:', generated_at.split('T')[0] + ' ' + generated_at.split('T')[1][:8]],
            ['Log Format:', metadata.get('log_format', 'N/A')],
            ['Total Events:', str(metadata.get('total_events', 0))],
            ['Threat Score:', f"{metadata.get('threat_score', 0)}/100"],
            ['ML Detection:', 'ANOMALY' if metadata.get('ml_detection') else 'NORMAL'],
        ]
        
        table = Table(data, colWidths=[1.5*inch, 4*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f1f5f9')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#0f172a')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        
        elements.append(table)
        elements.append(Spacer(1, 0.3*inch))
        
        # Separator line
        line_data = [['', '', '', '']]
        line_table = Table(line_data, colWidths=[6.5*inch])
        line_table.setStyle(TableStyle([
            ('LINEABOVE', (0, 0), (-1, 0), 2, colors.HexColor('#2563eb')),
        ]))
        elements.append(line_table)
        elements.append(Spacer(1, 0.2*inch))
        
        return elements
    
    def _parse_and_format_report(self, report_text):
        """Parse markdown-style report text and format for PDF"""
        elements = []
        lines = report_text.split('\n')
        
        i = 0
        while i < len(lines):
            line = lines[i].strip()
            
            if not line:
                i += 1
                continue
            
            # Main heading (# )
            if line.startswith('# '):
                text = line[2:].strip()
                if text and text != 'FORENSIC INVESTIGATION REPORT':  # Skip duplicate title
                    elements.append(Paragraph(text, self.styles['SectionHeading']))
                    elements.append(Spacer(1, 0.1*inch))
            
            # Subheading (## )
            elif line.startswith('## '):
                text = line[3:].strip()
                elements.append(Spacer(1, 0.15*inch))
                elements.append(Paragraph(text, self.styles['SectionHeading']))
                elements.append(Spacer(1, 0.08*inch))
            
            # Sub-subheading (### )
            elif line.startswith('### '):
                text = line[4:].strip()
                elements.append(Paragraph(text, self.styles['SubsectionHeading']))
            
            # Bullet points (-, *, •)
            elif line.startswith(('- ', '* ', '• ')):
                text = line[2:].strip()
                text = f"• {text}"
                elements.append(Paragraph(text, self.styles['CustomBody']))
            
            # Numbered lists
            elif re.match(r'^\d+\.', line):
                elements.append(Paragraph(line, self.styles['CustomBody']))
            
            # Horizontal rule
            elif line.startswith('---') or line.startswith('***'):
                elements.append(Spacer(1, 0.1*inch))
                line_table = Table([['']],  colWidths=[6.5*inch])
                line_table.setStyle(TableStyle([
                    ('LINEABOVE', (0, 0), (-1, 0), 1, colors.HexColor('#cbd5e1')),
                ]))
                elements.append(line_table)
                elements.append(Spacer(1, 0.1*inch))
            
            # Bold text (**text**)
            elif '**' in line:
                text = self._format_markdown(line)
                elements.append(Paragraph(text, self.styles['CustomBody']))
            
            # Regular paragraph
            else:
                # Check if it's metadata
                if ':' in line and len(line) < 100:
                    elements.append(Paragraph(line, self.styles['Metadata']))
                else:
                    text = self._format_markdown(line)
                    elements.append(Paragraph(text, self.styles['CustomBody']))
            
            i += 1
        
        return elements
    
    def _format_markdown(self, text):
        """Convert simple markdown to ReportLab-compatible format"""
        # Bold (**text**)
        text = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', text)
        # Italic (*text*)
        text = re.sub(r'\*(.+?)\*', r'<i>\1</i>', text)
        # Code (`text`)
        text = re.sub(r'`(.+?)`', r'<font face="Courier">\1</font>', text)
        
        return text


def generate_pdf_report(report_data):
    """
    Convenience function to generate PDF
    
    Args:
        report_data (dict): Report data
        
    Returns:
        BytesIO: PDF buffer
    """
    generator = PDFReportGenerator()
    return generator.generate_pdf(report_data)
