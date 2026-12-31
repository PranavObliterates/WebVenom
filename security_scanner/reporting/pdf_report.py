"""PDF reports with optional per-finding Gemini advice.

Produces a structured, multi-section security audit PDF:
  - Cover metadata and severity breakdown table
  - Executive summary and attack-surface analysis
  - Detailed findings with grounded remediation guidance
  - OWASP coverage and a separate manual review checklist
"""
import datetime
import xml.sax.saxutils
from typing import Optional, Any, Dict

from ..models.scan_result import ScanResult
from ..verification.evidence import control_overview, evidence_lines, review_lines
from .fingerprint import finding_fingerprint
from .privacy import redacted_result, redact_text
from ..models.owasp import category_summary, category_for, finding_subtype, coverage_matrix, cwe_coverage_summary, cwe_coverage, classification_basis
from ..models.finding import Severity


_SEV_COLOR_HEX = {
    Severity.CRITICAL: "#E53E3E",
    Severity.HIGH:     "#DD6B20",
    Severity.MEDIUM:   "#D69E2E",
    Severity.LOW:      "#3182CE",
    Severity.INFO:     "#718096",
}

_SEV_BG_HEX = {
    Severity.CRITICAL: "#FFF5F5",
    Severity.HIGH:     "#FFFAF0",
    Severity.MEDIUM:   "#FFFFF0",
    Severity.LOW:      "#EBF8FF",
    Severity.INFO:     "#F7FAFC",
}

_SEV_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_RL_CACHE: Optional[Dict[str, Any]] = None


def _get_rl() -> Dict[str, Any]:
    """Lazily import ReportLab and prebuild immutable styles/tables once.

    Deferring ReportLab until PDF generation saves ~400ms and ~18MB on CLI
    commands that do not output PDFs (e.g. --help, --json, --html, --sarif).
    """
    global _RL_CACHE
    if _RL_CACHE is not None:
        return _RL_CACHE

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        KeepTogether, PageBreak, HRFlowable,
    )
    from reportlab.pdfgen import canvas

    footer_text_color = colors.HexColor("#718096")
    footer_line_color = colors.HexColor("#E2E8F0")

    class _NumberedCanvas(canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_decorations(total)
                super().showPage()
            super().save()

        def _draw_decorations(self, total: int):
            self.saveState()
            self.setFont("Helvetica", 7.5)
            self.setFillColor(footer_text_color)

            if self._pageNumber > 1:
                self.drawString(54, letter[1] - 34, "WEBVENOM — APPLICATION SECURITY ASSESSMENT REPORT")
                self.setStrokeColor(footer_line_color)
                self.setLineWidth(0.4)
                self.line(54, letter[1] - 40, letter[0] - 54, letter[1] - 40)

            self.drawRightString(letter[0] - 54, 34, f"Page {self._pageNumber} of {total}")
            self.drawString(54, 34, "CONFIDENTIAL — FOR INTERNAL SECURITY REMEDIATION ONLY")
            self.setStrokeColor(footer_line_color)
            self.setLineWidth(0.4)
            self.line(54, 44, letter[0] - 54, 44)
            self.restoreState()

    sev_color = {sev: colors.HexColor(hx) for sev, hx in _SEV_COLOR_HEX.items()}
    sev_bg = {sev: colors.HexColor(hx) for sev, hx in _SEV_BG_HEX.items()}

    cover_table_style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F7FAFC")),
        ("BOX",        (0, 0), (-1, -1), 1,   colors.HexColor("#E2E8F0")),
        ("INNERGRID",  (0, 0), (-1, -1), 0.5, colors.HexColor("#EDF2F7")),
        ("PADDING",    (0, 0), (-1, -1), 7),
    ])

    severity_table_style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),   colors.HexColor("#2B6CB0")),
        ("TEXTCOLOR",  (0, 0), (-1, 0),   colors.white),
        ("FONTNAME",   (0, 0), (-1, 0),   "Helvetica-Bold"),
        ("ALIGN",      (0, 0), (-1, -1),  "LEFT"),
        ("TEXTCOLOR",  (0, 1), (0, 1),    sev_color[Severity.CRITICAL]),
        ("TEXTCOLOR",  (0, 2), (0, 2),    sev_color[Severity.HIGH]),
        ("TEXTCOLOR",  (0, 3), (0, 3),    sev_color[Severity.MEDIUM]),
        ("TEXTCOLOR",  (0, 4), (0, 4),    sev_color[Severity.LOW]),
        ("FONTNAME",   (0, 1), (0, -1),   "Helvetica-Bold"),
        ("FONTNAME",   (0, -1), (-1, -1), "Helvetica-Bold"),
        ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#EDF2F7")),
        ("GRID",       (0, 0), (-1, -1),  0.5, colors.HexColor("#CBD5E0")),
        ("PADDING",    (0, 0), (-1, -1),  5),
    ])

    code_style_dark = TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#1A202C")),
        ("BOX",        (0, 0), (-1, -1), 1, colors.HexColor("#0D1117")),
        ("PADDING",    (0, 0), (-1, -1), 6),
    ])

    code_style_light = TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F0FFF4")),
        ("BOX",        (0, 0), (-1, -1), 1, colors.HexColor("#9AE6B4")),
        ("PADDING",    (0, 0), (-1, -1), 6),
    ])

    fix_table_style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#EDF2F7")),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("PADDING",    (0, 0), (-1, -1), 4),
    ])

    loc_table_styles = {
        sev: TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), sev_bg[sev]),
            ("BOX",        (0, 0), (-1, -1), 0.5, sev_color[sev]),
            ("PADDING",    (0, 0), (-1, -1), 4),
        ])
        for sev in Severity
    }

    _RL_CACHE = {
        "colors": colors,
        "letter": letter,
        "getSampleStyleSheet": getSampleStyleSheet,
        "ParagraphStyle": ParagraphStyle,
        "SimpleDocTemplate": SimpleDocTemplate,
        "Paragraph": Paragraph,
        "Spacer": Spacer,
        "Table": Table,
        "KeepTogether": KeepTogether,
        "PageBreak": PageBreak,
        "HRFlowable": HRFlowable,
        "NumberedCanvas": _NumberedCanvas,
        "sev_color": sev_color,
        "cover_table_style": cover_table_style,
        "severity_table_style": severity_table_style,
        "code_style_dark": code_style_dark,
        "code_style_light": code_style_light,
        "fix_table_style": fix_table_style,
        "loc_table_styles": loc_table_styles,
        "hr_color": footer_line_color,
    }
    return _RL_CACHE


# ─────────────────────────────────────────────────────────────────────────────
# Utilities
# ─────────────────────────────────────────────────────────────────────────────

def _esc(val: Any) -> str:
    """Safely escape text for ReportLab XML/HTML Paragraph parsing."""
    if val is None:
        return ""
    return xml.sax.saxutils.escape(str(val), {'"': '&quot;'})


def _wrap_code(text: Any, max_line: int = 90) -> str:
    """Word-wrap long code lines so they fit inside a fixed-width PDF column."""
    if text is None:
        return ""
    raw_text = str(text).replace("\r\n", "\n").expandtabs(4)
    if len(raw_text) <= max_line and "\n" not in raw_text:
        return raw_text
    lines = []
    for raw in raw_text.splitlines():
        while len(raw) > max_line:
            lines.append(raw[:max_line])
            raw = "    " + raw[max_line:]
        lines.append(raw)
    return "\n".join(lines)


class _Styles:
    """Centralised typography palette."""

    def __init__(self):
        rl = _get_rl()
        colors = rl["colors"]
        ParagraphStyle = rl["ParagraphStyle"]
        base = rl["getSampleStyleSheet"]()

        self.cover_title = ParagraphStyle(
            "CoverTitle", parent=base["Normal"],
            fontName="Helvetica-Bold", fontSize=24, leading=28,
            textColor=colors.HexColor("#1A202C"),
        )
        self.cover_sub = ParagraphStyle(
            "CoverSub", parent=base["Normal"],
            fontName="Helvetica", fontSize=11, leading=15,
            textColor=colors.HexColor("#4A5568"),
        )
        self.h1 = ParagraphStyle(
            "H1", parent=base["Normal"],
            fontName="Helvetica-Bold", fontSize=14, leading=18,
            textColor=colors.HexColor("#2B6CB0"),
            spaceBefore=14, spaceAfter=5,
        )
        self.h2 = ParagraphStyle(
            "H2", parent=base["Normal"],
            fontName="Helvetica-Bold", fontSize=11, leading=15,
            textColor=colors.HexColor("#2D3748"),
            spaceBefore=8, spaceAfter=3,
        )
        self.h3 = ParagraphStyle(
            "H3", parent=base["Normal"],
            fontName="Helvetica-Bold", fontSize=9.5, leading=13,
            textColor=colors.HexColor("#4A5568"),
            spaceBefore=5, spaceAfter=2,
        )
        self.body = ParagraphStyle(
            "Body", parent=base["Normal"],
            fontName="Helvetica", fontSize=9.5, leading=13.5,
            textColor=colors.HexColor("#2D3748"),
        )
        self.body_sm = ParagraphStyle(
            "BodySm", parent=base["Normal"],
            fontName="Helvetica", fontSize=8.5, leading=12,
            textColor=colors.HexColor("#4A5568"),
        )
        self.code_dark = ParagraphStyle(
            "CodeDark", parent=base["Normal"],
            fontName="Courier", fontSize=8, leading=11,
            textColor=colors.HexColor("#E2E8F0"),
        )
        self.code_light = ParagraphStyle(
            "CodeLight", parent=base["Normal"],
            fontName="Courier", fontSize=8, leading=11,
            textColor=colors.HexColor("#2D3748"),
        )


def _grade(result: ScanResult) -> str:
    if result.incomplete:
        return "INCOMPLETE — posture not established"
    if result.control_results:
        return "Policy mismatches observed" if result.findings else "Supplied policy cases matched"
    if result.critical_count:
        return "Critical findings observed"
    if result.high_count:
        return "High findings observed"
    if result.medium_count:
        return "Medium findings observed"
    if result.findings:
        return "Low or informational findings observed"
    return "No findings in analyzed scope — security not established"


# ─────────────────────────────────────────────────────────────────────────────
# Section builders
# ─────────────────────────────────────────────────────────────────────────────

def _build_cover(result: ScanResult, s: _Styles, ai_active: bool) -> list:
    rl = _get_rl()
    Paragraph = rl["Paragraph"]
    Spacer = rl["Spacer"]
    Table = rl["Table"]

    now = datetime.datetime.now().strftime("%Y-%m-%d  %H:%M")
    grade = _grade(result)
    story = [
        Paragraph("SECURITY AUDIT REPORT", s.cover_title),
        Spacer(1, 6),
        Paragraph(
            f"Target: <b>{_esc(result.app_name)}</b> &nbsp;|&nbsp; "
            f"Modes: {_esc(', '.join(result.scan_modes) or 'not recorded')} &nbsp;|&nbsp; OWASP Top 10 ({_esc(result.owasp_edition)})",
            s.cover_sub,
        ),
        Spacer(1, 16),
    ]

    meta = [
        [
            Paragraph(f"<b>Scan Date:</b> {_esc(now)}", s.body),
            Paragraph(f"<b>Files / Routes:</b> {result.files_scanned} / {result.routes_scanned}", s.body),
        ],
        [
            Paragraph(f"<b>Duration:</b> {result.scan_duration_seconds:.2f}s", s.body),
            Paragraph(f"<b>Overall Posture:</b> <b>{_esc(grade)}</b>", s.body),
        ],
        [
            Paragraph(
                f"<b>Analysis Mode:</b> {'Deterministic + optional AI advice' if ai_active else 'Deterministic Rule Engine'}",
                s.body,
            ),
            Paragraph("<b>Scanner:</b> WebVenom", s.body),
        ],
    ]
    meta.append([Paragraph(f"<b>Requests attempted:</b> {result.requests_attempted}", s.body), Paragraph(f"<b>Browser pages:</b> {result.browser_pages_tested}", s.body)])
    t = Table(meta, colWidths=[252, 252], splitInRow=1)
    t.setStyle(rl["cover_table_style"])
    story += [t, Spacer(1, 16)]
    return story


def _build_severity_table(result: ScanResult, s: _Styles) -> list:
    rl = _get_rl()
    Paragraph = rl["Paragraph"]
    Spacer = rl["Spacer"]
    Table = rl["Table"]

    info_count = sum(1 for f in result.findings if f.severity == Severity.INFO)
    story = [Paragraph("Vulnerability Severity Breakdown", s.h1)]
    rows = [
        ["Severity", "Count", "Risk Level", "Response SLA"],
        ["CRITICAL", str(result.critical_count), "Urgent",   "Patch within 24 hours"],
        ["HIGH",     str(result.high_count),     "Severe",   "Remediate in current sprint"],
        ["MEDIUM",   str(result.medium_count),   "Moderate", "Address in release cycle"],
        ["LOW / INFO", str(result.low_count + info_count), "Minor", "Harden as best practice"],
        ["TOTAL",    str(len(result.findings)),  "—",        result.summary()],
    ]
    t = Table(rows, colWidths=[80, 55, 90, 279])
    t.setStyle(rl["severity_table_style"])
    story += [t, Spacer(1, 16)]
    return story


def _build_ai_summary(ai: Dict[str, str], s: _Styles, ai_active: bool) -> list:
    rl = _get_rl()
    Paragraph = rl["Paragraph"]
    Spacer = rl["Spacer"]

    badge = "Gemini 2.5 Flash" if ai_active else "Deterministic Rule Engine"
    story = [Paragraph(f"Executive Security Summary  <font color='#4A5568' size='9'>({badge})</font>", s.h1)]

    for section_key, label in [
        ("executive_summary",  "1. Executive Summary"),
        ("risk_assessment",    "2. Attack Surface &amp; Risk Analysis"),
        ("remediation_plan",   "3. Prioritised Remediation Roadmap"),
    ]:
        story.append(Paragraph(f"<b>{label}</b>", s.h2))
        content = ai.get(section_key, "")
        for para in content.split("\n\n"):
            para = para.strip()
            if not para:
                continue
            if para[0].isdigit() and ". " in para[:4]:
                story.append(Paragraph(_esc(para).replace("\n", "<br/>"), s.body_sm))
            else:
                story.append(Paragraph(_esc(para).replace("\n", "<br/>"), s.body))
            story.append(Spacer(1, 4))

    story.append(Spacer(1, 10))
    return story


def _build_code_box(code: str, s: _Styles, dark: bool = True):
    """Render a code block as a dark (vulnerable) or light (fixed) table cell."""
    rl = _get_rl()
    Paragraph = rl["Paragraph"]
    Table = rl["Table"]

    wrapped = _wrap_code(code)
    style = s.code_dark if dark else s.code_light
    t = Table(
        [[Paragraph(_esc(wrapped).replace("\n", "<br/>"), style)]],
        colWidths=[504], splitInRow=1,
    )
    t.setStyle(rl["code_style_dark"] if dark else rl["code_style_light"])
    return t


def _build_findings(
    result: ScanResult,
    per_finding_ai: Dict[int, Dict[str, str]],
    s: _Styles,
) -> list:
    rl = _get_rl()
    Paragraph = rl["Paragraph"]
    Spacer = rl["Spacer"]
    Table = rl["Table"]
    KeepTogether = rl["KeepTogether"]
    HRFlowable = rl["HRFlowable"]
    loc_table_styles = rl["loc_table_styles"]
    fix_table_style = rl["fix_table_style"]
    hr_color = rl["hr_color"]
    default_loc_style = loc_table_styles[Severity.INFO]

    story = [
        Paragraph("Detailed Vulnerability Findings", s.h1),
        Spacer(1, 6),
    ]

    if result.warnings:
        story.append(Paragraph("<b>Scan Warnings</b>", s.h3))
        for warning in result.warnings:
            story.append(Paragraph(f"&bull; {_esc(warning)}", s.body_sm))
        story.append(Spacer(1, 6))

    if not result.findings:
        if result.control_results:
            message = control_overview(result)
        elif result.incomplete:
            message = "Scan incomplete. Review missing evidence before drawing conclusions."
        else:
            message = "No findings in the analyzed inputs. Security remains unverified."
        story.append(Paragraph(message, s.body))
        return story

    sorted_findings = sorted(
        enumerate(result.findings),
        key=lambda x: (_SEV_ORDER.get(x[1].severity, 99), x[1].vuln_type.value),
    )
    append_story = story.append

    for display_num, (orig_idx, f) in enumerate(sorted_findings, 1):
        sev_hex = _SEV_COLOR_HEX.get(f.severity, "#718096")
        loc_style = loc_table_styles.get(f.severity, default_loc_style)
        ai_data = per_finding_ai.get(orig_idx)

        header = (
            f"<b>#{display_num} &nbsp; [{_esc(f.severity.value)}] &nbsp; "
            f"{_esc(f.vuln_type.value)}</b>"
            f"<font color='{sev_hex}'> &nbsp; {_esc(category_for(f, result.owasp_edition))} ({_esc(classification_basis(f, result.owasp_edition))})</font>"
            f" &nbsp; <font size='8' color='#718096'>({_esc(f.source)})</font>"
        )

        file_loc = f"{_esc(f.file)}:{f.line}" if f.line and f.line > 0 else _esc(f.file)
        loc_row = Table(
            [[
                Paragraph(f"<b>Endpoint:</b> {_esc(f.endpoint)}", s.body_sm),
                Paragraph(f"<b>File:</b> {file_loc}", s.body_sm),
            ]],
            colWidths=[252, 252], splitInRow=1,
        )
        loc_row.setStyle(loc_style)
        evidence = Paragraph(f"<b>Rule:</b> {_esc(f.rule_id or f.vuln_type.value)} | <b>Subtype:</b> {_esc(finding_subtype(f))} | <b>Status:</b> {_esc(f.status)} | <b>Confidence:</b> {_esc(f.confidence)} | <b>CWE:</b> {_esc(f.cwe or 'unspecified')}", s.body_sm)

        append_story(KeepTogether([
            Paragraph(header, s.h2),
            loc_row,
            evidence,
            Paragraph(f"<b>Fingerprint:</b> {finding_fingerprint(f)}", s.body_sm),
        ]))
        append_story(Spacer(1, 5))

        if f.code_snippet:
            append_story(Paragraph("<b>Observed code or evidence:</b>", s.h3))
            append_story(_build_code_box(f.code_snippet, s, dark=True))
            append_story(Spacer(1, 5))

        if f.explanation:
            append_story(Paragraph(
                f"<b>Risk Explanation:</b> {_esc(f.explanation)}", s.body
            ))
            append_story(Spacer(1, 4))

        if ai_data and ai_data.get("origin") == "fallback":
            append_story(Paragraph("Optional AI advice unavailable. Using local guidance.", s.body_sm))
        elif ai_data:
            append_story(Paragraph(
                "<b>Optional AI advisory (unverified)</b> "
                "<font color='#4A5568' size='8'>(Gemini 2.5 Flash)</font>",
                s.h3,
            ))

            if ai_data.get("technical_detail"):
                append_story(Paragraph(
                    _esc(ai_data["technical_detail"]).replace("\n", "<br/>"), s.body_sm
                ))
                append_story(Spacer(1, 5))

            if ai_data.get("validation"):
                append_story(Paragraph(f"<b>Validation:</b> {_esc(ai_data['validation'])}", s.body_sm))
            if ai_data.get("fixed_code"):
                append_story(Paragraph("<b>Suggested implementation (unverified):</b>", s.h3))
                append_story(_build_code_box(ai_data["fixed_code"], s, dark=False))
                append_story(Spacer(1, 4))

            if ai_data.get("why_fix_works"):
                append_story(Paragraph(
                    f"<b>Suggested rationale (unverified):</b> {_esc(ai_data['why_fix_works']).replace(chr(10), '<br/>')}",
                    s.body_sm,
                ))
                append_story(Spacer(1, 4))

            if ai_data.get("owasp_context"):
                append_story(Paragraph(
                    f"<b>OWASP &amp; CWE:</b> {_esc(ai_data['owasp_context']).replace(chr(10), '<br/>')}",
                    s.body_sm,
                ))
                append_story(Spacer(1, 4))

        if f.fix_recommendation:
            append_story(Paragraph(
                f"<b>Remediation:</b> {_esc(f.fix_recommendation)}", s.body
            ))
        if f.fix_before or f.fix_after:
            fix_rows = []
            if f.fix_before:
                fix_rows.append([
                    Paragraph("<b>Vulnerable:</b>", s.body_sm),
                    Paragraph(f"<font face='Courier'>{_esc(f.fix_before).replace(chr(10), '<br/>')}</font>", s.body_sm),
                ])
            if f.fix_after:
                fix_rows.append([
                    Paragraph("<b>Suggested:</b>", s.body_sm),
                    Paragraph(f"<font face='Courier'>{_esc(f.fix_after).replace(chr(10), '<br/>')}</font>", s.body_sm),
                ])
            ft = Table(fix_rows, colWidths=[70, 434], splitInRow=1)
            ft.setStyle(fix_table_style)
            append_story(Spacer(1, 4))
            append_story(ft)

        if f.reference:
            append_story(Spacer(1, 2))
            append_story(Paragraph(
                f"<b>Reference:</b> <font color='#2B6CB0'>{_esc(f.reference)}</font>",
                s.body_sm,
            ))

        append_story(HRFlowable(width="100%", thickness=0.4, color=hr_color))
        append_story(Spacer(1, 10))

    return story


def _coverage_overview(result, matrix, s):
    rl = _get_rl()
    colors = rl["colors"]
    paragraph = rl["Paragraph"]
    data = [["Category", "Findings", "Selected", "Partial", "Skipped", "Unsupported"]]
    summary = category_summary(result, matrix=matrix)
    for row in summary:
        checks = row["checks"]
        data.append([paragraph(_esc(row["category"]), s.body_sm), row["findings"],
                     checks["attempted"], checks["attempted-incomplete"], checks["skipped"], checks["unsupported"]])
    table = rl["Table"](data, colWidths=[220, 56, 56, 46, 52, 74], repeatRows=1,
                        style=[
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2B6CB0")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, -1), 8),
                            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EDF2F7")]),
                        ])
    guidance = []
    if result.incomplete:
        guidance.append("Resolve the scan warnings and repeat the incomplete scan.")
    urgent = result.critical_count + result.high_count
    if urgent:
        guidance.append(f"Priority review: {urgent} high or critical.")
    skipped = sorted({row["mode"] for row in matrix if row["state"] == "skipped"})
    if not result.scan_modes:
        guidance.append("No scan modes recorded. Treat skipped checks as unverified.")
    elif skipped:
        guidance.append("Skipped modes include " + ", ".join(skipped) + ".")
    guidance.append("Review unsupported checks separately. Zero findings cannot establish safety.")
    story = [
        paragraph("OWASP category overview", s.h1),
        paragraph(_esc(" ".join(guidance)), s.body),
        rl["Spacer"](1, 10),
        table,
        rl["Spacer"](1, 8),
        paragraph("Findings count observations. The last four columns count check definitions. "
                  "Selected means the mode was requested. Partial means it was selected during "
                  "an incomplete scan. Neither confirms execution of an individual check.", s.body_sm),
        paragraph("Manual review checklist", s.h2),
        paragraph("These suggested reviews are separate from scanner results.", s.body_sm),
    ]
    for row in summary:
        code = row["category"].split(":")[0] if row["category"].startswith("A") else "Unmapped"
        story.append(rl["Spacer"](1, 4))
        story.append(paragraph(f"<b>{_esc(code)}</b> &nbsp; {_esc(row['review'])}", s.body))
    return story


def save_pdf_report(
    result: ScanResult,
    filepath: str = "security_report.pdf",
    api_key: Optional[str] = None,
    prompt_for_key: bool = False,
    *,
    offline: bool = False,
) -> str:
    """Generate and save a professional PDF security audit report.

    Executive posture and classification are deterministic. A Gemini API key
    enables optional generic advisory text, not verified code remediation.

    Without a key all sections fall back to deterministic rules-based content
    derived directly from the scanner's findings.

    Args:
        result:          ScanResult from scanning the application.
        filepath:        Destination PDF path.
        api_key:         Session-only Gemini key (never saved to disk).
        prompt_for_key:  If True, prompt interactively when key is absent.
        offline:         Skip all key lookup, prompts and AI calls, even with a key.

    Returns:
        The output filepath.
    """
    from .ai_advisor import (
        _generate_fallback_summary,
        generate_per_finding_analysis,
        get_session_api_key,
    )

    result = redacted_result(result)
    key = None if offline else get_session_api_key(api_key, prompt_if_missing=prompt_for_key)

    # Factual posture and counts are deterministic even when AI advice is enabled.
    ai_summary = _generate_fallback_summary(result)
    per_finding_ai: Dict[int, Dict[str, str]] = {}
    if key:
        per_finding_ai = generate_per_finding_analysis(
            result.findings, result.app_name, api_key=key, owasp_edition=result.owasp_edition
        )

    ai_summary = {k: redact_text(v) for k, v in ai_summary.items()}
    per_finding_ai = {i: {k: redact_text(v) for k, v in entry.items()} for i, entry in per_finding_ai.items()}
    rl = _get_rl()
    s = _Styles()

    doc = rl["SimpleDocTemplate"](
        filepath,
        pagesize=rl["letter"],
        leftMargin=54, rightMargin=54,
        topMargin=54,  bottomMargin=54,
    )

    story: list = []
    ai_active = any(entry.get("origin") == "gemini" for entry in per_finding_ai.values())
    story += _build_cover(result, s, ai_active)
    story += _build_severity_table(result, s)
    story += _build_ai_summary(ai_summary, s, False)
    story.append(rl["PageBreak"]())
    matrix = coverage_matrix(result)
    story += _coverage_overview(result, matrix, s)
    if result.control_results:
        story.append(rl["Paragraph"]("Python control tests", s.h1))
        for line in evidence_lines(result):
            story.append(rl["Paragraph"](_esc(line), s.body_sm))
    story.append(rl["PageBreak"]())
    story += _build_findings(result, per_finding_ai, s)
    story.append(rl["PageBreak"]())
    story.append(rl["Paragraph"]("Coverage and limitations", s.h1))
    story.append(rl["Paragraph"]("Attempted means the associated scanner path was selected, not that every vulnerability was tested or absent. Unsupported and skipped checks require separate verification.", s.body))
    for row in matrix:
        story.append(rl["Paragraph"](_esc(f"{row['category']} | {row['subtype']} | {row['state']}"), s.body_sm))
    if result.owasp_edition == "2025":
        story.append(rl["Paragraph"]("Published CWE catalogue", s.h1))
        story.append(rl["Paragraph"]("Scanner counts exclude Python control tests. Unsupported means no scanner candidate. Each detector covers only its implemented pattern.", s.body))
        for row in cwe_coverage_summary(result):
            story.append(rl["Paragraph"](_esc(f"{row['category']}: {row['candidate_detector']} candidate-covered / {row['listed']} listed; {row['unsupported']} unsupported"), s.body_sm))
        rows = cwe_coverage(result)
        story.append(rl["Paragraph"]("Reference entries and specialist reviews", s.h2))
        for line in review_lines(rows):
            story.append(rl["Paragraph"](_esc(line), s.body_sm))
        for category in sorted({row["category"] for row in rows}):
            story.append(rl["Paragraph"](_esc(category), s.h3))
            for state in ("attempted", "attempted-incomplete", "skipped", "unsupported"):
                ids = [row["cwe"] for row in rows if row["category"] == category and row["state"] == state]
                if ids:
                    story.append(rl["Paragraph"](_esc(f"{state}: {', '.join(ids)}"), s.body_sm))

    doc.build(story, canvasmaker=rl["NumberedCanvas"])
    return filepath
