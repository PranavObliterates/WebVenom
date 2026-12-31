"""Generate static HTML report from scan results."""
import html as _html_stdlib
from datetime import datetime
from typing import List, Optional
from ..models.scan_result import ScanResult
from ..verification.evidence import control_overview, evidence_lines, review_lines
from .fingerprint import finding_fingerprint
from .privacy import redacted_result
from ..models.owasp import category_summary, category_for, finding_subtype, coverage_matrix, cwe_coverage, cwe_coverage_summary, classification_basis

SEVERITY_COLORS = {
    "CRITICAL": "#dc3545",
    "HIGH": "#fd7e14",
    "MEDIUM": "#ffc107",
    "LOW": "#17a2b8",
    "INFO": "#6c757d",
}

_SEVERITY_STYLE = {
    sev: (color, sev.lower()) for sev, color in SEVERITY_COLORS.items()
}

_MONO_FONT = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace'

_CSS = f"""    <style>
        *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
            background: #f6f8fa;
            color: #1f2328;
            font-size: 14px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 960px;
            margin: 0 auto;
            padding: 24px 20px 40px;
        }}
        .header {{
            background: #ffffff;
            border: 1px solid #d0d7de;
            border-top: 3px solid #1f2328;
            border-radius: 3px;
            padding: 18px 20px;
            margin-bottom: 16px;
        }}
        .eyebrow {{
            font-family: {_MONO_FONT};
            font-size: 11px;
            font-weight: 600;
            letter-spacing: 0.06em;
            color: #57606a;
            margin-bottom: 4px;
        }}
        .header h1 {{
            font-size: 20px;
            font-weight: 600;
            color: #1f2328;
            margin-bottom: 12px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 8px;
        }}
        .stat {{
            background: #f6f8fa;
            border: 1px solid #d0d7de;
            border-radius: 2px;
            padding: 7px 10px;
        }}
        .stat-label {{
            display: block;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: #57606a;
        }}
        .stat-value {{
            font-family: {_MONO_FONT};
            font-size: 13px;
            font-weight: 600;
            color: #1f2328;
        }}
        .summary-bar {{
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin: 14px 0 18px;
        }}
        .summary-badge {{
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 5px 11px;
            border: 1px solid #d0d7de;
            border-radius: 3px;
            background: #ffffff;
            color: #1f2328;
            font-family: {_MONO_FONT};
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
        }}
        .summary-badge:hover {{
            background: #f3f4f6;
            border-color: #8c959f;
        }}
        .summary-badge.active {{
            background: #1f2328;
            color: #ffffff;
            border-color: #1f2328;
        }}
        .swatch {{
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 1px;
        }}
        .notice {{
            background: #ffffff;
            border: 1px solid #d0d7de;
            border-radius: 3px;
            padding: 12px 16px;
            margin-bottom: 14px;
            font-size: 13px;
        }}
        .notice-warn {{ border-left: 4px solid #bf8700; }}
        .notice-info {{ border-left: 4px solid #0969da; }}
        .notice h2, .notice-title {{
            font-size: 13px;
            font-weight: 600;
            margin-bottom: 6px;
            color: #1f2328;
        }}
        .notice ul {{ padding-left: 18px; }}
        .notice li {{ margin: 3px 0; }}
        .category-summary {{ overflow-x: auto; }}
        .category-summary table {{ width: 100%; border-collapse: collapse; }}
        .category-summary th, .category-summary td {{ padding: 6px; text-align: right; border-bottom: 1px solid #d0d7de; }}
        .category-summary th:first-child {{ text-align: left; }}
        .finding {{
            background: #ffffff;
            border: 1px solid #d0d7de;
            border-left: 4px solid {SEVERITY_COLORS["INFO"]};
            border-radius: 3px;
            padding: 14px 16px;
            margin-bottom: 10px;
        }}
        .finding.critical {{ border-left-color: {SEVERITY_COLORS["CRITICAL"]}; }}
        .finding.high {{ border-left-color: {SEVERITY_COLORS["HIGH"]}; }}
        .finding.medium {{ border-left-color: {SEVERITY_COLORS["MEDIUM"]}; }}
        .finding.low {{ border-left-color: {SEVERITY_COLORS["LOW"]}; }}
        .finding.info {{ border-left-color: {SEVERITY_COLORS["INFO"]}; }}
        .finding-head {{
            display: flex;
            align-items: center;
            gap: 8px;
            margin-bottom: 8px;
        }}
        .sev-badge {{
            display: inline-block;
            padding: 2px 7px;
            border-radius: 2px;
            font-family: {_MONO_FONT};
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.03em;
            color: #ffffff;
            background: {SEVERITY_COLORS["INFO"]};
        }}
        .sev-critical {{ background: {SEVERITY_COLORS["CRITICAL"]}; }}
        .sev-high {{ background: {SEVERITY_COLORS["HIGH"]}; }}
        .sev-medium {{ background: {SEVERITY_COLORS["MEDIUM"]}; color: #1f2328; }}
        .sev-low {{ background: {SEVERITY_COLORS["LOW"]}; }}
        .sev-info {{ background: {SEVERITY_COLORS["INFO"]}; }}
        .src-badge {{
            display: inline-block;
            padding: 1px 6px;
            border: 1px solid #d0d7de;
            border-radius: 2px;
            background: #f6f8fa;
            color: #24292f;
            font-family: {_MONO_FONT};
            font-size: 11px;
            font-weight: 600;
        }}
        .finding-num {{
            margin-left: auto;
            font-family: {_MONO_FONT};
            font-size: 12px;
            color: #57606a;
        }}
        .finding-title {{
            font-size: 15px;
            font-weight: 600;
            color: #1f2328;
            margin-bottom: 6px;
        }}
        .finding-meta {{
            display: flex;
            flex-wrap: wrap;
            gap: 6px 16px;
            font-size: 12px;
            color: #57606a;
            margin-bottom: 8px;
        }}
        code {{
            font-family: {_MONO_FONT};
            background: #eff1f3;
            padding: 1px 5px;
            border-radius: 2px;
            font-size: 12px;
            word-break: break-word;
        }}
        pre.snippet {{
            background: #f6f8fa;
            border: 1px solid #d0d7de;
            border-radius: 2px;
            padding: 8px 10px;
            margin: 8px 0;
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-word;
        }}
        pre.snippet code {{
            background: transparent;
            padding: 0;
            font-size: 12px;
            color: #1f2328;
        }}
        .detail {{
            margin: 4px 0;
            font-size: 13px;
            color: #24292f;
        }}
        .diff-block {{
            margin-top: 8px;
            border: 1px solid #d0d7de;
            border-radius: 2px;
            overflow: hidden;
        }}
        .diff-row {{
            padding: 6px 10px;
            font-size: 12px;
        }}
        .diff-before {{
            background: #fff8f8;
            border-left: 3px solid #cf222e;
            border-bottom: 1px solid #eaeef2;
        }}
        .diff-after {{
            background: #f6fffa;
            border-left: 3px solid #1a7f37;
        }}
        .diff-before code, .diff-after code {{
            background: transparent;
            padding: 0;
        }}
        .ref {{
            margin-top: 8px;
            font-size: 12px;
            color: #57606a;
        }}
        .ref a {{
            color: #0969da;
            text-decoration: none;
        }}
        .ref a:hover {{ text-decoration: underline; }}
        .empty-state {{
            background: #ffffff;
            border: 1px solid #d0d7de;
            border-left: 4px solid #1a7f37;
            border-radius: 3px;
            padding: 20px;
            font-size: 14px;
            font-weight: 500;
            color: #1f2328;
        }}
    </style>"""

_SCRIPT_FOOTER = """    </div>
    <script>
        function filterSeverity(sev) {
            document.querySelectorAll('.summary-badge').forEach(b => b.classList.remove('active'));
            const activeBtn = document.getElementById('btn-' + sev);
            if (activeBtn) {
                activeBtn.classList.add('active');
            }
            const findings = document.querySelectorAll('.finding');
            findings.forEach(f => {
                if (sev === 'all' || f.classList.contains(sev)) {
                    f.style.display = 'block';
                } else {
                    f.style.display = 'none';
                }
            });
        }
    </script>
</body>
</html>"""


def _escape(text: Optional[str]) -> str:
    """Escape HTML special characters using C-backed stdlib html.escape."""
    if text is None:
        return ""
    return _html_stdlib.escape(str(text), quote=True)


def _build_html_parts(result: ScanResult) -> List[str]:
    """Build HTML report fragments in a single pass over findings.

    Using pure-ASCII template literals keeps PEP 393 strings in compact 1-byte
    encoding, and joining fragments once eliminates O(N^2) concatenation overhead.
    """
    result = redacted_result(result)
    esc = _escape

    finding_parts: List[str] = []
    append_part = finding_parts.append
    critical_count = high_count = medium_count = low_count = info_count = 0

    for i, finding in enumerate(result.findings, 1):
        sev_val = finding.severity.value
        if sev_val == "CRITICAL":
            critical_count += 1
        elif sev_val == "HIGH":
            high_count += 1
        elif sev_val == "MEDIUM":
            medium_count += 1
        elif sev_val == "LOW":
            low_count += 1
        elif sev_val == "INFO":
            info_count += 1

        _, sev_lower = _SEVERITY_STYLE.get(sev_val, (SEVERITY_COLORS["INFO"], sev_val.lower()))
        sev_class = sev_lower if sev_lower in ("critical", "high", "medium", "low", "info") else "info"
        vuln_val = finding.vuln_type.value

        fix_html = ""
        if finding.fix_before and finding.fix_after:
            fix_html = (
                '\n            <div class="diff-block">'
                '\n                <div class="diff-row diff-before">'
                f'<strong>Before:</strong> <code>{esc(finding.fix_before)}</code>'
                '</div>'
                '\n                <div class="diff-row diff-after">'
                f'<strong>After:</strong> <code>{esc(finding.fix_after)}</code>'
                '</div>'
                '\n            </div>'
            )

        ref_html = ""
        if finding.reference:
            ref_str = str(finding.reference).strip()
            ref_escaped = esc(ref_str)
            if ref_str.startswith(("http://", "https://")):
                ref_html = (
                    f'\n            <p class="ref"><strong>Reference:</strong> '
                    f'<a href="{ref_escaped}" target="_blank" rel="noopener noreferrer">{ref_escaped}</a></p>'
                )
            else:
                ref_html = f'\n            <p class="ref"><strong>Reference:</strong> {ref_escaped}</p>'

        source_html = (
            f'\n                <span class="src-badge">{esc(finding.source)}</span>'
            if finding.source else ""
        )
        line_str = f":{finding.line}" if finding.line > 0 else ""

        append_part(
            f'\n        <div class="finding {sev_class}">'
            '\n            <div class="finding-head">'
            f'\n                <span class="sev-badge sev-{sev_class}">{esc(sev_val)}</span>'
            f'{source_html}'
            f'\n                <span class="finding-num">#{i}</span>'
            '\n            </div>'
            f'\n            <h3 class="finding-title">{esc(vuln_val)}</h3>'
            '\n            <div class="finding-meta">'
            f'\n                <span><strong>Fingerprint:</strong> <code>{finding_fingerprint(finding)}</code></span>'
            f'\n                <span><strong>Rule:</strong> <code>{esc(finding.rule_id or vuln_val)}</code></span>'
            f'\n                <span><strong>Status:</strong> {esc(finding.status)}</span>'
            f'\n                <span><strong>Confidence:</strong> {esc(finding.confidence)}</span>'
            f'\n                <span><strong>Subtype:</strong> {esc(finding_subtype(finding))}</span>'
            f'\n                <span><strong>OWASP:</strong> {esc(category_for(finding, result.owasp_edition))} ({esc(classification_basis(finding, result.owasp_edition))})</span>'
            f'\n                <span><strong>CWE:</strong> {esc(finding.cwe or "n/a")}</span>'
            f'\n                <span><strong>Location:</strong> <code>{esc(finding.endpoint)}{line_str}</code> &rarr; <code>{esc(finding.file)}</code></span>'
            '\n            </div>'
            f'\n            <pre class="snippet"><code>{esc(finding.code_snippet)}</code></pre>'
            f'\n            <p class="detail"><strong>Why:</strong> {esc(finding.explanation)}</p>'
            f'\n            <p class="detail"><strong>Fix:</strong> {esc(finding.fix_recommendation)}</p>'
            f'{fix_html}{ref_html}'
            '\n        </div>'
        )

    forms_html = ""
    if result.forms_discovered:
        form_items = [
            "<li><code>{}</code> {} at <code>{}</code>; fields: {}</li>".format(
                esc(str(form.get("method", "get")).upper()),
                esc(str(form.get("action", ""))),
                esc(str(form.get("page", ""))),
                esc(", ".join(str(fld) for fld in form.get("fields", []))),
            )
            for form in result.forms_discovered
        ]
        forms_html = (
            '<section class="notice notice-info"><h2>Discovered forms (not submitted)</h2><ul>'
            + "".join(form_items)
            + "</ul></section>"
        )

    warnings_html = ""
    if result.warnings:
        warnings_html = (
            '<section class="notice notice-warn"><div class="notice-title">Scan warnings</div><ul>'
            + "".join(f"<li>{esc(w)}</li>" for w in result.warnings)
            + "</ul></section>"
        )

    matrix = coverage_matrix(result)
    summary = category_summary(result, matrix=matrix)
    categories = "".join(
        f"<tr><th scope='row'>{esc(row['category'])}</th><td>{row['findings']}</td>"
        f"<td>{row['checks']['attempted']}</td><td>{row['checks']['attempted-incomplete']}</td>"
        f"<td>{row['checks']['skipped']}</td><td>{row['checks']['unsupported']}</td></tr>"
        for row in summary
    )
    review = "".join(f"<li><b>{esc(row['category'])}</b> &mdash; {esc(row['review'])}</li>" for row in summary)
    coverage_html = (
        '<section class="notice notice-info category-summary"><h2>OWASP category overview</h2>'
        '<p>Findings count reported observations. The last four columns count check definitions. '
        'Selected means the mode was requested. Partial means it was selected during an incomplete scan. '
        'Neither confirms execution of an individual check.</p>'
        '<table><thead><tr><th>Category</th><th>Findings</th><th>Selected</th><th>Partial</th>'
        f'<th>Skipped</th><th>Unsupported</th></tr></thead><tbody>{categories}</tbody></table>'
        f'<details><summary>Manual review checklist</summary><ul>{review}</ul></details></section>'
        '<section class="notice notice-info"><h2>Coverage and limitations</h2>'
        '<p>Attempted means the associated scanner path was selected; it does not establish that every vulnerability was tested or absent.</p><ul>'
        + "".join(f"<li>{esc(row['category'])}: {esc(row['subtype'])} — {esc(row['state'])}</li>" for row in matrix)
        + "</ul></section>"
    )
    if result.control_results:
        coverage_html += (
            '<section class="notice notice-info"><h2>Python control tests</h2><ul>'
            + "".join(f"<li>{esc(line)}</li>" for line in evidence_lines(result))
            + "</ul></section>"
        )
    if result.owasp_edition == "2025":
        rows = cwe_coverage(result)
        coverage_html += (
            '<section class="notice notice-info"><h2>Published CWE catalogue</h2>'
            '<p>Scanner counts exclude Python control tests. Unsupported means no scanner candidate. Manual review is still needed.</p><ul>'
            + "".join(f"<li>{esc(row['category'])}: {row['candidate_detector']} candidate-covered / {row['listed']} listed; {row['unsupported']} unsupported</li>" for row in cwe_coverage_summary(result))
            + '</ul><h3>Reference entries and specialist reviews</h3><ul>'
            + "".join(f"<li>{esc(line)}</li>" for line in review_lines(rows))
            + '</ul><details><summary>Individual CWE coverage states</summary><ul>'
            + "".join(f"<li>{esc(row['cwe'])} — {esc(row['category'])}: {esc(row['state'])}; {row['findings']} finding(s) | {esc(row['scope'])} | policy {esc(row['control_state'])}</li>" for row in rows)
            + "</ul></details></section>"
        )
    mode_label = esc(", ".join(result.scan_modes) or "not recorded")
    completion = "Incomplete" if result.incomplete else "Finished within selected scope; not a security certification"
    app_escaped = esc(result.app_name)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    doc_parts: List[str] = [
        f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WebVenom Security Scan Report &mdash; {app_escaped}</title>
{_CSS}
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="eyebrow">WEBVENOM SECURITY SCAN REPORT</div>
            <h1>{app_escaped}</h1>
            <p>OWASP Top 10 {esc(result.owasp_edition)} | Modes: {mode_label} | {completion}</p>
            <div class="stats">
                <div class="stat"><span class="stat-label">Routes</span><span class="stat-value">{result.routes_scanned} ({result.routes_tested} tested)</span></div>
                <div class="stat"><span class="stat-label">Forms</span><span class="stat-value">{len(result.forms_discovered)}</span></div>
                <div class="stat"><span class="stat-label">Issues</span><span class="stat-value">{len(result.findings)}</span></div>
                <div class="stat"><span class="stat-label">Duration</span><span class="stat-value">{result.scan_duration_seconds:.3f}s</span></div>
                <div class="stat"><span class="stat-label">Generated</span><span class="stat-value">{now_str}</span></div>
            </div>
        </div>

        {warnings_html}

        <div class="summary-bar">
            <button type="button" id="btn-all" class="summary-badge active" onclick="filterSeverity('all')">
                All ({len(result.findings)})
            </button>
            <button type="button" id="btn-critical" class="summary-badge" onclick="filterSeverity('critical')">
                <span class="swatch" style="background:{SEVERITY_COLORS['CRITICAL']};"></span>{critical_count} Critical
            </button>
            <button type="button" id="btn-high" class="summary-badge" onclick="filterSeverity('high')">
                <span class="swatch" style="background:{SEVERITY_COLORS['HIGH']};"></span>{high_count} High
            </button>
            <button type="button" id="btn-medium" class="summary-badge" onclick="filterSeverity('medium')">
                <span class="swatch" style="background:{SEVERITY_COLORS['MEDIUM']};"></span>{medium_count} Medium
            </button>
            <button type="button" id="btn-low" class="summary-badge" onclick="filterSeverity('low')">
                <span class="swatch" style="background:{SEVERITY_COLORS['LOW']};"></span>{low_count} Low
            </button>
            <button type="button" id="btn-info" class="summary-badge" onclick="filterSeverity('info')">
                <span class="swatch" style="background:{SEVERITY_COLORS['INFO']};"></span>{info_count} Info
            </button>
        </div>

        {forms_html}
        {coverage_html}
""",
    ]

    if finding_parts:
        doc_parts.extend(finding_parts)
        doc_parts.append("\n")
    else:
        if result.control_results:
            message = esc(control_overview(result))
        elif result.incomplete:
            message = 'Scan incomplete. Review missing evidence before drawing conclusions.'
        else:
            message = 'No security issues found within the analyzed scope. This does not establish security.'
        doc_parts.append(f'        <div class="empty-state">{message}</div>\n')
    doc_parts.append(_SCRIPT_FOOTER)
    return doc_parts


def generate_html_report(result: ScanResult) -> str:
    """Generate a static HTML report from scan results."""
    return "".join(_build_html_parts(result))


def save_html_report(result: ScanResult, filepath: str) -> None:
    """Save scan results as an HTML file without double-allocating the document string."""
    parts = _build_html_parts(result)
    with open(filepath, "w", encoding="utf-8") as f:
        f.writelines(parts)
    print(f"   [*] HTML report saved to: {filepath}")
