"""Generate HTML report from scan results."""
import html as _html_stdlib
from datetime import datetime
from typing import List
from ..models.scan_result import ScanResult

SEVERITY_COLORS = {
    "CRITICAL": "#dc3545",
    "HIGH": "#fd7e14",
    "MEDIUM": "#ffc107",
    "LOW": "#17a2b8",
    "INFO": "#6c757d",
}

_SEVERITY_STYLE = {
    "CRITICAL": ("#dc3545", "critical"),
    "HIGH": ("#fd7e14", "high"),
    "MEDIUM": ("#ffc107", "medium"),
    "LOW": ("#17a2b8", "low"),
    "INFO": ("#6c757d", "info"),
}

_CSS = """    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f5f5f5;
            color: #333;
            line-height: 1.6;
        }
        .container { max-width: 900px; margin: 0 auto; padding: 20px; }
        .header {
            background: linear-gradient(135deg, #1a1a2e, #16213e);
            color: #fff;
            padding: 30px;
            border-radius: 12px;
            margin-bottom: 20px;
        }
        .header h1 { font-size: 1.5em; margin-bottom: 12px; }
        .stats {
            display: flex;
            gap: 20px;
            margin-top: 12px;
        }
        .stat {
            background: rgba(255,255,255,0.1);
            padding: 8px 16px;
            border-radius: 8px;
        }
        .summary-bar {
            display: flex;
            gap: 10px;
            margin: 16px 0;
            flex-wrap: wrap;
        }
        .summary-badge {
            padding: 6px 16px;
            border-radius: 20px;
            color: #fff;
            font-weight: bold;
            font-size: 0.9em;
        }
        code {
            background: #e9ecef;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 0.9em;
            word-break: break-all;
        }
    </style>"""

_SCRIPT_FOOTER = """    </div>
    <script>
        function filterSeverity(sev) {
            document.querySelectorAll('.summary-badge').forEach(b => b.classList.remove('active'));
            document.getElementById('btn-' + sev).classList.add('active');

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


def _escape(text: str) -> str:
    """Escape HTML special characters using C-backed stdlib html.escape."""
    return _html_stdlib.escape(text, quote=True)


def _build_html_parts(result: ScanResult) -> List[str]:
    """Build HTML report fragments in a single pass over findings.

    Using ASCII HTML numeric entities for icons keeps PEP 393 strings in
    compact 1-byte ASCII (4x smaller than UCS-4 emoji strings in RAM), and
    joining fragments once eliminates O(N^2) concatenation overhead.
    """
    esc = _html_stdlib.escape

    finding_parts: List[str] = []
    append_part = finding_parts.append
    critical_count = high_count = medium_count = low_count = 0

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

        color, sev_lower = _SEVERITY_STYLE.get(sev_val, ("#6c757d", sev_val.lower()))
        vuln_val = finding.vuln_type.value

        fix_html = ""
        if finding.fix_before and finding.fix_after:
            fix_html = (
                '\n            <div style="margin-top:8px;">\n'
                '                <div style="background:#fff0f0;padding:8px;border-radius:4px;margin:4px 0;">\n'
                f'                    <strong>Before:</strong> <code>{esc(finding.fix_before)}</code>\n'
                '                </div>\n'
                '                <div style="background:#f0fff0;padding:8px;border-radius:4px;margin:4px 0;">\n'
                f'                    <strong>After:</strong> <code>{esc(finding.fix_after)}</code>\n'
                '                </div>\n'
                '            </div>'
            )

        ref_html = (
            f'\n            <p>&#x1F4D6; <a href="{finding.reference}" target="_blank">OWASP Reference</a></p>'
            if finding.reference else ""
        )
        line_str = f" (line {finding.line})" if finding.line > 0 else ""

        append_part(
            f'\n        <div class="finding {sev_lower}" style="border:1px solid #e0e0e0;border-left:4px solid {color};'
            '\n                    border-radius:8px;padding:16px;margin:12px 0;'
            '\n                    background:#fff;box-shadow:0 1px 3px rgba(0,0,0,0.1);">'
            '\n            <div style="display:flex;align-items:center;margin-bottom:8px;">'
            f'\n                <span style="background:{color};color:#fff;padding:4px 12px;'
            '\n                             border-radius:4px;font-weight:bold;font-size:0.85em;">'
            f'\n                    {sev_val}'
            '\n                </span>'
            '\n                <span style="background:#28a745;color:#fff;padding:2px 8px;'
            f'border-radius:4px;font-size:0.75em;margin-left:8px;">{finding.source}</span>'
            f'\n                <span style="margin-left:auto;color:#888;">#{i}</span>'
            '\n            </div>'
            f'\n            <h3 style="margin:8px 0 4px 0;color:#333;">{vuln_val}</h3>'
            '\n            <p style="color:#666;margin:4px 0;">'
            f'\n                &#x1F9ED; <strong>Rule:</strong> {esc(finding.rule_id or vuln_val)}'
            f'\n                &middot; <strong>Status:</strong> {esc(finding.status)}'
            f"\n                &middot; <strong>CWE:</strong> {esc(finding.cwe or 'n/a')}"
            f'\n                &#x1F4CD; <strong>{finding.endpoint}</strong>{line_str}'
            f'\n                &rarr; {finding.file}'
            '\n            </p>'
            '\n            <div style="background:#f8f9fa;padding:8px 12px;border-radius:4px;'
            '\n                        font-family:monospace;font-size:0.9em;margin:8px 0;">'
            f'\n                {esc(finding.code_snippet)}'
            '\n            </div>'
            f'\n            <p><strong>&#x26A0;&#xFE0F; Why:</strong> {esc(finding.explanation)}</p>'
            f'\n            <p><strong>&#x2705; Fix:</strong> {esc(finding.fix_recommendation)}</p>'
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
                esc(", ".join(form.get("fields", []))),
            )
            for form in result.forms_discovered
        ]
        forms_html = (
            '<section class="finding low"><h2>Discovered forms (not submitted)</h2><ul>'
            + "".join(form_items)
            + "</ul></section>"
        )

    warnings_html = ""
    if result.warnings:
        warnings_html = (
            '<div class="finding low"><strong>Scan warnings:</strong><ul>'
            + "".join(f"<li>{esc(w)}</li>" for w in result.warnings)
            + "</ul></div>"
        )

    app_escaped = esc(result.app_name)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    doc_parts: List[str] = [
        f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report &mdash; {app_escaped}</title>
{_CSS}
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>&#x1F512; Security Scan Report</h1>
            <p><strong>Application:</strong> {app_escaped}</p>
            <div class="stats">
                <div class="stat">&#x1F4CD; Routes: {result.routes_scanned} ({result.routes_tested} tested)</div>
                <div class="stat">&#x1F4DD; Forms discovered: {len(result.forms_discovered)}</div>
                <div class="stat">&#x1F50D; Issues: {len(result.findings)}</div>
                <div class="stat">&#x23F1;&#xFE0F; Time: {result.scan_duration_seconds:.3f}s</div>
                <div class="stat">&#x1F4C5; {now_str}</div>
            </div>
        </div>

        {warnings_html}

        <div class="summary-bar">
            <button id="btn-all" class="summary-badge active" style="background:#333;color:#fff;" onclick="filterSeverity('all')">
                All
            </button>
            <button id="btn-critical" class="summary-badge" style="background:#dc3545;" onclick="filterSeverity('critical')">
                {critical_count} Critical
            </button>
            <button id="btn-high" class="summary-badge" style="background:#fd7e14;" onclick="filterSeverity('high')">
                {high_count} High
            </button>
            <button id="btn-medium" class="summary-badge" style="background:#ffc107;color:#333;" onclick="filterSeverity('medium')">
                {medium_count} Medium
            </button>
            <button id="btn-low" class="summary-badge" style="background:#17a2b8;" onclick="filterSeverity('low')">
                {low_count} Low
            </button>
        </div>

        {forms_html}
""",
    ]

    if finding_parts:
        doc_parts.extend(finding_parts)
        doc_parts.append("\n")
    else:
        doc_parts.append('<p style="text-align:center;padding:40px;color:#28a745;font-size:1.2em;">&#x2705; No security issues found!</p>\n')
    doc_parts.append(_SCRIPT_FOOTER)
    return doc_parts


def generate_html_report(result: ScanResult) -> str:
    """Generate a styled HTML report from scan results."""
    return "".join(_build_html_parts(result))


def save_html_report(result: ScanResult, filepath: str) -> None:
    """Save scan results as an HTML file without double-allocating the document string."""
    parts = _build_html_parts(result)
    with open(filepath, "w", encoding="utf-8") as f:
        f.writelines(parts)
    print(f"   [*] HTML report saved to: {filepath}")
