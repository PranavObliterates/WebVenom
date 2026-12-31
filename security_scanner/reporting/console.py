"""Console (terminal) report output — sorted by severity, concise but detailed."""
from collections import Counter
from ..models.scan_result import ScanResult
from .privacy import redacted_result
from ..verification.evidence import control_overview
from ..models.owasp import category_for, finding_subtype
from ..models.finding import Severity

# Severity sort order (most critical first)
SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

SEVERITY_COLORS = {
    Severity.CRITICAL: "\033[91m",  # Red
    Severity.HIGH: "\033[93m",      # Yellow
    Severity.MEDIUM: "\033[94m",    # Blue
    Severity.LOW: "\033[96m",       # Cyan
    Severity.INFO: "\033[97m",      # White
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

SEVERITY_ICONS = {
    "CRITICAL": "!!",
    "HIGH": " !",
    "MEDIUM": " ~",
    "LOW": " .",
    "INFO": " i",
}


def _safe_print(text: str) -> None:
    """Print text safely, handling encoding errors on Windows."""
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode("ascii", errors="replace").decode("ascii"))


def print_report(result: ScanResult) -> None:
    """Print a sorted, concise but detailed security report to the console."""
    result = redacted_result(result)
    line = "=" * 62

    header_lines = [
        f"\n{BOLD}  WEBVENOM SECURITY SCAN REPORT  --  {result.app_name}{RESET}",
        line,
        (
            f"  Files: {result.files_scanned}   |   Routes: {result.routes_scanned}   |   "
            f"Tested: {result.routes_tested}   |   "
            f"Forms: {len(result.forms_discovered)}   |   "
            f"Browser pages: {result.browser_pages_tested}   |   "
            f"Issues: {len(result.findings)}   |   "
            f"Time: {result.scan_duration_seconds:.3f}s"
        ),
        line,
    ]
    header_lines.append(f"  OWASP {result.owasp_edition} | Modes: {', '.join(result.scan_modes) or 'not recorded'} | Incomplete: {result.incomplete}")
    if result.warnings:
        header_lines.append("\n  --- WARNINGS ---")
        for warning in result.warnings:
            header_lines.append(f"  [!] {warning}")

    if result.control_results:
        header_lines.append("  " + control_overview(result))
        if not result.findings:
            _safe_print("\n".join(header_lines + [line]))
            return
    elif not result.findings:
        if result.incomplete:
            header_lines.append("\n  [!] Scan incomplete; no findings in analyzed inputs.")
        else:
            header_lines.append(f"\n  {BOLD}[OK]{RESET} No security issues found! Within analyzed scope only; security not established.")
        header_lines.append(line)
        _safe_print("\n".join(header_lines))
        return

    _safe_print("\n".join(header_lines))

    # Pre-count severities in one pass and sort once
    severity_counts = Counter(f.severity for f in result.findings)
    sorted_findings = sorted(
        result.findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            0 if f.source == "SAST" else 1,
            f.endpoint,
        ),
    )

    current_severity = None
    out_lines = []

    for finding in sorted_findings:
        sev = finding.severity
        color = SEVERITY_COLORS.get(sev, "")
        icon = SEVERITY_ICONS.get(sev.value, " ?")
        source_tag = f"[{finding.source}]" if finding.source else ""

        if sev != current_severity:
            current_severity = sev
            count = severity_counts[current_severity]
            out_lines.append(f"\n  {color}{BOLD}--- {current_severity.value} ({count}) ---{RESET}")

        out_lines.append(
            f"\n  [{icon}] {color}{finding.vuln_type.value}{RESET}  "
            f"{DIM}{source_tag}{RESET}"
        )

        out_lines.append(f"      {category_for(finding, result.owasp_edition)} | {finding_subtype(finding)} | {finding.rule_id or finding.vuln_type.value} | {finding.status} | {finding.confidence}")
        file_short = (finding.file or "").rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        if finding.line > 0:
            out_lines.append(f"      at {finding.endpoint} (line {finding.line})  ->  {file_short}")
        else:
            out_lines.append(f"      at {finding.endpoint}  ->  {file_short}")

        snippet = (finding.code_snippet or "").replace("\n", " | ")
        if len(snippet) > 80:
            snippet = snippet[:77] + "..."
        out_lines.append(f"      code: {snippet}")

        why = (finding.explanation or "").replace("\n", " ")
        if len(why) > 120:
            why = why[:117] + "..."
        out_lines.append(f"      why:  {why}")

        fix = (finding.fix_recommendation or "").replace("\n", " ")
        if len(fix) > 100:
            fix = fix[:97] + "..."
        out_lines.append(f"      fix:  {fix}")

        if finding.fix_before and finding.fix_after:
            before = finding.fix_before.replace("\n", " | ")
            after = finding.fix_after.replace("\n", " | ")
            if len(before) > 70:
                before = before[:67] + "..."
            if len(after) > 70:
                after = after[:67] + "..."
            out_lines.append(f"        - {DIM}{before}{RESET}")
            out_lines.append(f"        + {after}")

        if finding.reference:
            out_lines.append(f"      ref:  {DIM}{finding.reference}{RESET}")

    out_lines.append(f"\n{line}")
    out_lines.append(f"  TOTAL: {len(result.findings)} issues  |  {result.summary()}")
    out_lines.append(line)
    _safe_print("\n".join(out_lines))
