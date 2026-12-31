"""WebVenom — OWASP Top 10 SAST + DAST Security Scanner for Python Web Applications.

Reports selected checks across OWASP Top 10:2025 with optional 2021 mapping.
Review skipped and unsupported checks before interpreting a report.

Usage:
    from webvenom import scan_app, print_report
    result = scan_app(app)
    print_report(result)
"""
from .receipts import handler_scope_row, java_throws_row, php_includes_row
from .attestation import observation_message
from .assurance import review_evidence, review_message, verify_suite
from security_scanner.core.scanner import scan_app
from security_scanner.verification import (
    control_catalog, verify_category, verify_controls, verify_protection_events,
)
from security_scanner.verification.review import review_plan
from security_scanner.models.finding import Finding, Severity, VulnerabilityType
from security_scanner.models.owasp import category_summary
from security_scanner.models.scan_result import ScanResult
from security_scanner.reporting.console import print_report
from security_scanner.reporting.json_report import save_json_report, generate_json_report
from security_scanner.reporting.html_report import save_html_report, generate_html_report
from security_scanner.reporting.pdf_report import save_pdf_report
from security_scanner.reporting.sarif_report import save_sarif_report, generate_sarif_report
from security_scanner.reporting.ai_advisor import get_session_api_key, generate_ai_security_summary
from security_scanner.dynamic.remote import scan_remote_url

__version__ = "0.3.0"
__all__ = [
    "scan_app",
    "control_catalog",
    "handler_scope_row",
    "java_throws_row",
    "php_includes_row",
    "review_evidence",
    "review_message",
    "observation_message",
    "verify_suite",
    "review_plan",
    "verify_controls",
    "verify_category",
    "verify_protection_events",
    "Finding",
    "Severity",
    "VulnerabilityType",
    "ScanResult",
    "category_summary",
    "print_report",
    "save_json_report",
    "generate_json_report",
    "save_html_report",
    "generate_html_report",
    "save_pdf_report",
    "save_sarif_report",
    "generate_sarif_report",
    "get_session_api_key",
    "generate_ai_security_summary",
    "scan_remote_url",
]
