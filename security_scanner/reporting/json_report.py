"""Generate JSON report from scan results."""
import json
from datetime import datetime
from ..models.scan_result import ScanResult
from ..verification.evidence import control_evidence, control_summary
from .fingerprint import finding_fingerprint
from .privacy import redacted_result
from ..models.owasp import category_summary, category_for, finding_subtype, coverage_matrix, cwe_coverage, classification_basis
from ..models.finding import Severity


def generate_json_report(result: ScanResult) -> str:
    """Convert scan results to a JSON string."""
    result = redacted_result(result)
    findings_list = []
    append_finding = findings_list.append
    critical = high = medium = low = info = 0

    for finding in result.findings:
        sev = finding.severity
        if sev is Severity.CRITICAL:
            critical += 1
        elif sev is Severity.HIGH:
            high += 1
        elif sev is Severity.MEDIUM:
            medium += 1
        elif sev is Severity.LOW:
            low += 1
        elif sev is Severity.INFO:
            info += 1

        vuln_val = finding.vuln_type.value
        append_finding({
            "type": vuln_val,
            "fingerprint": finding_fingerprint(finding),
            "subtype": finding_subtype(finding),
            "owasp_category": category_for(finding, result.owasp_edition),
            "classification_basis": classification_basis(finding, result.owasp_edition),
            "severity": sev.value,
            "confidence": finding.confidence,
            "source": finding.source,
            "endpoint": finding.endpoint,
            "file": finding.file,
            "line": finding.line,
            "code": finding.code_snippet,
            "explanation": finding.explanation,
            "fix": finding.fix_recommendation,
            "fix_before": finding.fix_before,
            "fix_after": finding.fix_after,
            "reference": finding.reference,
            "status": finding.status,
            "rule_id": finding.rule_id or vuln_val,
            "cwe": finding.cwe,
        })

    matrix = coverage_matrix(result)
    report = {
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "app_name": result.app_name,
        "routes_scanned": result.routes_scanned,
        "files_scanned": result.files_scanned,
        "incomplete": result.incomplete,
        "owasp_edition": result.owasp_edition,
        "scan_modes": result.scan_modes,
        "coverage": matrix,
        "control_results": control_evidence(result),
        "release_sha256": result.release_sha256,
        "observation_signature": result.observation_signature,
        "review_documents_required": result.review_documents_required,
        "specialist_reviews": dict(result.specialist_reviews),
        "control_summary": control_summary(result),
        "category_summary": category_summary(result, matrix=matrix),
        "cwe_coverage": cwe_coverage(result),
        "dependency_inventory": result.dependency_inventory,
        "routes_tested": result.routes_tested,
        "requests_attempted": result.requests_attempted,
        "warnings": result.warnings,
        "forms_discovered": result.forms_discovered,
        "browser_pages_tested": result.browser_pages_tested,
        "scan_duration_seconds": round(result.scan_duration_seconds, 3),
        "summary": {
            "total_issues": len(findings_list),
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "info": info,
        },
        "findings": findings_list,
    }

    return json.dumps(report, indent=2)


def save_json_report(result: ScanResult, filepath: str) -> None:
    """Save scan results as a JSON file."""
    json_string = generate_json_report(result)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(json_string)
    print(f"   [*] JSON report saved to: {filepath}")
