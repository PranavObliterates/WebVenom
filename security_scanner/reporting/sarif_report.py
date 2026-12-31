"""SARIF (Static Analysis Results Interchange Format) v2.1.0 report generator.

Standard format consumed by GitHub Code Scanning, GitLab SAST, VS Code, and CI/CD tools.
"""
import json
from typing import Dict, Any
from ..models.scan_result import ScanResult
from ..verification.evidence import control_evidence, control_summary
from .fingerprint import finding_fingerprint
from .privacy import redacted_result
from ..models.owasp import category_summary, category_for, finding_subtype, coverage_matrix, cwe_coverage, classification_basis
from ..models.finding import Severity

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_SARIF_LEVEL_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_IGNORED_FILES = frozenset((
    "app configuration",
    "app config",
    "(dynamic test)",
    "(passive dynamic check)",
    "HTTP response",
))


def generate_sarif_report(result: ScanResult) -> Dict[str, Any]:
    """Generate a SARIF v2.1.0 report dictionary from ScanResult."""
    result = redacted_result(result)
    rules_dict: Dict[str, Dict[str, Any]] = {}
    results = []
    append_result = results.append

    for f in result.findings:
        vt = f.vuln_type
        rule_id = f.rule_id or vt.value
        sev_val = f.severity.value
        if rule_id not in rules_dict:
            rules_dict[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("_", " ").title(),
                "shortDescription": {"text": rule_id},
                "fullDescription": {"text": f.explanation or rule_id},
                "helpUri": f.reference or "https://owasp.org/Top10/",
                "properties": {
                    "category": category_for(f, result.owasp_edition),
                    "defaultSeverity": sev_val,
                },
            }

        raw_file = f.file
        file_uri = raw_file if raw_file and raw_file not in _IGNORED_FILES and f.line > 0 else ""
        if "\\" in file_uri:
            file_uri = file_uri.replace("\\", "/")

        append_result({
            "ruleId": rule_id,
            "partialFingerprints": {"webvenom/v1": finding_fingerprint(f)},
            "level": _SARIF_LEVEL_MAP.get(f.severity, "warning"),
            "message": {
                "text": f"{f.explanation}\nRemediation: {f.fix_recommendation}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": file_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": f.line if f.line >= 1 else 1,
                            "snippet": {
                                "text": f.code_snippet,
                            },
                        },
                    }
                }
            ] if file_uri else [],
            "properties": {
                "severity": sev_val,
                "confidence": f.confidence,
                "source": f.source,
                "endpoint": f.endpoint,
                "status": f.status,
                "ruleId": f.rule_id or rule_id,
                "cwe": f.cwe,
                "subtype": finding_subtype(f),
                "owaspCategory": category_for(f, result.owasp_edition),
                "classificationBasis": classification_basis(f, result.owasp_edition),
            },
        })

    matrix = coverage_matrix(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebVenom",
                        "version": "0.3.0",
                        "informationUri": "https://github.com/PranavObliterates/WebVenom",
                        "rules": list(rules_dict.values()),
                    }
                },
                "results": results,
                "properties": {"owaspEdition": result.owasp_edition, "scanModes": result.scan_modes,
                               "incomplete": result.incomplete, "coverage": matrix,
                               "categorySummary": category_summary(result, matrix=matrix),
                               "cweCoverage": cwe_coverage(result),
                               "controlResults": control_evidence(result),
                               "releaseSha256": result.release_sha256,
                               "observationSignature": result.observation_signature,
                               "reviewDocumentsRequired": result.review_documents_required,
                               "specialistReviews": dict(result.specialist_reviews),
                               "controlSummary": control_summary(result),
                               "warnings": result.warnings},
            }
        ],
    }


def save_sarif_report(result: ScanResult, filepath: str) -> None:
    """Generate and write a SARIF report to a file."""
    doc = generate_sarif_report(result)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=2))
