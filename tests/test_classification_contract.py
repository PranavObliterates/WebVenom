"""Regression checks for the relationship between catalogue and emitted evidence."""

import json
from pypdf import PdfReader
import pytest

from security_scanner.analyzers import analyze_route
from security_scanner.analyzers.a06_vulnerable_components import (
    _advisories_to_findings,
    scan_dependency_manifests,
)
from security_scanner.dynamic.payload_tester import _baseline_error
from security_scanner.models.owasp import coverage_matrix, finding_subtype
from webvenom import (
    Finding,
    ScanResult,
    Severity,
    VulnerabilityType as VT,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    save_pdf_report,
)


@pytest.mark.parametrize("edition", ["2021", "2025"])
def test_catalogue_and_report_subtypes(tmp_path, edition):
    (tmp_path / "requirements.txt").write_text("example>=1", encoding="utf8")
    result = ScanResult(
        "test",
        scan_modes=["sast", "dast", "dependencies", "osv"],
        owasp_edition=edition,
    )
    result.findings.extend(scan_dependency_manifests(str(tmp_path)))
    result.findings.extend(
        _advisories_to_findings([{"id": "sample"}], "example", "1", "test.txt", 3)
    )
    result.findings.append(_baseline_error("/", 500, ""))
    result.findings.extend(
        analyze_route(
            "/", "example.py", "render_template_string(request.args.get('text'))"
        )
    )
    for rule in ("WV-SQL-CONSTRUCTION", "WV-SQL-EXECUTION", "WV-FLOW-SQL-001"):
        result.findings.append(
            Finding(
                VT.SQL_INJECTION,
                Severity.MEDIUM,
                "/",
                "sample.py",
                3,
                "",
                "fixture",
                "review",
                rule_id=rule,
                cwe="CWE-89",
            )
        )
    data = json.loads(generate_json_report(result))
    by_subtype = {row["subtype"]: row for row in data["coverage"]}
    expected = {
        "sql-construction",
        "sql-execution",
        "cross-file-sql",
        "http-error-observation",
        "unpinned-dependency",
        "known-version-advisory",
        "python-template-construction",
        "server-html-construction",
    }
    assert {r["subtype"] for r in data["findings"]} == expected
    for finding in data["findings"]:
        row = by_subtype[finding["subtype"]]
        assert (row["category"], row["cwe"]) == (
            finding["owasp_category"],
            finding["cwe"],
        )
    template = next(f for f in data["findings"] if f["cwe"] == "CWE-1336")
    assert template["classification_basis"] == "webvenom-family-mapping"
    assert not any(r["cwe"] == "CWE-1336" for r in data["cwe_coverage"])
    sarif = generate_sarif_report(result)["runs"][0]
    assert {r["properties"]["subtype"] for r in sarif["results"]} == expected
    html = generate_html_report(result)
    path = tmp_path / "trace.pdf"
    save_pdf_report(result, str(path), offline=True)
    pdf = " ".join(" ".join(p.extract_text() for p in PdfReader(path).pages).split())
    for subtype in expected:
        assert subtype in html and subtype in pdf


def test_canary_paths_do_not_double_count():
    for modes, name in (
        (["active"], "reflected-canary"),
        (["active", "remote-query"], "discovered-query-parameter-reflection"),
    ):
        rows = coverage_matrix(ScanResult("demo", scan_modes=modes))
        assert [r["subtype"] for r in rows if r["state"] == "attempted"] == [name]
        assert all(
            r["state"] == "unsupported"
            for r in rows
            if r["subtype"]
            in ("stored-xss", "blind-xss", "self-xss", "mutation-xss", "stored-dom-xss")
        )
    unknown = Finding(VT.XSS, Severity.MEDIUM, "", "", 0, "", "", "", cwe="CWE-79")
    assert finding_subtype(unknown) == "unspecified"
