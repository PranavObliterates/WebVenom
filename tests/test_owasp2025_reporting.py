"""Independent taxonomy, report parity, and pagination controls."""
import json
from pypdf import PdfReader

from security_scanner.analyzers import analyze_route
from security_scanner.models.finding import Finding, Severity, VulnerabilityType
from security_scanner.models.scan_result import ScanResult
from security_scanner.models.owasp import category_for, coverage_matrix
from security_scanner.reporting.html_report import generate_html_report
from security_scanner.reporting.json_report import generate_json_report
from security_scanner.reporting.pdf_report import save_pdf_report
from security_scanner.reporting.sarif_report import generate_sarif_report


def test_new_exceptional_rule():
    pos = "def authorize(user):\n    try:\n        return check(user)\n    except Exception:\n        return True"
    neg = pos.replace("return True", "return False")
    found = analyze_route("/", "app.py", pos)
    assert len([f for f in found if f.rule_id == "WV-EXC-001"]) == 1
    finding = next(f for f in found if f.rule_id == "WV-EXC-001")
    assert category_for(finding, "2025").startswith("A10:2025")
    assert not any(f.rule_id == "WV-EXC-001" for f in analyze_route("/", "app.py", neg))


def test_report_parity_and_long_snippet(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    first = Finding(VulnerabilityType.XSS, Severity.HIGH, "/", "app.py", 3,
                    "synthetic evidence line\n" * 250, "Potential issue", "Review",
                    rule_id="WV-TEST-001", confidence="MEDIUM", subtype="context-candidate")
    second = Finding(VulnerabilityType.XSS, Severity.MEDIUM, "/", "app.py", 9,
                     "other synthetic evidence", "Potential issue", "Review",
                     rule_id="WV-TEST-002")
    result = ScanResult("synthetic", [first, second], incomplete=True, scan_modes=["sast"])
    data = json.loads(generate_json_report(result))
    assert data["owasp_edition"] == "2025"
    assert len(data["cwe_coverage"]) == 249
    assert data["findings"][0]["owasp_category"].startswith("A05:2025")
    assert {row["state"] for row in coverage_matrix(result)} == {"attempted-incomplete", "skipped", "unsupported"}
    html = generate_html_report(result)
    assert "A05:2025" in html and "context-candidate" in html and "Incomplete" in html
    sarif = generate_sarif_report(result)["runs"][0]
    assert {item["ruleId"] for item in sarif["results"]} == {"WV-TEST-001", "WV-TEST-002"}
    assert sarif["properties"]["incomplete"]
    assert len(sarif["properties"]["cweCoverage"]) == 249
    assert "Published CWE catalogue" in html
    output = tmp_path / "large.pdf"
    save_pdf_report(result, str(output))
    pages = PdfReader(output).pages
    content = "\n".join(page.extract_text() or "" for page in pages)
    assert len(pages) > 3
    for label in ("A05:2025", "WV-TEST-001", "WV-TEST-002", "context-candidate", "INCOMPLETE", "Coverage and limitations", "Published CWE catalogue"):
        assert label in content, label
    assert content.count("synthetic evidence line") == 250
    result.owasp_edition = "2021"
    assert json.loads(generate_json_report(result))["findings"][0]["owasp_category"].startswith("A03:2021")


def test_empty_incomplete_not_secure(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    result = ScanResult("unavailable", incomplete=True, scan_modes=["dast"])
    assert "Scan incomplete" in generate_html_report(result)
    output = tmp_path / "empty.pdf"
    save_pdf_report(result, str(output))
    content = "\n".join(page.extract_text() or "" for page in PdfReader(output).pages)
    assert "INCOMPLETE" in content and "A  —  Secure" not in content
    assert "Modes: dast" in content and "SAST + DAST" not in content
