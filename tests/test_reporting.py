"""Tests for all report generators: console, JSON, HTML, SARIF, PDF, and advisor."""
import json
import os
from unittest.mock import patch

from security_scanner.models.finding import Finding, Severity, VulnerabilityType  # type: ignore
from security_scanner.models.scan_result import ScanResult  # type: ignore
from security_scanner.reporting.ai_advisor import (  # type: ignore
    _fallback_finding_analysis,
    _parse_finding_sections,
    generate_ai_security_summary,
)
from security_scanner.reporting.console import print_report  # type: ignore
from security_scanner.reporting.html_report import SEVERITY_COLORS, generate_html_report  # type: ignore
from security_scanner.reporting.json_report import generate_json_report  # type: ignore


def _make_sample_result():
    """Create a ScanResult with sample findings for testing."""
    result = ScanResult(app_name="test_app")
    result.routes_scanned = 3
    result.scan_duration_seconds = 0.123

    result.findings = [
        Finding(
            vuln_type=VulnerabilityType.SQL_INJECTION,
            severity=Severity.CRITICAL,
            endpoint="/user",
            file="test.py",
            line=10,
            code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
            explanation="SQL injection via f-string.",
            fix_recommendation="Use parameterized queries.",
            fix_before='cursor.execute(f"SELECT ... WHERE id = {user_id}")',
            fix_after='cursor.execute("SELECT ... WHERE id = %s", (user_id,))',
            reference="https://owasp.org/sqli",
            source="SAST",
        ),
        Finding(
            vuln_type=VulnerabilityType.XSS,
            severity=Severity.CRITICAL,
            endpoint="/search",
            file="test.py",
            line=20,
            code_snippet='return f"<h1>{term}</h1>"',
            explanation="Reflected XSS.",
            fix_recommendation="Escape output.",
            source="DAST",
        ),
        Finding(
            vuln_type=VulnerabilityType.HARDCODED_SECRET,
            severity=Severity.HIGH,
            endpoint="(global config)",
            file="app config",
            line=0,
            code_snippet='secret_key = "password123"',
            explanation="Weak secret key.",
            fix_recommendation="Use environment variables.",
            source="SAST",
        ),
    ]
    return result


def _make_empty_result():
    """Create a ScanResult with no findings."""
    result = ScanResult(app_name="safe_app")
    result.routes_scanned = 2
    result.scan_duration_seconds = 0.05
    return result


class TestConsoleReport:

    def test_prints_without_error(self):
        """Console report should print without crashing."""
        result = _make_sample_result()
        with patch("builtins.print") as mock_print:
            print_report(result)
        combined = "\n".join(str(c.args[0]) for c in mock_print.call_args_list)
        assert "WEBVENOM SECURITY SCAN REPORT" in combined

    def test_prints_empty_report(self):
        """Empty report should print 'no issues found'."""
        result = _make_empty_result()
        with patch("builtins.print") as mock_print:
            print_report(result)
        combined = "\n".join(str(c.args[0]) for c in mock_print.call_args_list)
        assert "No security issues found!" in combined


class TestJSONReport:

    def test_generates_valid_json(self):
        """JSON report should be parseable JSON."""
        result = _make_sample_result()
        json_str = generate_json_report(result)
        data = json.loads(json_str)
        assert isinstance(data, dict)

    def test_json_has_required_fields(self):
        """JSON report should contain all required top-level fields."""
        result = _make_sample_result()
        data = json.loads(generate_json_report(result))
        assert "scan_date" in data
        assert "app_name" in data
        assert "routes_scanned" in data
        assert "summary" in data
        assert "findings" in data

    def test_json_finding_count(self):
        """JSON findings count should match actual findings."""
        result = _make_sample_result()
        data = json.loads(generate_json_report(result))
        assert len(data["findings"]) == 3
        assert data["summary"]["total_issues"] == 3

    def test_json_severity_counts(self):
        """JSON summary should have correct severity counts including info."""
        result = _make_sample_result()
        result.findings.append(
            Finding(
                vuln_type=VulnerabilityType.MISSING_SECURITY_HEADER,
                severity=Severity.INFO,
                endpoint="/health",
                file="HTTP response",
                line=0,
                code_snippet="",
                explanation="Informational finding.",
                fix_recommendation="Add header.",
                source="DAST",
            )
        )
        data = json.loads(generate_json_report(result))
        assert data["summary"]["critical"] == 2
        assert data["summary"]["high"] == 1
        assert data["summary"]["info"] == 1
        assert data["summary"]["total_issues"] == 4

    def test_json_finding_structure(self):
        """Each JSON finding should have type, severity, endpoint, etc."""
        result = _make_sample_result()
        data = json.loads(generate_json_report(result))
        finding = data["findings"][0]
        assert "type" in finding
        assert "severity" in finding
        assert "confidence" in finding
        assert "endpoint" in finding
        assert "explanation" in finding
        assert "fix" in finding

    def test_json_empty_report(self):
        """Empty report should generate valid JSON with 0 findings."""
        result = _make_empty_result()
        data = json.loads(generate_json_report(result))
        assert data["summary"]["total_issues"] == 0
        assert len(data["findings"]) == 0


class TestHTMLReport:

    def test_generates_valid_html(self):
        """HTML report should be a valid HTML string."""
        result = _make_sample_result()
        html = generate_html_report(result)
        assert "<!DOCTYPE html>" in html
        assert "<html" in html
        assert "</html>" in html

    def test_html_contains_app_name(self):
        """HTML report should include the app name."""
        result = _make_sample_result()
        html = generate_html_report(result)
        assert "test_app" in html

    def test_html_contains_findings(self):
        """HTML report should include finding details."""
        result = _make_sample_result()
        html = generate_html_report(result)
        assert "SQL_INJECTION" in html
        assert "XSS" in html
        assert "CRITICAL" in html

    def test_html_contains_severity_badges_and_controls(self):
        """HTML report should have severity count badges, filter JS, and intact SEVERITY_COLORS."""
        assert set(SEVERITY_COLORS) == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        result = _make_sample_result()
        html = generate_html_report(result)
        assert "2 Critical" in html
        assert "1 High" in html
        assert "0 Info" in html
        assert "filterSeverity('critical')" in html
        assert "id=\"btn-all\"" in html

    def test_html_uses_restrained_styling_without_emoji_or_gradients(self):
        """HTML report should stay clean static markup without gradient banners or emoji icons."""
        result = _make_sample_result()
        html = generate_html_report(result)
        assert "linear-gradient" not in html
        assert "box-shadow" not in html
        for emoji_entity in ("&#x1F512;", "&#x1F9ED;", "&#x1F4CD;", "&#x26A0;", "&#x2705;", "&#x1F4D6;"):
            assert emoji_entity not in html

    def test_html_escapes_all_untrusted_fields(self):
        """HTML report must escape special characters across every rendered field and block javascript: links."""
        result = ScanResult(app_name="<img src=x onerror=alert(1)>")
        result.warnings = ["<svg onload=alert(2)>"]
        result.forms_discovered = [
            {"method": "post<x>", "action": "/<bad>", "page": "/p\"q", "fields": ["f<1>"]}
        ]
        result.findings.append(
            Finding(
                vuln_type=VulnerabilityType.XSS,
                severity=Severity.HIGH,
                endpoint="/q?x=<script>1</script>",
                file="routes/<bad>.py",
                line=7,
                code_snippet='return "<b>" + x',
                explanation="Unescaped <iframe src=x> input.",
                fix_recommendation="Use <escape> helper.",
                fix_before="<raw>",
                fix_after="<safe>",
                reference="javascript:alert(1)",
                source="DAST<tag>",
                status="confirmed<x>",
                rule_id="RULE-<1>",
                cwe="CWE-<79>",
            )
        )
        html = generate_html_report(result)
        for raw_tag in (
            "<img src=x",
            "<svg onload",
            "<script>1</script>",
            "<bad>",
            "<iframe src=x>",
            "<raw>",
            "<safe>",
            "<tag>",
            "<1>",
            "<79>",
            "<escape>",
            "href=\"javascript:",
        ):
            assert raw_tag not in html
        assert "&lt;script&gt;1&lt;/script&gt;" in html
        assert "&lt;bad&gt;.py" in html
        assert "DAST&lt;tag&gt;" in html
        assert "RULE-&lt;1&gt;" in html
        assert "javascript:alert(1)" in html  # rendered as escaped plain text, not an anchor

    def test_html_empty_report(self):
        """Empty HTML report should show 'no issues' message."""
        result = _make_empty_result()
        html = generate_html_report(result)
        assert "No security issues found" in html

    def test_html_contains_owasp_links(self):
        """HTML report should include OWASP reference links."""
        result = _make_sample_result()
        html = generate_html_report(result)
        assert "owasp.org" in html
        assert 'rel="noopener noreferrer"' in html


class TestPDFReport:

    def test_generates_pdf_report(self, tmp_path):
        """PDF report should generate valid PDF file without error."""
        from security_scanner.reporting.pdf_report import save_pdf_report
        result = _make_sample_result()
        out_file = str(tmp_path / "test_report.pdf")
        saved = save_pdf_report(result, out_file, prompt_for_key=False)
        assert saved == out_file
        assert os.path.exists(out_file)
        assert os.path.getsize(out_file) > 1000

    def test_generates_empty_pdf_report(self, tmp_path):
        """PDF report should generate cleanly for safe apps with no findings."""
        from security_scanner.reporting.pdf_report import save_pdf_report
        result = _make_empty_result()
        out_file = str(tmp_path / "safe_report.pdf")
        saved = save_pdf_report(result, out_file, prompt_for_key=False)
        assert saved == out_file
        assert os.path.exists(out_file)
        assert os.path.getsize(out_file) > 1000

    def test_pdf_report_with_xml_special_characters(self, tmp_path):
        """PDF report must not crash when code snippets contain <script>, &, <, or >."""
        from security_scanner.reporting.pdf_report import save_pdf_report
        result = ScanResult(app_name="adversarial_app")
        result.routes_scanned = 1
        result.warnings = ["Test <warning> & check"]
        result.findings.append(Finding(
            vuln_type=VulnerabilityType.XSS,
            severity=Severity.CRITICAL,
            endpoint="/xss",
            file="app.py",
            line=42,
            code_snippet='return f"<script>alert(document.cookie && 1)</script>"',
            explanation="Unescaped <script> tag & user input in response.",
            fix_recommendation="Use escape() and disallow raw <script>.",
            fix_before='f"<script>{payload}</script>"',
            fix_after='escape(payload)',
            reference="https://owasp.org/www-community/attacks/xss",
            source="SAST",
        ))
        out_file = str(tmp_path / "xss_report.pdf")
        saved = save_pdf_report(result, out_file, prompt_for_key=False)
        assert saved == out_file
        assert os.path.exists(out_file)
        assert os.path.getsize(out_file) > 1000


class TestSARIFAndAdvisor:

    def test_sarif_report_structure_and_file_normalization(self, tmp_path):
        """SARIF report should match OASIS SARIF v2.1.0 schema and normalize synthetic file paths."""
        from security_scanner.reporting.sarif_report import generate_sarif_report, save_sarif_report
        result = _make_sample_result()
        result.findings[2].rule_id = "PYSEC-SEC-001"
        sarif = generate_sarif_report(result)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "WebVenom"
        assert len(run["results"]) == 3

        # Synthetic "app config" with line=0 should normalize to app.py and startLine=1
        loc = run["results"][2]["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "app.py"
        assert loc["region"]["startLine"] == 1
        assert run["results"][2]["properties"]["ruleId"] == "PYSEC-SEC-001"

        out_file = str(tmp_path / "report.sarif")
        save_sarif_report(result, out_file)
        assert os.path.exists(out_file)
        with open(out_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["version"] == "2.1.0"
        assert len(data["runs"][0]["results"]) == 3

    def test_advisor_fallback_is_grounded_in_actual_findings(self):
        """Fallback advisor summary must reflect actual scan findings rather than hardcoded claims."""
        empty_summary = generate_ai_security_summary(_make_empty_result(), api_key="")
        assert "Zero vulnerabilities were detected" in empty_summary["executive_summary"]
        assert "No remediation actions required" in empty_summary["remediation_plan"]

        xss_only = ScanResult(app_name="xss_app", routes_scanned=1)
        xss_only.findings.append(
            Finding(
                vuln_type=VulnerabilityType.XSS,
                severity=Severity.CRITICAL,
                endpoint="/greet",
                file="app.py",
                line=5,
                code_snippet="return f'<p>{name}</p>'",
                explanation="Unescaped user input.",
                fix_recommendation="Escape template variables.",
            )
        )
        summary = generate_ai_security_summary(xss_only, api_key="")
        assert "XSS (1)" in summary["executive_summary"]
        assert "SQL Injection" not in summary["executive_summary"]
        assert "/greet" in summary["remediation_plan"]

    def test_advisor_section_parser_handles_headings_and_fences(self):
        """Per-finding parser must only split on headings and strip markdown code fences."""
        sample = (
            "### Technical Detail\n"
            "This violates OWASP and CWE guidelines via raw interpolation.\n\n"
            "### Corrected Implementation\n"
            "```python\n"
            "return escape(user_input)\n"
            "```\n\n"
            "### Why This Fix Works\n"
            "Escaping neutralizes HTML metacharacters.\n\n"
            "### OWASP & CWE Mapping\n"
            "A03:2021 - Injection / CWE-79 (Effort: Low)\n"
        )
        parsed = _parse_finding_sections(sample)
        assert "OWASP and CWE guidelines" in parsed["technical_detail"]
        assert parsed["fixed_code"] == "return escape(user_input)"
        assert "CWE-79" in parsed["owasp_context"]

        fallback = _fallback_finding_analysis(
            Finding(
                vuln_type=VulnerabilityType.MISSING_SECURITY_HEADER,
                severity=Severity.LOW,
                endpoint="/",
                file="HTTP response",
                line=0,
                code_snippet="",
                explanation="Missing X-Frame-Options.",
                fix_recommendation="Set X-Frame-Options: DENY.",
                cwe="CWE-1021",
            )
        )
        assert "HTTP response (endpoint /)" in fallback["technical_detail"]
        assert "CWE-1021" in fallback["owasp_context"]
