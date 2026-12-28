"""Independent cross-format, scope and edition integration controls."""
import json
from pypdf import PdfReader
import pytest

from security_scanner.core.source_scan import scan_source
from security_scanner.dynamic.response_analyzer import check_cookie_security, check_security_headers
from security_scanner.models.owasp import category_for, coverage_matrix
from security_scanner.models.scan_result import ScanResult
from security_scanner.reporting import ai_advisor
from webvenom.cli import main


def test_template_only_project_does_not_credit_python_checks(tmp_path):
    (tmp_path / "page.html").write_text("{{ name|safe }}", encoding="utf-8")
    result = scan_source(str(tmp_path))
    assert result.scan_modes == ["templates"]
    assert not result.incomplete
    assert any(f.rule_id == "WV-XSS-TEMPLATE-001" for f in result.findings)
    rows = {r["subtype"]: r for r in coverage_matrix(result)}
    assert rows["cross-file-sql"]["state"] == "skipped"
    assert rows["server-html-construction"]["state"] == "skipped"
    assert rows["explicit-template-escape-bypass"]["state"] == "attempted"


def test_capability_categories_agree_with_emitted_cwes():
    result = ScanResult("test", scan_modes=["dast"])
    rows = {r["subtype"]: r for r in coverage_matrix(result)}
    findings = check_cookie_security({"Set-Cookie": "session=sample; SameSite=invalid"}, "/")
    findings += check_security_headers({}, "/")
    for finding in findings:
        assert finding.rule_id
        assert rows[finding.subtype]["category"] == category_for(finding)
    assert len({f.rule_id for f in findings}) == len(findings)
    assert rows["jwt-verification-patterns"]["category"].startswith("A04:2025")
    assert rows["http-error-observation"]["category"].startswith("A10:2025")
    assert not check_cookie_security({"Set-Cookie": "session=sample; Secure; HttpOnly; SameSite=Lax"}, "/")


def test_ai_provider_failure_preserves_requested_edition(monkeypatch):
    from security_scanner.models.finding import Finding, VulnerabilityType, Severity
    finding = Finding(VulnerabilityType.XSS, Severity.HIGH, "/", "app.py", 1, "", "candidate", "review", cwe="CWE-79")
    def unavailable(*args, **kwargs):
        raise RuntimeError("provider unavailable")
    monkeypatch.setattr(ai_advisor, "_call_gemini", unavailable)
    result = ai_advisor.generate_per_finding_analysis([finding], "demo", api_key="synthetic", owasp_edition="2021")
    assert "A03:2021" in result[0]["owasp_context"]
    assert "A05:2025" not in result[0]["owasp_context"]
    assert not result[0]["fixed_code"]


@pytest.mark.parametrize("edition,category", [("2021", "A03:2021"), ("2025", "A05:2025")])
def test_cli_real_scan_all_reports(tmp_path, monkeypatch, edition, category):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    source = tmp_path / "sample.py"
    source.write_text('def view():\n    return f"<p>{request.args.get(\'q\')}</p>"\n', encoding="utf-8")
    report = {kind: tmp_path / ("scan." + kind) for kind in ("json", "html", "pdf", "sarif")}
    args = ["scan", str(source), "--static-only", "--owasp-edition", edition, "--fail-on", "CRITICAL"]
    for kind, path in report.items():
        args.extend(["--" + kind, str(path)])
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 1
    data = json.loads(report["json"].read_text())
    sarif = json.loads(report["sarif"].read_text())["runs"][0]
    html = report["html"].read_text()
    pdf = "\n".join(page.extract_text() or "" for page in PdfReader(report["pdf"]).pages)
    assert data["scan_modes"] == ["sast"]
    assert data["owasp_edition"] == edition
    assert data["findings"][0]["owasp_category"].startswith(category)
    assert sarif["results"][0]["ruleId"] == data["findings"][0]["rule_id"]
    for value in (data["findings"][0]["rule_id"], category):
        assert value in html and value in pdf
    assert "SAST + DAST" not in pdf
    assert "Coverage and limitations" in pdf


def test_samesite_missing_invalid_and_none_require_distinct_evidence():
    for cookie, label in (
        ("session=sample; Secure; HttpOnly", "missing SameSite"),
        ("session=sample; Secure; HttpOnly; SameSite=invalid", "ineffective SameSite"),
        ("session=sample; HttpOnly; SameSite=None", "ineffective SameSite"),
    ):
        findings = check_cookie_security({"Set-Cookie": cookie}, "/")
        matches = [f for f in findings if f.rule_id == "WV-COOKIE-SAMESITE"]
        assert len(matches) == 1
        assert label in matches[0].code_snippet
    assert not check_cookie_security({"Set-Cookie": "session=sample; Secure; HttpOnly; SameSite=None"}, "/")
