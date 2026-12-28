"""Cross-export privacy checks using synthetic secret values only."""
from dataclasses import replace
from security_scanner.models.finding import Finding, Severity, VulnerabilityType
from security_scanner.models.scan_result import ScanResult
from security_scanner.reporting.console import print_report
from security_scanner.reporting.html_report import generate_html_report
from security_scanner.reporting.json_report import generate_json_report
from security_scanner.reporting.sarif_report import generate_sarif_report
from security_scanner.reporting.privacy import redacted_result
from security_scanner.reporting import ai_advisor


def sample():
    secret = "synthetic-secret-only-987654"
    finding = Finding(
        VulnerabilityType.XSS, Severity.HIGH, "/search?token=" + secret, "app.py", 7,
        'password = "' + secret + '"', "Exposure of " + secret, "Remove " + secret,
        fix_before="Authorization: Bearer " + secret, reference="https://example.invalid/?api_key=" + secret,
    )
    return secret, ScanResult(secret, [finding], warnings=[secret],
                              forms_discovered=[{"action": "/?password=" + secret, "fields": [secret]}])


def test_all_text_exports_redact_and_preserve_original(capsys):
    secret, result = sample()
    assert secret not in generate_json_report(result)
    assert secret not in generate_html_report(result)
    assert secret not in str(generate_sarif_report(result))
    print_report(result)
    assert secret not in capsys.readouterr().out
    assert secret in result.findings[0].code_snippet
    assert secret not in str(redacted_result(result))


def test_ai_prompt_metadata_is_validated(monkeypatch):
    secret, result = sample()
    result.findings[0] = replace(result.findings[0], cwe=secret, status=secret, source=secret)
    prompts = []
    def fake(prompt, key, timeout=30):
        prompts.append(prompt)
        return ""
    monkeypatch.setattr(ai_advisor, "_call_gemini", fake)
    ai_advisor.generate_ai_security_summary(result, api_key="synthetic-key")
    ai_advisor.generate_per_finding_analysis(result.findings, result.app_name, api_key="synthetic-key")
    assert len(prompts) == 2
    assert all(secret not in prompt and "app.py" not in prompt for prompt in prompts)

def test_pdf_text_redacts_synthetic_secret(tmp_path, monkeypatch):
    from pypdf import PdfReader
    from security_scanner.reporting.pdf_report import save_pdf_report
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    secret, result = sample()
    output = tmp_path / "report.pdf"
    save_pdf_report(result, str(output))
    text = "\n".join(page.extract_text() or "" for page in PdfReader(output).pages)
    assert secret not in text
    assert "[REDACTED]" in text


def test_ai_suggestion_is_parse_only_and_invalid_code_is_withheld(monkeypatch, tmp_path):
    marker = tmp_path / "not-executed"
    code = f"from pathlib import Path\nPath({str(marker)!r}).touch()"
    assert ai_advisor.qualify_remediation(code) == "syntax-valid; not security-verified"
    assert not marker.exists()
    _, result = sample()
    def fake(prompt, key, timeout=30):
        return "### Technical Detail\nGeneric note\n### Corrected Implementation\n```python\ndef broken(\n```"
    monkeypatch.setattr(ai_advisor, "_call_gemini", fake)
    result = ai_advisor.generate_per_finding_analysis(result.findings, result.app_name, api_key="synthetic-key")
    assert result[0]["validation"] == "withheld: invalid Python syntax"
    assert not result[0]["fixed_code"]
