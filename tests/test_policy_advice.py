"""Reporting must preserve scope without sending user evidence to an advisor."""

from dataclasses import replace
from unittest.mock import patch

import pytest
from pypdf import PdfReader

from security_scanner.reporting import ai_advisor
from tests.test_controls import CASES
from webvenom import (
    ScanResult,
    generate_ai_security_summary,
    generate_html_report,
    print_report,
    save_pdf_report,
    verify_controls,
    verify_protection_events,
)


def test_missing_protection_history_has_no_clean_verdict(tmp_path, capsys):
    result = verify_protection_events("fixture", expected=["private-id"], events=[])
    path = tmp_path / "audit.pdf"
    with patch.object(ai_advisor, "_call_gemini") as provider:
        summary = generate_ai_security_summary(result, api_key="unused")
        save_pdf_report(result, str(path), offline=True)
        provider.assert_not_called()
    pdf = " ".join(" ".join(p.extract_text() for p in PdfReader(path).pages).split())
    print_report(result)
    assert "Collect missing evidence" in summary["remediation_plan"]
    for text in (
        pdf,
        generate_html_report(result),
        capsys.readouterr().out,
        summary["executive_summary"],
    ):
        assert "Policy review incomplete" in text and "Evaluated rows: 0" in text
        for phrase in (
            "private-id",
            "Zero vulnerabilities",
            "No vulnerabilities",
            "No security issues",
        ):
            assert phrase not in text


@pytest.mark.parametrize("incomplete", [False, True])
def test_control_summary_preserves_decision_counts(incomplete):
    _, good, change = CASES["protection_commit"]
    rows = [good, good | change]
    if incomplete:
        rows.append({})
    result = verify_controls("fixture", {"protection_commit": rows})
    with patch.object(ai_advisor, "get_session_api_key") as lookup:
        summary = generate_ai_security_summary(result, api_key="unused")
        lookup.assert_not_called()
    assert ("review incomplete" in summary["executive_summary"]) == incomplete
    assert "Evaluated rows: 2. Mismatched rows: 1." in summary["executive_summary"]
    assert "WV-CTRL-325" in summary["remediation_plan"]
    assert "No application scan was performed" in summary["risk_assessment"]


def test_matched_control_is_not_a_clean_scan(capsys):
    result = verify_controls("local", {"secure_cookie": [dict(attributes=["Secure"])]})
    print_report(result)
    for text in (capsys.readouterr().out, generate_html_report(result)):
        assert (
            "complete for the supplied cases" in text
            and "No security issues" not in text
        )
    assert "untested cases" in generate_ai_security_summary(result)["remediation_plan"]


def test_incomplete_scan_uses_local_summary():
    with patch.object(ai_advisor, "_call_gemini") as provider:
        summary = generate_ai_security_summary(
            ScanResult("local", incomplete=True), api_key="unused"
        )
        provider.assert_not_called()
    assert "INCOMPLETE" in summary["executive_summary"]
    assert "Zero vulnerabilities" not in summary["executive_summary"]


@pytest.mark.parametrize(
    "key,focus",
    [
        ("signature_admission", "approved provider"),
        ("workflow", "business invariant"),
        ("artifact_identity", "trusted manifest"),
        ("production_debug", "effective production settings"),
        ("bound_query", "parameter binding"),
        ("component_sources", "transitive versions"),
    ],
)
@pytest.mark.parametrize("edition", ["2021", "2025"])
def test_advice_uses_fixed_review_context_only(key, focus, edition):
    _, good, change = CASES[key]
    result = verify_controls(
        "never-share-name", {key: [good | change]}, owasp_edition=edition
    )
    finding = replace(
        result.findings[0],
        explanation="never-share-explanation",
        fix_recommendation="never-share-fix",
        code_snippet="never-share-code",
        endpoint="never-share-url",
        rule_id="never-share-rule",
    )
    with patch.object(
        ai_advisor,
        "_call_gemini",
        return_value="### Technical Detail\nReview the local fixture.",
    ) as provider:
        advice = ai_advisor.generate_per_finding_analysis(
            [finding], result.app_name, api_key="unused", owasp_edition=edition
        )
    prompt = provider.call_args.args[0]
    assert "never-share" not in prompt and focus in prompt
    assert "DETECTION METHOD: CONTROL" in prompt and "STATUS: potential" in prompt
    assert f"OWASP Top 10 ({edition})" in prompt
    assert "local regression check" in prompt and not advice[0]["fixed_code"]


def test_summary_prompt_uses_only_selected_topics_once():
    _, good, change = CASES["component_sources"]
    result = verify_controls("sample", {"component_sources": [good | change]})
    finding = replace(result.findings[0], source="SAST", endpoint="never-share-url")
    scan = ScanResult("never-share-app", findings=[finding] * 31)
    with patch.object(
        ai_advisor, "_call_gemini", return_value="Review the reported observation."
    ) as provider:
        generate_ai_security_summary(scan, api_key="unused")
    prompt = provider.call_args.args[0]
    assert "never-share" not in prompt and "first 30 of 31" in prompt
    assert (
        prompt.count("transitive versions") == 1 and "business invariant" not in prompt
    )


def test_empty_advisor_response_keeps_local_finding_status():
    _, good, change = CASES["component_sources"]
    result = verify_controls("sample", {"component_sources": [good | change]})
    finding = replace(result.findings[0], source="SAST")
    scan = ScanResult("synthetic", findings=[finding])
    with patch.object(ai_advisor, "_call_gemini", return_value="  "):
        summary = generate_ai_security_summary(scan, api_key="unused")
    assert "1 finding(s)" in summary["executive_summary"]
    assert finding.fix_recommendation in summary["remediation_plan"]
