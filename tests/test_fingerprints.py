"""Cross-format correlation uses redacted identifiers and preserves duplicate counts."""

from dataclasses import replace
import json
import re

from pypdf import PdfReader

from security_scanner.models.finding import Finding, Severity, VulnerabilityType
from webvenom import (
    ScanResult,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    save_pdf_report,
    verify_controls,
)
from tests.test_controls import CASES


def sample():
    return Finding(
        VulnerabilityType.INPUT_VALIDATION,
        Severity.LOW,
        "/form?token=private-sample",
        "forms/entry.py",
        9,
        "token=private-sample",
        "fixture",
        "review",
        rule_id="fixture",
        cwe="CWE-20",
    )


def ids(*findings, edition="2025"):
    report = ScanResult("form", findings=list(findings), owasp_edition=edition)
    return [
        row["fingerprint"]
        for row in json.loads(generate_json_report(report))["findings"]
    ]


def test_location_and_edition_stability():
    original = sample()
    changed = replace(
        original,
        severity=Severity.HIGH,
        status="confirmed",
        explanation="other",
        code_snippet="other",
        fix_recommendation="other",
        file=r"forms\entry.py",
        endpoint="/form#new",
    )
    (key,) = ids(original)
    assert ids(changed, original, edition="2021") == [key, key]
    for change in [
        dict(rule_id="different"),
        dict(source="DAST"),
        dict(cwe="CWE-22"),
        dict(line=10),
        dict(subtype="other"),
        dict(endpoint="/other"),
        dict(file="entry.py"),
    ]:
        other = replace(original, **change)
        assert ids(other) != [key]
        assert ids(original, other) == list(reversed(ids(other, original)))


def test_all_formats_and_no_private_data(tmp_path):
    name = "object_access"
    _, good, change = CASES[name]
    report = verify_controls("form", {name: [good | change]})
    report.findings.extend([sample(), sample()])
    report.review_documents_required = True
    json_text = generate_json_report(report)
    sarif = generate_sarif_report(report)["runs"][0]
    html = generate_html_report(report)
    output = tmp_path / "review.pdf"
    save_pdf_report(report, str(output), offline=True)
    pdf = " ".join(page.extract_text() for page in PdfReader(output).pages)
    data = json.loads(json_text)
    assert (
        data["review_documents_required"]
        is sarif["properties"]["reviewDocumentsRequired"]
        is True
    )
    keys = [row["fingerprint"] for row in data["findings"]]
    assert keys == [r["partialFingerprints"]["webvenom/v1"] for r in sarif["results"]]
    assert len(keys) == 3 and len(set(keys)) == 2
    for document in (json_text, json.dumps(sarif), html, pdf):
        assert sorted(re.findall(r"wv1-[a-f0-9]{32}", document)) == sorted(keys)
        assert "private-sample" not in document
    assert "private-sample" in report.findings[-1].endpoint
