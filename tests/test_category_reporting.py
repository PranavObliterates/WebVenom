"""Offline checks for the OWASP overview, PDF advice and both CLI paths."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from pypdf import PdfReader

from security_scanner.models.finding import Finding, Severity, VulnerabilityType
from security_scanner.models.owasp import category_summary, coverage_matrix
from security_scanner.models.scan_result import ScanResult
from security_scanner.reporting import ai_advisor
from security_scanner.reporting.html_report import generate_html_report
from security_scanner.reporting.json_report import generate_json_report
from security_scanner.reporting.pdf_report import save_pdf_report
from security_scanner.reporting.sarif_report import generate_sarif_report
from webvenom import cli


def sample():
    finding = Finding(VulnerabilityType.EXCEPTIONAL_CONDITION, Severity.HIGH,
                      "/sample", "example.py", 1, "", "Sample observation", "Local guidance here.")
    return ScanResult("Example", [finding], scan_modes=["sast", "dast"])


def pdf_text(result, **kwargs):
    with TemporaryDirectory() as directory:
        path = Path(directory) / "report.pdf"
        save_pdf_report(result, str(path), **kwargs)
        return "\n".join(page.extract_text() or "" for page in PdfReader(path).pages)


class CategoryReportingTests(TestCase):
    def test_category_and_state_totals(self):
        for edition in ("2021", "2025"):
            for incomplete in (False, True):
                with self.subTest(edition=edition, incomplete=incomplete):
                    result = sample()
                    result.owasp_edition = edition
                    result.incomplete = incomplete
                    rows = category_summary(result)
                    matrix = coverage_matrix(result)
                    self.assertEqual([row["category"][:3] for row in rows[:10]],
                                     [f"A{i:02}" for i in range(1, 11)])
                    self.assertEqual(len(rows), 11 if edition == "2021" else 10)
                    expected = "Unmapped in OWASP 2021" if edition == "2021" else "A10:2025"
                    self.assertTrue(rows[-1]["category"].startswith(expected))
                    self.assertEqual(rows[-1]["findings"], 1)
                    self.assertEqual(sum(row["findings"] for row in rows), 1)
                    self.assertEqual(sum(sum(row["checks"].values()) for row in rows), len(matrix))
                    for row in rows:
                        for state, count in row["checks"].items():
                            self.assertEqual(count, sum(check["category"] == row["category"]
                                                        and check["state"] == state for check in matrix))
                    unused = "attempted" if incomplete else "attempted-incomplete"
                    self.assertFalse(any(row["checks"][unused] for row in rows))

    def test_empty_unknown_modes_do_not_receive_credit(self):
        for modes in ([], ["unknown"]):
            rows = category_summary(ScanResult("Example", scan_modes=modes))
            self.assertTrue(all(row["findings"] == 0 and row["checks"]["attempted"] == 0 for row in rows))

    def test_cross_format_parity(self):
        for edition in ("2021", "2025"):
            result = sample()
            result.owasp_edition = edition
            result.incomplete = True
            rows = category_summary(result)
            self.assertEqual(json.loads(generate_json_report(result))["category_summary"], rows)
            props = generate_sarif_report(result)["runs"][0]["properties"]
            self.assertEqual(props["categorySummary"], rows)
            html = generate_html_report(result)
            pdf = " ".join(pdf_text(result, offline=True).split())
            for report in (html, pdf):
                self.assertIn("OWASP category overview", report)
                self.assertIn("Manual review checklist", report)
                for row in rows:
                    self.assertIn(row["category"], report)
                    self.assertIn(row["review"], report)

    def test_offline_ignores_keys_and_prompts(self):
        with patch.dict(os.environ, GEMINI_API_KEY="ignored"), \
                patch.object(ai_advisor, "get_session_api_key") as lookup, \
                patch.object(ai_advisor, "generate_per_finding_analysis") as advise:
            text = pdf_text(sample(), api_key="ignored", prompt_for_key=True, offline=True)
            lookup.assert_not_called()
            advise.assert_not_called()
        self.assertIn("Local guidance here.", text)
        self.assertNotIn("Gemini", text)

    def test_advice_is_additive_and_failure_is_labeled(self):
        with patch.object(ai_advisor, "_call_gemini", side_effect=[
            RuntimeError("private failure message"), "", "### Technical Detail\nGeneric advice."
        ]):
            for _ in range(2):
                text = pdf_text(sample(), api_key="test")
                self.assertIn("Optional AI advice unavailable", text)
                self.assertNotIn("Gemini", text)
                self.assertNotIn("private failure message", text)
                self.assertIn("Local guidance here.", text)
            text = pdf_text(sample(), api_key="test")
            self.assertIn("Generic advice.", text)
            self.assertIn("Local guidance here.", text)
            self.assertIn("Optional AI advisory (unverified)", text)

    def test_endpoint_summary_counts_beyond_preview(self):
        result = sample()
        result.findings = [Finding(VulnerabilityType.DEBUG_MODE, Severity.LOW, f"/{i}",
                                   "", 0, "", "", "") for i in range(8)]
        summary = ai_advisor._generate_fallback_summary(result)["risk_assessment"]
        self.assertIn("Distinct reported endpoints: 8.", summary)
        self.assertNotIn("/7", summary)

    def test_pdf_offline_for_both_commands(self):
        for args in (["scan", "example.py", "--api-key", "ignored"], ["scan-url", "http://localhost"]):
            save = Mock()
            result = ScanResult("Example")
            symbols = {"scan_app": Mock(return_value=result), "scan_remote_url": Mock(return_value=result),
                       "ScopeError": ValueError, "requests": Mock(), "print_report": Mock(), "save_pdf_report": save}
            with patch.object(cli, "_resolve", side_effect=symbols.__getitem__), \
                    patch.object(cli, "load_cli_config", return_value={}), \
                    patch.object(cli, "load_app_from_path"), self.assertRaises(SystemExit) as exc:
                cli.main([*args, "--pdf", "example.pdf", "--pdf-offline"])
            self.assertEqual(exc.exception.code, 0)
            save.assert_called_once_with(result, "example.pdf", offline=True)
