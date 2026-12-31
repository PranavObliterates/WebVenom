"""Local fixtures for the four independent and four reference-only entries."""
from base64 import b64encode
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pypdf import PdfReader

from webvenom import (
    generate_json_report, review_evidence, review_message, review_plan,
    verify_controls, verify_suite,
)
from webvenom.review import main


class ReviewDocumentTests(TestCase):
    def setUp(self):
        self.release = b"test-release"
        self.keys, self.reviews, self.docs = {}, {}, {}
        for item in review_plan():
            if item["scope"] != "manual":
                continue
            cwe = item["cwe"]
            key = Ed25519PrivateKey.generate()
            self.keys[cwe] = key.public_key().public_bytes_raw()
            self.docs[cwe] = {role: b"private-report-" + role.encode() for role in item["document_roles"]}
            manifest = review_evidence(cwe, self.docs[cwe])
            times = dict(decision="approved", issued_at=10, expires_at=30)
            message = review_message(
                release_sha256=sha256(self.release).hexdigest(), cwe=cwe,
                evidence_sha256=sha256(manifest).hexdigest(), **times,
            )
            self.reviews[cwe] = dict(**times, signature=key.sign(message), evidence=manifest)

    def states(self, docs):
        result = verify_suite("test", {}, release=self.release, as_of=20, reviews=self.reviews,
                              trusted_keys=self.keys, review_documents=docs)
        # The independent approvals cannot substitute for the missing policy checks.
        self.assertTrue(result.incomplete)
        return dict(result.specialist_reviews)

    def test_manifest_requires_actual_documents(self):
        self.assertEqual(set(self.docs), {"CWE-331", "CWE-342", "CWE-506", "CWE-509"})
        self.assertEqual(self.states(self.docs), dict.fromkeys(self.docs, "approved"))
        for missing in (None, {}):
            self.assertEqual(self.states(missing), dict.fromkeys(self.docs, "documents-required"))
        for cwe, pair in self.docs.items():
            first, second = pair
            self.assertEqual(review_evidence(cwe, pair),
                             review_evidence(cwe, {second: pair[second], first: pair[first]}))
            for wrong in ({first: pair[second], second: pair[first]}, pair | {first: b"other"}):
                self.assertEqual(self.states(self.docs | {cwe: wrong})[cwe], "document-mismatch")
            for malformed in ({}, {first: pair[first]}, pair | {"extra": b"x"},
                              pair | {first: b" "}, pair | {first: pair[second]}, pair | {second: 1}):
                self.assertEqual(self.states(self.docs | {cwe: malformed})[cwe], "invalid-documents")
        with self.assertRaises(ValueError):
            review_evidence("CWE-391", {})
        with self.assertRaises(ValueError):
            self.states({"CWE-320": {}})

    def test_reference_links_carry_no_credit(self):
        result = verify_controls("test", {"nonce_accounting": [
            dict(operations=2, unique_key_nonce_pairs=1, complete=True)
        ]})
        report = json.loads(generate_json_report(result))
        rows = {row["cwe"]: row for row in report["cwe_coverage"]}
        self.assertEqual(len(rows), 249)
        self.assertEqual([item["cwe"] for item in report["findings"]], ["CWE-323"])
        refs = {k: v for k, v in rows.items() if "related_checks" in v}
        self.assertEqual(set(refs), {"CWE-16", "CWE-320", "CWE-1035", "CWE-391"})
        for row in refs.values():
            self.assertEqual(row["findings"], 0)
            self.assertEqual(row["control_state"], "not-run")
            self.assertEqual(row["state"], "unsupported")
            self.assertTrue(row["related_checks"])
            for link in row["related_checks"]:
                self.assertEqual(rows[link["cwe"]]["scope"], "partial")
                for key in link:
                    self.assertEqual(link[key], rows[link["cwe"]][key])
        self.assertEqual(rows["CWE-323"]["control_state"], "mismatch")

    def test_cli_reports(self):
        with TemporaryDirectory() as directory, patch("webvenom.review.time.time", return_value=20):
            root = Path(directory)
            release = root / "artifact"
            release.write_bytes(self.release)
            args = ["--release", str(release)]
            for flag, data in (("trusted-keys", self.keys), ("reviews", self.reviews),
                               ("review-documents", self.docs), ("observations", {})):
                path = root / flag
                path.write_text(json.dumps(data, default=lambda x: b64encode(x).decode("ascii")), "utf-8")
                args.extend(["--" + flag, str(path)])
            for fmt in ("json", "html", "pdf", "sarif"):
                args.extend(["--" + fmt, str(root / fmt)])
            with redirect_stdout(StringIO()):
                self.assertEqual(main(args), 2)  # No policy observations supplied.
            data = json.loads((root / "json").read_text("utf-8"))
            sarif = json.loads((root / "sarif").read_text("utf-8"))
            rows = data["cwe_coverage"]
            self.assertEqual(rows, sarif["runs"][0]["properties"]["cweCoverage"])
            self.assertEqual(sum(row.get("documents_required", False) for row in rows), 4)
            self.assertEqual(data["specialist_reviews"], dict.fromkeys(self.docs, "approved"))
            pdf = " ".join(" ".join(page.extract_text() for page in PdfReader(root / "pdf").pages).split())
            html = (root / "html").read_text("utf-8")
            for rendered in (pdf, html):
                self.assertIn("Signed document manifests required", rendered)
                self.assertIn("CWE-320 | reference only", rendered)
                self.assertIn("CWE-506 | independent review: approved", rendered)
            for rendered in (pdf, html, str(data), str(sarif)):
                self.assertNotIn("private-report-", rendered)
