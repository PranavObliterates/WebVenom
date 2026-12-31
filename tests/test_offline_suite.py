"""No network, production records or persistent signing keys."""
import base64
from contextlib import redirect_stdout, redirect_stderr
import hashlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pypdf import PdfReader

from webvenom import control_catalog, review_message, review_plan, verify_suite
from webvenom.review import main

RELEASE = b"fixture bytes"
SPECIALIST = ("CWE-331", "CWE-342", "CWE-506", "CWE-509")


def signed_review(key, cwe, decision="approved"):
    evidence = b"synthetic-evidence-not-for-export"
    values = dict(decision=decision, issued_at=10, expires_at=30)
    msg = review_message(release_sha256=hashlib.sha256(RELEASE).hexdigest(), cwe=cwe,
                         evidence_sha256=hashlib.sha256(evidence).hexdigest(), **values)
    return dict(evidence=evidence, signature=key.sign(msg), **values)


def encode(value):
    return base64.b64encode(value).decode("ascii")


class SuiteTests(TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key().public_bytes_raw()
        self.reviews = {cwe: signed_review(self.key, cwe) for cwe in SPECIALIST}
        self.keys = dict.fromkeys(SPECIALIST, self.pub)

    def test_inventory(self):
        plan = review_plan()
        self.assertEqual(len({item["cwe"] for item in plan}), 249)
        self.assertEqual({r["cwe"] for r in plan if r["scope"] == "manual"}, set(SPECIALIST))
        self.assertEqual({r["cwe"] for r in plan if r["scope"] == "reference-only"},
                         {"CWE-16", "CWE-320", "CWE-1035", "CWE-391"})
        self.assertEqual(sum(bool(r["scanner_modes"]) for r in plan), 54)
        self.assertEqual(sum(bool(r["scanner_modes"] and r["control"]) for r in plan), 9)
        self.assertEqual(sum(r["companion_evidence"] for r in plan), 9)
        self.assertEqual(len(control_catalog()), 196)
        self.assertTrue(all(r["scope"] != "partial" or r["control"] or r["scanner_modes"] for r in plan))

    def test_missing_controls_stay_incomplete(self):
        result = verify_suite("suite", {}, release=RELEASE, as_of=10,
                              reviews=self.reviews, trusted_keys=self.keys)
        self.assertTrue(result.incomplete)
        self.assertEqual(dict(result.specialist_reviews), dict.fromkeys(SPECIALIST, "approved"))
        self.assertTrue(all(item.state == "incomplete" for item in result.control_results))
        self.assertEqual(len(result.control_results), 196)

    def test_binding_and_expiry(self):
        def status(row, **changes):
            data = dict(release=RELEASE, as_of=29, trusted_keys=self.keys, reviews={"CWE-331": row})
            result = verify_suite("suite", {}, **(data | changes))
            return dict(result.specialist_reviews)["CWE-331"]

        row = self.reviews["CWE-331"]
        self.assertEqual(status(row), "approved")
        self.assertEqual(status(row, as_of=9), "out-of-window")
        self.assertEqual(status(row, as_of=30), "out-of-window")
        self.assertEqual(status(row, release=b"other"), "invalid")
        self.assertEqual(status(self.reviews["CWE-342"]), "invalid")
        self.assertEqual(status(row, trusted_keys={}), "untrusted")
        self.assertEqual(status(row, trusted_keys={"CWE-331": b"bad"}), "invalid")
        self.assertEqual(status(signed_review(self.key, "CWE-331", "rejected")), "rejected")
        for change in [dict(evidence=b""), dict(evidence=b"changed"), dict(expires_at=31),
                       dict(decision="rejected"), dict(signature=b"wrong"), dict(issued_at=True),
                       dict(extra=True), dict(decision="green")]:
            with self.subTest(change=change):
                self.assertEqual(status(row | change), "invalid")
        for change in [dict(release=b""), dict(reviews={"CWE-391": row}), dict(as_of=True)]:
            with self.assertRaises(ValueError):
                status(row, **change)
        with self.assertRaises(ValueError):
            review_message(release_sha256="x", cwe="CWE-331", evidence_sha256="b"*64,
                           decision="approved", issued_at=2, expires_at=3)
        with self.assertRaises(ValueError):
            review_message(release_sha256="a"*64, cwe="CWE-16", evidence_sha256="b"*64,
                           decision="approved", issued_at=2, expires_at=3)

    def test_cli_rejects_duplicate_json_fields(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            path.write_text('{"probe": [], "probe": []}', encoding="utf-8")
            output = StringIO()
            with redirect_stderr(output):
                self.assertEqual(main(["--release", str(path), "--observations", str(path)]), 2)
            self.assertNotIn("probe", output.getvalue())

    def test_cli_and_exports(self):
        with TemporaryDirectory() as folder, patch("webvenom.review.time.time", return_value=11):
            root = Path(folder)
            (root / "release").write_bytes(RELEASE)
            for name, data in [("keys", self.keys), ("reviews", self.reviews), ("inputs", {})]:
                (root / name).write_text(json.dumps(data, default=encode), encoding="utf-8")
            args = ["--release", str(root / "release"), "--observations", str(root / "inputs"),
                    "--reviews", str(root / "reviews"), "--trusted-keys", str(root / "keys")]
            for fmt in ("pdf", "html", "sarif", "json"):
                args.extend(["--" + fmt, str(root / fmt)])
            with redirect_stdout(StringIO()), patch("security_scanner.reporting.ai_advisor.get_session_api_key") as lookup:
                self.assertEqual(main(args), 2)
                lookup.assert_not_called()
            doc = json.loads((root / "json").read_text("utf-8"))
            props = json.loads((root / "sarif").read_text("utf-8"))["runs"][0]["properties"]
            self.assertEqual(doc["specialist_reviews"], dict.fromkeys(SPECIALIST, "approved"))
            self.assertEqual(doc["specialist_reviews"], props["specialistReviews"])
            self.assertEqual(doc["release_sha256"], props["releaseSha256"])
            self.assertEqual(doc["cwe_coverage"], props["cweCoverage"])
            self.assertTrue(doc["incomplete"])
            pdf = " ".join(p.extract_text() for p in PdfReader(root / "pdf").pages)
            html = (root / "html").read_text("utf-8")
            for rendered in (pdf, html):
                self.assertIn("independent signed review", rendered)
                self.assertIn("approved", rendered)
            for rendered in (pdf, html, str(doc), str(props)):
                self.assertNotIn("synthetic-evidence-not-for-export", rendered)
                self.assertNotIn(encode(self.reviews["CWE-331"]["signature"]), rendered)
            with redirect_stderr(StringIO()):
                self.assertEqual(main(args), 2)
            self.assertEqual(doc, json.loads((root / "json").read_text("utf-8")))
