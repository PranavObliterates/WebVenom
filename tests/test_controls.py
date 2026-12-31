"""Black-box policy checks. Truth comes from the fixture policy, never detector output."""

import json
from collections import Counter

import pytest
from pypdf import PdfReader

from security_scanner.models.owasp import coverage_matrix, cwe_coverage_summary
from security_scanner.models.owasp2025_cwes import CWE_GROUPS
from security_scanner.verification.review import _OUTSIDE, _REVIEW
from tests import control_cases as extra
from webvenom import (
    ScanResult,
    control_catalog,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    review_plan,
    save_pdf_report,
    verify_category,
    verify_controls,
)

# One matching row and a change that must be rejected for every check.
CASES = (
    {
        "object_access": (
            639,
            dict(permitted_objects=["red"], object_id="blue", granted=False),
            dict(granted=True),
        ),
        "tenant_isolation": (
            668,
            dict(permitted_tenants=["a"], affected_tenants=["a"]),
            dict(affected_tenants=["a", "b"]),
        ),
        "role_actions": (
            863,
            dict(allowed_actions=["edit", "read"], observed_actions=["read", "edit"]),
            dict(observed_actions=["write"]),
        ),
        "private_fields": (
            359,
            dict(allowed_fields=["city"], disclosed_fields=[]),
            dict(disclosed_fields=["region"]),
        ),
        "delegation": (
            441,
            dict(
                caller_grants=["list"],
                service_grants=["list", "read"],
                effective_grants=["list"],
            ),
            dict(effective_grants=["read"]),
        ),
        "alternate_routes": (
            424,
            dict(
                routes=["a", "b"],
                observed_routes=["b", "a"],
                allowed=False,
                granted_routes=[],
            ),
            dict(granted_routes=["b"]),
        ),
        "permission_copy": (281, dict(before=0o640, after=0o600), dict(after=0o644)),
        "html_text": (
            79,
            dict(original="A & B", rendered="A &amp; B"),
            dict(rendered="A & B"),
        ),
        "html_attribute": (
            83,
            dict(original='A"B', rendered="A&#34;B"),
            dict(rendered='A"B'),
        ),
        "query_component": (
            116,
            dict(original="a/b c", rendered="a%2Fb%20c"),
            dict(rendered="a/b%20c"),
        ),
        "index_range": (
            129,
            dict(index=-1, length=3, accepted=False),
            dict(accepted=True),
        ),
        "number_range": (
            20,
            dict(value=4, minimum=2, maximum=4, accepted=True),
            dict(value=5),
        ),
        "argument_vector": (
            88,
            dict(expected=["A B"], observed=["A B"]),
            dict(observed=["A", "B"]),
        ),
        "bound_query": (
            89,
            dict(
                template="SELECT ?",
                statement="SELECT ?",
                expected_args=["sample"],
                bound_args=["sample"],
            ),
            dict(bound_args=[]),
        ),
        "header_value": (
            113,
            dict(value="one\ntwo", accepted=False),
            dict(accepted=True),
        ),
        "php_includes": (
            98,
            dict(approved_files=["/demo/a.php"], included_files=["/demo/a.php"]),
            dict(included_files=["/demo/b.php"]),
        ),
        "java_critical_field": (
            493,
            dict(public=True, static=False, final=True),
            dict(final=False),
        ),
        "java_shared_field": (
            500,
            dict(public=True, static=True, final=True),
            dict(final=False),
        ),
        "allowed_values": (
            183,
            dict(approved=["a", "b"], configured=["b"]),
            dict(configured=["c"]),
        ),
        "booking_capacity": (
            362,
            dict(capacity=5, committed_quantities=[2, 3]),
            dict(committed_quantities=[2, 4]),
        ),
        "workflow": (
            841,
            dict(expected_steps=["begin", "end"], committed_steps=["begin", "end"]),
            dict(committed_steps=["end"]),
        ),
        "upload_type": (
            434,
            dict(
                allowed_types=["text/plain"], measured_type="image/png", accepted=False
            ),
            dict(accepted=True),
        ),
        "sensitive_cache": (
            525,
            dict(cache_control="private, NO-STORE"),
            dict(cache_control="private, no-cache"),
        ),
        "query_privacy": (
            598,
            dict(private_names=["ref"], decoded_query_names=["page"]),
            dict(decoded_query_names=["ref"]),
        ),
        "interaction_quota": (799, dict(maximum=2, completed=2), dict(completed=3)),
        "session_rotation": (
            384,
            dict(before_epoch=3, after_epoch=4, old_session_accepted=False),
            dict(old_session_accepted=True),
        ),
        "session_lifetime": (
            613,
            dict(age_seconds=120, max_seconds=120, accepted=False),
            dict(accepted=True),
        ),
        "one_time_use": (
            294,
            dict(successful_redemptions=1),
            dict(successful_redemptions=2),
        ),
        "password_length": (
            521,
            dict(minimum=15, sample_length=14, accepted=False),
            dict(accepted=True),
        ),
        "password_change": (
            620,
            dict(current_verified=False, replacement_supplied=True, changed=False),
            dict(changed=True),
        ),
        "mfa": (
            308,
            dict(factor_classes=["knowledge", "possession"], authenticated=True),
            dict(factor_classes=["knowledge", "knowledge"]),
        ),
        "recovery": (
            640,
            dict(
                required_proofs=["a", "b"], verified_proofs=["b", "a"], completed=True
            ),
            dict(verified_proofs=["a"]),
        ),
        "login_limit": (
            307,
            dict(failures=3, threshold=3, throttled=True),
            dict(throttled=False),
        ),
        "default_accounts": (
            1392,
            dict(default_names=["demo"], enabled_names=["local"]),
            dict(enabled_names=["demo"]),
        ),
    }
    | extra.OBSERVATIONS
    | extra.ACCESS
    | extra.EXCEPTIONS
    | extra.LOGGING_POLICY
    | extra.INTEGRITY
    | extra.PROTECTION
    | extra.SUPPLY
    | extra.CONFIGURATION
    | extra.DESIGN
    | extra.AUTHENTICATION
    | extra.INJECTION
)


@pytest.mark.parametrize("key", CASES)
def test_policy_decision_and_incomplete_input(key):
    cwe, good, change = CASES[key]
    clean = verify_controls("app", {key: [good]})
    assert not clean.incomplete and not clean.findings
    assert clean.control_results[0].state == "matched"
    bad = good | change
    result = verify_controls(
        "app", {key: [good, bad, {}, bad, good | {"unexpected": True}]}
    )
    assert result.incomplete and len(result.findings) == 1
    (item,) = result.control_results
    assert (item.evaluated, item.failed, item.invalid) == (2, (2,), (3, 4, 5))
    (finding,) = result.findings
    assert (finding.rule_id, finding.cwe) == (f"WV-CTRL-{cwe}", f"CWE-{cwe}")
    assert (finding.status, finding.source) == ("potential", "CONTROL")


@pytest.mark.parametrize(
    "key,change",
    [
        *extra.AMBIGUOUS,
        ("object_access", {"granted": 1}),
        ("tenant_isolation", {"affected_tenants": [""]}),
        ("role_actions", {"allowed_actions": "edit"}),
        ("permission_copy", {"before": 0o1000}),
        ("alternate_routes", {"observed_routes": ["a"]}),
        ("html_text", {"original": "ordinary"}),
        ("html_attribute", {"original": "ordinary"}),
        ("query_component", {"original": "ascii"}),
        ("index_range", {"length": -1}),
        ("number_range", {"minimum": 5}),
        ("argument_vector", {"expected": []}),
        ("bound_query", {"template": "blank"}),
        ("php_includes", {"included_files": []}),
        ("java_critical_field", {"static": True}),
        ("java_shared_field", {"public": False}),
        ("booking_capacity", {"committed_quantities": [0]}),
        ("workflow", {"expected_steps": []}),
        ("sensitive_cache", {"cache_control": 'ext="a,no-store,b"'}),
        ("query_privacy", {"private_names": []}),
        ("interaction_quota", {"completed": -1}),
        ("session_rotation", {"after_epoch": -1}),
        ("session_lifetime", {"max_seconds": 0}),
        ("one_time_use", {"successful_redemptions": -1}),
        ("password_length", {"minimum": 7}),
        ("mfa", {"factor_classes": ["other"]}),
        ("recovery", {"required_proofs": []}),
        ("login_limit", {"failures": True}),
        ("login_limit", {"threshold": 0}),
        ("default_accounts", {"default_names": []}),
    ],
)
def test_ambiguous_evidence_is_not_a_pass(key, change):
    result = verify_controls("app", {key: [CASES[key][1] | change]})
    assert result.incomplete and not result.findings
    assert result.control_results[0].evaluated == 0


def test_admission_and_required_checks():
    for options in (
        dict(observations={}),
        dict(observations={"unknown": []}),
        dict(observations={"mfa": []}, owasp_edition="2030"),
    ):
        with pytest.raises(ValueError):
            verify_controls("sample", **options)
    with pytest.raises(TypeError):
        verify_controls("sample", {}, required="mfa")
    result = verify_controls("sample", {"role_actions": []}, required=["mfa"])
    assert result.incomplete and len(result.warnings) == 2 and not result.findings
    assert all(
        r["state"] == "incomplete"
        for r in json.loads(generate_json_report(result))["control_results"]
    )


def test_review_plan_and_no_scanner_credit():
    rows = review_plan()
    expected = {c for group in CWE_GROUPS.values() for c in group}
    assert set(_OUTSIDE).isdisjoint(_REVIEW)
    assert set(_OUTSIDE) | set(_REVIEW) == expected
    assert len(rows) == len(expected) == 249
    assert {r["cwe"] for r in rows} == {f"CWE-{c}" for c in expected}
    assert Counter(r["scope"] for r in rows) == {
        "partial": 241,
        "manual": 4,
        "reference-only": 4,
    }
    assert {r["control"] for r in rows if r["control"]} == CASES.keys()
    with pytest.raises(ValueError):
        review_plan("A11")
    catalog = control_catalog()
    assert {r["name"] for r in catalog} == CASES.keys()
    assert len(set(r["rule_id"] for r in catalog)) == len(CASES)
    assert sum(r["asvs"] is not None for r in catalog) == 138
    for item in catalog:
        assert item["fields"].keys() == CASES[item["name"]][1].keys()
    catalog[0]["fields"].clear()
    assert control_catalog()[0]["fields"]
    empty = ScanResult("sample", scan_modes=["control-tests"])
    assert not json.loads(generate_json_report(empty))["control_results"]
    assert all(r["state"] in ("skipped", "unsupported") for r in coverage_matrix(empty))
    assert sum(r["candidate_detector"] for r in cwe_coverage_summary(empty)) == 54


@pytest.mark.parametrize("edition", ["2021", "2025"])
def test_all_reports_and_data_minimization(edition, tmp_path):
    inputs = {key: [row | change] for key, (_, row, change) in CASES.items()}
    inputs["private_fields"][0]["disclosed_fields"] = ["synthetic-never-export"]
    inputs["object_access"].append({"hidden": "synthetic-never-export"})
    inputs["query_component"] = [CASES["query_component"][1]]
    result = verify_controls("sample", inputs, owasp_edition=edition)
    assert result.incomplete and len(result.findings) == len(CASES) - 1
    data = json.loads(generate_json_report(result))
    sarif = generate_sarif_report(result)["runs"][0]
    html = generate_html_report(result)
    path = tmp_path / "offline.pdf"
    save_pdf_report(result, str(path), offline=True)
    pdf = " ".join(" ".join(p.extract_text() for p in PdfReader(path).pages).split())
    rows = data["control_results"]
    assert rows == sarif["properties"]["controlResults"] and len(rows) == len(CASES)
    assert {r["state"] for r in rows} == {"matched", "incomplete", "mismatch"}
    assert len(data["control_summary"]) == 10
    assert data["control_summary"] == sarif["properties"]["controlSummary"]
    for summary in data["control_summary"]:
        text = f"{summary['category']} | {summary['listed']} listed"
        assert text in html and text in pdf
    for output in (json.dumps(data), json.dumps(sarif), html, pdf):
        assert "synthetic-never-export" not in output
        for row in rows:
            assert row["rule_id"] in output
            if row["asvs"]:
                assert row["asvs"] in output
    assert all(not r["locations"] for r in sarif["results"])
    labels = {f["owasp_category"].split(":")[0] for f in data["findings"]}
    expected = {f"A{n:02}" for n in range(1, 11)}
    if edition == "2021":
        expected.remove("A10")
        expected.add("Unmapped in OWASP 2021")
    assert labels == expected
    assert all(r["state"] in ("unsupported", "skipped") for r in data["cwe_coverage"])
    assert len(data["cwe_coverage"]) == (249 if edition == "2025" else 0)


@pytest.mark.parametrize(
    "category,listed,policies,scanner_only,manual,reference",
    [
        ("A01", 40, 17, 23, 0, 0),
        ("A02", 16, 6, 9, 0, 1),
        ("A03", 6, 4, 1, 0, 1),
        ("A04", 32, 27, 2, 2, 1),
        ("A05", 37, 36, 1, 0, 0),
        ("A06", 39, 38, 1, 0, 0),
        ("A07", 36, 34, 2, 0, 0),
        ("A08", 14, 11, 1, 2, 0),
        ("A09", 5, 3, 2, 0, 0),
        ("A10", 24, 20, 3, 0, 1),
    ],
)
def test_full_category_and_omitted_observation(
    category, listed, policies, scanner_only, manual, reference
):
    rows = review_plan(category)
    assert len(rows) == listed == policies + scanner_only + manual + reference
    samples = {r["control"]: [CASES[r["control"]][1]] for r in rows if r["control"]}
    result = verify_category("fixture", category, samples)
    assert not result.incomplete and not result.findings
    (summary,) = json.loads(generate_json_report(result))["control_summary"]
    assert summary == dict(
        category=f"{category}:2025",
        listed=listed,
        available=policies,
        selected=policies,
        matched=policies,
        mismatch=0,
        incomplete=0,
        with_failed_rows=0,
        scanner_only=scanner_only,
        manual=manual,
        outside_python=0,
        reference_only=reference,
    )
    omitted, other, *_ = samples
    del samples[omitted]
    samples[other] += [CASES[other][1] | CASES[other][2], {}]
    result = verify_category("fixture", category, samples)
    assert result.incomplete and len(result.findings) == 1
    (item,) = generate_sarif_report(result)["runs"][0]["properties"]["controlSummary"]
    assert item == summary | dict(
        incomplete=2, matched=policies - 2, with_failed_rows=1
    )


def test_wrong_category_never_scores():
    for code in ["A00", "a01", "A01:2021", "A05"]:
        with pytest.raises(ValueError):
            verify_category("fixture", code, {"access_matrix": []})
    with pytest.raises(TypeError):
        verify_category("fixture", None, {})
    with pytest.raises(TypeError):
        verify_category("fixture", "A01", [])
    empty = verify_category("fixture", "A01", {})
    assert empty.incomplete and len(empty.control_results) == 17
    assert not any(item.evaluated for item in empty.control_results)


def test_subset_is_visible():
    result = verify_controls(
        "fixture", {"identity_proofs": [CASES["identity_proofs"][1]]}
    )
    (row,) = json.loads(generate_json_report(result))["control_summary"]
    assert (row["matched"], row["selected"], row["available"]) == (1, 1, 34)


@pytest.mark.parametrize(
    "name,change",
    [
        ("component_support", dict(release_date="20260101")),
        ("file_markers", dict(hex_files=[])),
        (
            "frame_policy",
            dict(enforced_csp="frame-ancestors 'none'; frame-ancestors 'self'"),
        ),
        ("frame_policy", dict(enforced_csp="frame-ancestors\u00a0'none'")),
        ("log_boundaries", dict(physical_record='{"message":"one","message":"two"}')),
        ("log_boundaries", dict(physical_record='{"other": NaN}')),
        ("xpath_binding", dict(template="item['$n']")),
        ("xpath_binding", dict(template="item[$num]")),
        ("service_name", dict(dns_names=["127.0.0.1"])),
    ],
)
def test_ambiguous_formats(name, change):
    result = verify_controls("fixture", {name: [CASES[name][1] | change]})
    assert result.incomplete and not result.findings


def test_log_parse_failure_and_duplicate_directive():
    records = ["not JSON", '{"msg":"other"}', '{"message":"a\\nb"}']
    result = verify_controls(
        "fixture",
        {
            "log_boundaries": [
                dict(message="a\nb", physical_record=r) for r in records
            ],
            "frame_policy": [
                dict(enforced_csp=h)
                for h in (
                    "frame-ancestors 'SELF'",
                    "frame-ancestors *",
                    "frame-ancestors 'self' *",
                )
            ],
        },
    )
    assert not result.incomplete and {
        item.name: item.failed for item in result.control_results
    } == {"frame_policy": (2, 3), "log_boundaries": (1, 2)}


def test_suite_decisions(tmp_path):
    """Exercise the installed CLI contract with independent fixture expectations."""
    from base64 import b64encode
    from hashlib import sha256
    from unittest.mock import patch

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from webvenom import review_message
    from webvenom.review import main

    release = tmp_path / "release.bin"
    release.write_bytes(b"local fixture")
    inputs = tmp_path / "observations.json"
    keys = tmp_path / "trust.json"
    records = tmp_path / "reviews.json"
    data = {name: [good] for name, (_, good, _) in CASES.items()}
    inputs.write_text(json.dumps(data), encoding="utf-8")
    reviews, public = {}, {}
    for cwe in ("CWE-331", "CWE-342", "CWE-506", "CWE-509"):
        key = Ed25519PrivateKey.generate()
        public[cwe] = b64encode(key.public_key().public_bytes_raw()).decode("ascii")
        evidence = f"independent fixture {cwe}".encode()
        fields = dict(decision="approved", issued_at=50, expires_at=60)
        msg = review_message(cwe=cwe, release_sha256=sha256(release.read_bytes()).hexdigest(),
                             evidence_sha256=sha256(evidence).hexdigest(), **fields)
        reviews[cwe] = dict(**fields, evidence=b64encode(evidence).decode("ascii"),
                            signature=b64encode(key.sign(msg)).decode("ascii"))
    keys.write_text(json.dumps(public), encoding="utf-8")
    records.write_text(json.dumps(reviews), encoding="utf-8")
    args = ["--release", str(release), "--observations", str(inputs),
            "--trusted-keys", str(keys), "--reviews", str(records)]
    with patch("webvenom.review.time.time", return_value=50):
        assert main(args) == 0
        data["switch_path"][0] = {"expected_labels": ["a"], "visited_labels": ["a", "b"]}
        inputs.write_text(json.dumps(data), encoding="utf-8")
        assert main(args) == 1
        release.write_bytes(b"replacement")
        assert main(args) == 2
        release.write_bytes(b"local fixture")
        del data["fault_recovery"]
        inputs.write_text(json.dumps(data), encoding="utf-8")
        assert main(args) == 2
