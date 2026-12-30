"""Black-box policy checks. Truth comes from the fixture policy, never detector output."""

import json
from collections import Counter

import pytest
from pypdf import PdfReader

from webvenom import (
    ScanResult,
    control_catalog,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    review_plan,
    save_pdf_report,
    verify_controls,
)
from security_scanner.models.owasp import cwe_coverage_summary, coverage_matrix
from security_scanner.models.owasp2025_cwes import CWE_GROUPS
from security_scanner.verification.review import _OUTSIDE, _REVIEW

# One matching row and a change that must be rejected for every check.
CASES = {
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
    "index_range": (129, dict(index=-1, length=3, accepted=False), dict(accepted=True)),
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
    "header_value": (113, dict(value="one\ntwo", accepted=False), dict(accepted=True)),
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
        dict(allowed_types=["text/plain"], measured_type="image/png", accepted=False),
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
        dict(required_proofs=["a", "b"], verified_proofs=["b", "a"], completed=True),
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
    expected = {c for n in (1, 5, 6, 7) for c in CWE_GROUPS[n]}
    assert set(_OUTSIDE).isdisjoint(_REVIEW)
    assert set(_OUTSIDE) | set(_REVIEW) == expected
    assert len(rows) == len(expected) == 152
    assert {r["cwe"] for r in rows} == {f"CWE-{c}" for c in expected}
    assert Counter(r["scope"] for r in rows) == {
        "partial": 61,
        "manual": 87,
        "outside-python": 4,
    }
    assert {r["control"] for r in rows if r["control"]} == CASES.keys()
    for code, size in (("A01", 40), ("A05", 37), ("A06", 39), ("A07", 36)):
        assert len(review_plan(code)) == size
    with pytest.raises(ValueError):
        review_plan("A04")
    catalog = control_catalog()
    assert {r["name"] for r in catalog} == CASES.keys()
    assert len(set(r["rule_id"] for r in catalog)) == len(CASES)
    assert sum(r["asvs"] is not None for r in catalog) == 32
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
    for output in (json.dumps(data), json.dumps(sarif), html, pdf):
        assert "synthetic-never-export" not in output
        for row in rows:
            assert row["rule_id"] in output
            if row["asvs"]:
                assert row["asvs"] in output
    assert all(not r["locations"] for r in sarif["results"])
    assert {f["owasp_category"][:3] for f in data["findings"]} == (
        {"A01", "A05", "A06", "A07"}
        if edition == "2025"
        else {"A01", "A03", "A04", "A07"}
    )
    assert all(r["state"] in ("unsupported", "skipped") for r in data["cwe_coverage"])
    assert len(data["cwe_coverage"]) == (249 if edition == "2025" else 0)
