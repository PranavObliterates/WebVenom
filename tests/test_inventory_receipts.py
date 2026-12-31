import json
import pytest
from pypdf import PdfReader

from webvenom import (
    verify_controls,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    save_pdf_report,
    handler_scope_row,
    java_throws_row,
    php_includes_row,
)


@pytest.mark.parametrize("edition", ["2025", "2021"])
def test_incomplete_inventories_preserve_mismatches(tmp_path, edition):
    bad = dict(operations=3, unique_key_nonce_pairs=2, complete=False)
    broad = dict(declared_types=["java.lang.Exception"], inventory_complete=False)
    result = verify_controls(
        "fixture",
        {
            "nonce_accounting": [
                bad,
                bad | dict(unique_key_nonce_pairs=3),
                bad | dict(complete=True),
            ],
            "java_throws": [
                broad,
                broad | dict(declared_types=[]),
                broad | dict(inventory_complete=True),
            ],
        },
        owasp_edition=edition,
    )
    assert result.incomplete and {f.cwe for f in result.findings} == {
        "CWE-323",
        "CWE-397",
    }
    data = json.loads(generate_json_report(result))
    rows = data["control_results"]
    assert (
        rows == generate_sarif_report(result)["runs"][0]["properties"]["controlResults"]
    )
    assert len(rows) == 2
    for row in rows:
        assert row["state"] == "incomplete" and row["evaluated"] == 2
        assert row["partial_failure_rows"] == [1]
        assert row["invalid_rows"] == [2] and row["failed_rows"] == [1, 3]
    for summary in data["control_summary"]:
        assert summary["with_failed_rows"] == summary["incomplete"] == 1
    path = tmp_path / "private.pdf"
    save_pdf_report(result, str(path), offline=True)
    pdf = " ".join(" ".join(p.extract_text() for p in PdfReader(path).pages).split())
    for text in [generate_html_report(result), pdf]:
        assert text.count("Failed rows with incomplete inventories: 1") == 2
        assert "java.lang.Exception" not in text


def test_declared_overloads_and_duplicates():
    first = dict(method="C.read()", throws=["java.io.IOException"])
    second = dict(method="C.read(int)", throws=["java.io.IOException"])
    methods = [first["method"], second["method"]]
    row = java_throws_row(methods, [first, second])
    assert row == dict(declared_types=["java.io.IOException"], inventory_complete=True)
    assert java_throws_row(methods, [second, first]) == row
    assert not java_throws_row(methods, [second])["inventory_complete"]
    for missing in [None, [{}], [first, first], [dict(method="other", throws=[])]]:
        with pytest.raises(ValueError):
            java_throws_row(methods, missing)


def test_resolved_python_class_identity():
    alias = Exception
    local = type("Exception", (ValueError,), {"__module__": "fixture"})
    allowed = ["fixture.Exception", "builtins.ValueError"]
    rows = [
        handler_scope_row(cls, allowed)
        for cls in (local, alias, (local, ValueError), BaseException)
    ]
    result = verify_controls("fixture", {"handler_scope": rows})
    assert not result.incomplete and result.control_results[0].failed == (2, 4)
    with pytest.raises(ValueError):
        handler_scope_row(ValueError("private"), allowed)


@pytest.mark.parametrize("captured", [None, "{}", '["a","a"]', '[" a"]', "[true]"])
def test_reject_invalid_file_receipts(captured):
    with pytest.raises(ValueError):
        php_includes_row(["a"], captured)


@pytest.mark.parametrize(
    "name,row",
    [
        (
            "nonce_accounting",
            dict(operations=3, unique_key_nonce_pairs=2, complete=False),
        ),
        (
            "java_throws",
            dict(declared_types=["java.lang.Throwable"], inventory_complete=False),
        ),
    ],
)
def test_partial_mismatch_alone_marks_the_result_incomplete(name, row):
    result = verify_controls("fixture", {name: [row]})
    assert result.incomplete and len(result.findings) == 1
    assert result.control_results[0].state == "incomplete"
    assert result.control_results[0].invalid == ()


@pytest.mark.parametrize(
    "changes",
    [
        {"capacity": True},
        {"capacity": -1},
        {"expected": []},
        {"committed": {}},
        {"checkpoint_reached": 1},
    ],
)
def test_booking_inputs_cannot_be_inferred_from_malformed_evidence(changes):
    from webvenom.assurance import booking_snapshot

    policy = dict(
        capacity=2,
        expected={"request": 1},
        committed=[("request", 1)],
        checkpoint_reached=True,
    )
    with pytest.raises(ValueError):
        booking_snapshot(**(policy | changes))
