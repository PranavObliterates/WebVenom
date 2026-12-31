"""Apply the same evidence boundary to every declared offline policy."""

from collections import Counter
import json

import pytest

from tests.test_controls import CASES
from webvenom import (
    control_catalog,
    generate_json_report,
    generate_sarif_report,
    review_plan,
    verify_controls,
)
from webvenom.review import main


def _wrong_type(value):
    # Python normally compares True equal to 1. Evidence must keep them distinct.
    if type(value) is int:
        return bool(value)
    if type(value) is bool:
        return int(value)
    if type(value) is list:
        return [None]
    return value.encode()


def test_every_field_and_mixed_failure_under_both_editions():
    assert set(CASES) == {c["name"] for c in control_catalog()}
    samples = {}
    for name, (_, good, change) in CASES.items():
        rows = [good | change, good]
        for field, value in good.items():
            rows += [
                {k: v for k, v in good.items() if k != field},
                good | {field: None},
                good | {field: _wrong_type(value)},
            ]
        samples[name] = rows
    for edition in ("2021", "2025"):
        result = verify_controls("mixed", samples, owasp_edition=edition)
        assert result.incomplete
        assert len(result.findings) == len(result.control_results) == len(CASES)
        for item in result.control_results:
            assert item.state == "incomplete"
            assert item.invalid == tuple(range(3, len(samples[item.name]) + 1))
            assert item.failed == (1,) and item.evaluated == 2
        data = json.loads(generate_json_report(result))
        properties = generate_sarif_report(result)["runs"][0]["properties"]
        assert properties["controlResults"] == data["control_results"]
        summaries = data["control_summary"]
        assert properties["controlSummary"] == summaries
        assert len(summaries) == 10
        for group in summaries:
            assert (
                group["available"] == group["incomplete"] == group["with_failed_rows"]
            )
            assert group["matched"] == group["mismatch"] == 0


@pytest.mark.parametrize("invalid", ["\ud800", "left\udfffend"])
def test_invalid_unicode_is_not_a_policy_decision(invalid):
    categories = {
        r["control"]: r["category"][:3] for r in review_plan() if r["control"]
    }
    counts = Counter()
    for name, (_, row, _) in CASES.items():
        rows = []
        for key, value in row.items():
            if type(value) is str:
                rows.append(row | {key: invalid})
            elif type(value) is list and value and type(value[0]) is str:
                rows.append(row | {key: [invalid]})
        if rows:
            counts[categories[name]] += len(rows)
            result = verify_controls("synthetic", {name: rows})
            (decision,) = result.control_results
            assert decision.invalid == tuple(range(1, len(rows) + 1)), name
            assert result.incomplete and decision.evaluated == 0 and not result.findings
    assert len(counts) == 10 and sum(counts.values()) == 394


def test_unicode_scalar_values_and_invalid_json_escape(tmp_path):
    key = "object_access"
    _, good, change = CASES[key]
    valid = good | {"object_id": "नीला🌊"}
    bad = good | {"object_id": "\ud800"}
    data = {key: [valid, bad, good | change]}
    release, inputs, report = (
        tmp_path / name for name in ("release", "input", "report")
    )
    release.write_bytes(b"offline")
    inputs.write_text(json.dumps(data), encoding="utf-8")
    assert (
        main(
            [
                "--release",
                str(release),
                "--observations",
                str(inputs),
                "--json",
                str(report),
            ]
        )
        == 2
    )
    output = report.read_text(encoding="utf-8")
    record = next(r for r in json.loads(output)["control_results"] if r["name"] == key)
    assert record["invalid_rows"] == [2] and record["failed_rows"] == [3]
    assert record["evaluated"] == 2 and record["state"] == "incomplete"
    assert "\\ud800" not in output and "नीला" not in output


def test_nested_log_values_and_event_ids_are_utf8():
    from webvenom import verify_protection_events

    record = dict(message="left\nright")
    rows = [
        record | dict(physical_record=json.dumps(record | {"extra": [v]}))
        for v in ("🌊", "\udc00")
    ]
    result = verify_controls("synthetic", {"log_boundaries": rows})
    (item,) = result.control_results
    assert result.incomplete and item.evaluated == 1 and item.invalid == (2,)
    assert not result.findings
    with pytest.raises(ValueError):
        verify_protection_events("fixture", expected=["\ud800"], events=[])
    with pytest.raises(ValueError):
        verify_protection_events(
            "fixture", expected=["a"], events=[], stores=["\ud800"], readbacks=[]
        )
