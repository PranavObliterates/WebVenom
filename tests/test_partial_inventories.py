"""Exercise incomplete but internally consistent observations. No target I/O."""

import json
import pytest
from pypdf import PdfReader

from webvenom import (
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    save_pdf_report,
    verify_controls,
)

# Columns are the names of the declared set, the observed set and its
# positive subset. The final value states the policy for each required ID.
SETS = {
    "alternate_routes": ("routes", "observed_routes", "granted_routes", False),
    "production_debug": ("components", "inspected", "debug_enabled", False),
    "advertised_actions": ("advertised", "exercised", "supported", True),
    "transfer_protection": ("required_ids", "observed_ids", "secure_ids", True),
    "protected_assets": ("sensitive", "inventoried", "encrypted", True),
    "critical_operations": ("critical", "tested_anonymously", "completed", False),
    "blocked_samples": ("weak_ids", "tested_ids", "accepted_ids", False),
    "integrity_channels": ("required", "inventoried", "enforced", True),
    "exception_detection": ("exceptional_ids", "observed_ids", "detected_ids", True),
}


def rows(name):
    expected, observed, subset, positive = SETS[name]
    base = {expected: ["first", "second"], observed: ["first"]}
    if name == "alternate_routes":
        base["allowed"] = False
    return [
        base | {subset: [] if positive else ["first"]},  # failure, incomplete inventory
        base
        | {
            subset: ["first"] if positive else []
        },  # incomplete, no demonstrated failure
        base | {subset: ["second"]},  # inconsistent
        base | {subset: [], observed: ["first", "first"]},  # duplicate
        base
        | {
            subset: ["first", "second"] if positive else [],
            observed: ["second", "first"],
        },
        base | {subset: ["first"], observed: ["first", "second"]},
    ]


@pytest.mark.parametrize("name", SETS)
def test_subset_does_not_erase_a_failure_or_manufacture_a_pass(name):
    result = verify_controls("fixture", {name: rows(name)})
    (decision,) = result.control_results
    assert result.incomplete and decision.state == "incomplete"
    assert decision.evaluated == 3 and decision.failed == (1, 6)
    assert decision.partial_failures == (1,) and decision.invalid == (2, 3, 4)
    (hit,) = result.findings
    assert hit.status == "potential" and hit.source == "CONTROL"


@pytest.mark.parametrize(
    "name,base,violation,conflict",
    [
        (
            "alternate_routes",
            dict(
                routes=["m", "n"],
                observed_routes=["m"],
                granted_routes=["m"],
                allowed=True,
            ),
            dict(granted_routes=[]),
            dict(granted_routes=["n"]),
        ),
        (
            "access_matrix",
            dict(operations=["m", "n"], allowed=["m"], granted=["m"], denied=[]),
            dict(granted=[], denied=["m"]),
            dict(denied=["m"]),
        ),
        (
            "access_matrix",
            dict(operations=["m", "n"], allowed=[], granted=[], denied=["m"]),
            dict(granted=["m"], denied=[]),
            dict(denied=["other"]),
        ),
        (
            "upgrade_path",
            dict(inventory=["m", "n"], attempted=["m"], updated=["m"], replaced=[]),
            dict(updated=[]),
            dict(replaced=["m"]),
        ),
        (
            "component_sources",
            dict(
                inventory=["m", "n"],
                observed_components=["m"],
                approved_sources=["one", "two"],
                observed_sources=["one"],
            ),
            dict(observed_sources=["two"]),
            dict(observed_sources=["one", "two"]),
        ),
    ],
)
def test_scoped_decision(name, base, violation, conflict):
    result = verify_controls(
        "sample", {name: [base, base | violation, base | conflict]}
    )
    (item,) = result.control_results
    assert item.evaluated == 1 and item.partial_failures == item.failed == (2,)
    assert item.invalid == (1, 3) and result.incomplete and len(result.findings) == 1


def test_extras_and_unrelated_results_do_not_change_the_declared_policy():
    for name in SETS:
        _, observed, subset, positive = SETS[name]
        # Observing an additional item can be normal for an open inventory.
        # Enumerated tests instead require the exact declared scope.
        row = rows(name)[4]
        row[observed].append("extra")
        if not positive:
            row[subset].append("extra")
        result = verify_controls("scope", {name: [row]})
        assert result.incomplete == (
            name in ("alternate_routes", "production_debug", "advertised_actions")
        )
        assert not result.findings


def test_partial_summaries_and_privacy(tmp_path):
    result = verify_controls("offline", {key: rows(key)[:1] for key in SETS})
    data = json.loads(generate_json_report(result))
    sarif = generate_sarif_report(result)["runs"][0]
    assert data["control_results"] == sarif["properties"]["controlResults"]
    assert data["control_summary"] == sarif["properties"]["controlSummary"]
    assert len(data["control_summary"]) == 8
    for category in data["control_summary"]:
        assert (
            category["incomplete"]
            == category["with_failed_rows"]
            == category["selected"]
        )
        assert category["matched"] == category["mismatch"] == 0
    for record in data["control_results"]:
        assert record["partial_failure_rows"] == record["failed_rows"] == [1]
    path = tmp_path / "fixture.pdf"
    save_pdf_report(result, str(path), offline=True)
    pdf = " ".join(page.extract_text() for page in PdfReader(path).pages)
    for report in (generate_html_report(result), pdf):
        assert report.count("Failed rows with incomplete inventories: 1") == len(SETS)
