"""Evidence from independent readers must qualify the reported storage decision."""

import json
import sqlite3
import ssl
from contextlib import closing
from itertools import product

import pytest
from pypdf import PdfReader

from webvenom import (
    generate_ai_security_summary,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    print_report,
    save_pdf_report,
    verify_protection_events,
)


def history(key, decision, effect):
    return [
        dict(attempt=key, sequence=i, event=event)
        for i, event in enumerate(["started", decision, effect])
    ]


def read(key, store, present, sequence=3):
    return dict(attempt=key, store=store, present=present, sequence=sequence)


def verify(observations, *, events=None, stores=None):
    return verify_protection_events(
        "fixture",
        expected=["write"],
        events=history("write", "failed", "aborted") if events is None else events,
        stores=["primary", "mirror"] if stores is None else stores,
        readbacks=observations,
    )


def test_persistent_write_survives_independent_abort(tmp_path):
    # One transaction fails after a separate store has committed. Reopen
    # each database to measure the result, independently of the emitted events.
    paths = {name: tmp_path / (name + ".db") for name in ("primary", "mirror")}
    for path in paths.values():
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE markers (attempt TEXT PRIMARY KEY)")
    with (
        pytest.raises(ssl.SSLError),
        closing(sqlite3.connect(paths["primary"])) as db,
        db,
    ):
        db.execute("INSERT INTO markers VALUES (?)", ("write",))
        with closing(sqlite3.connect(paths["mirror"])) as mirror, mirror:
            mirror.execute("INSERT INTO markers VALUES (?)", ("write",))
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(
            cadata="invalid fixture"
        )
    captured = []
    for store, path in paths.items():
        with closing(sqlite3.connect(path)) as reader:
            row = reader.execute(
                "SELECT 1 FROM markers WHERE attempt=?", ("write",)
            ).fetchone()
            captured.append(read("write", store, row is not None))
    assert [item["present"] for item in captured] == [False, True]
    trace = history("write", "failed", "aborted")
    events_only = verify_protection_events("fixture", expected=["write"], events=trace)
    assert events_only.control_results[0].state == "matched"
    assert "Persisted state was not compared" in generate_html_report(events_only)
    assert (
        "Persisted state was not compared"
        in generate_ai_security_summary(events_only)["executive_summary"]
    )
    result = verify(captured, events=trace)
    (outcome,) = result.control_results
    assert outcome.state == "mismatch" and outcome.failed == (1,)
    assert outcome.storage.disagreed == (1,)
    assert len(result.findings) == 1 and result.findings[0].status == "potential"


@pytest.mark.parametrize(
    "provider,effect,allowed",
    [
        ("protected", "committed", True),
        ("protected", "aborted", True),
        ("failed", "aborted", True),
        ("timeout", "aborted", True),
        ("failed", "committed", False),
        ("timeout", "committed", False),
    ],
)
def test_all_two_store_decisions(provider, effect, allowed):
    for states in product([True, False, None], repeat=2):
        rows = [
            read("write", name, value)
            for name, value in zip(["primary", "mirror"], states)
            if value is not None
        ]
        result = verify(rows, events=history("write", provider, effect))
        (outcome,) = result.control_results
        # A missing observation leaves a gap even if a different decision
        # already establishes a mismatch. One attempt can earn one result.
        contrary = (effect == "aborted" and True in states) or (
            effect == "committed" and False in states
        )
        gap = None in states
        failed = contrary or not allowed
        assert outcome.storage.required == 2 and outcome.storage.usable == len(rows)
        assert result.incomplete == gap
        assert bool(outcome.storage.disagreed) == contrary
        assert bool(outcome.failed) == failed and len(result.findings) == int(failed)
        assert bool(outcome.invalid) == (gap and not failed)
        assert outcome.evaluated + len(outcome.invalid) == 1
        assert not set(outcome.failed) & set(outcome.invalid)


@pytest.mark.parametrize(
    "change",
    [
        {"sequence": True},
        {"sequence": 2},
        {"sequence": -1},
        {"sequence": 2.5},
        {"present": 1},
        {"present": "false"},
        {"present": None},
        {"unapproved": "value"},
    ],
)
def test_inadmissible_readback(change):
    result = verify(
        [read("write", "primary", False), read("write", "mirror", True) | change]
    )
    (item,) = result.control_results
    assert result.incomplete and not result.findings
    assert item.invalid == (1,) and item.storage.usable == 1


def test_invalid_attempt_cannot_be_repaired_by_readbacks():
    result = verify(
        [read("write", "primary", False), read("write", "mirror", True)], events=[]
    )
    (item,) = result.control_results
    assert result.incomplete and not result.findings
    assert (
        item.invalid == (1,)
        and item.storage.incomplete == (1,)
        and item.storage.usable == 0
    )


@pytest.mark.parametrize("second", [True, False])
def test_duplicate_is_not_a_vote(second):
    rows = [
        read("write", "mirror", False),
        read("write", "primary", True),
        read("write", "primary", second),
    ]
    (outcome,) = verify(rows).control_results
    assert verify(rows[::-1]).control_results == (outcome,)
    assert (
        outcome.storage.usable == 1 and outcome.invalid == (1,) and not outcome.failed
    )


@pytest.mark.parametrize(
    "stores,observations",
    [
        (None, []),
        (["db"], None),
        ([], []),
        (["db", "db"], []),
        ([" db"], []),
        (["db"], [{}]),
        (["db"], [read("foreign", "db", False)]),
        (["db"], [read("write", "foreign", False)]),
        (["db"], [read("write", [], True)]),
    ],
)
def test_reject_unknown_inventory_without_echoing_labels(stores, observations):
    with pytest.raises(ValueError) as exc:
        verify_protection_events(
            "fixture",
            expected=["write"],
            events=[],
            stores=stores,
            readbacks=observations,
        )
    assert "foreign" not in str(exc.value)


def test_wrong_collection_type():
    with pytest.raises(TypeError):
        verify({})


def test_sequence_is_relative_to_the_actual_history():
    records = history("write", "protected", "committed")
    for record in records:
        record["sequence"] += 100
    for sequence in [3, 102, 103, 120]:
        result = verify(
            [read("write", "primary", True, sequence)],
            events=records[::-1],
            stores=["primary"],
        )
        assert result.incomplete == (sequence <= 102)
        assert not result.findings


@pytest.mark.parametrize("edition,category", [("2025", "A04"), ("2021", "A02")])
def test_retry_binding_and_private_reports(tmp_path, capsys, edition, category):
    attempts = ["private-attempt", "private-retry", "private-unseen"]
    stores = ["private-store-1", "private-store-2"]
    events = (
        history(attempts[0], "timeout", "aborted")
        + history(attempts[1], "protected", "committed")
        + history(attempts[2], "protected", "committed")
    )
    observations = [
        read(attempts[0], stores[1], True),
        read(attempts[1], stores[1], True),
        read(attempts[1], stores[0], True),
        read(attempts[2], stores[1], True),
    ]
    result = verify_protection_events(
        "fixture",
        expected=attempts,
        events=events[::-1],
        stores=stores,
        readbacks=observations[::-1],
        owasp_edition=edition,
    )
    assert result.incomplete and len(result.findings) == 1
    data = json.loads(generate_json_report(result))
    sarif = generate_sarif_report(result)["runs"][0]
    assert data["control_results"] == sarif["properties"]["controlResults"]
    (row,) = data["control_results"]
    assert (
        row["failed_rows"] == [1]
        and row["invalid_rows"] == [3]
        and row["evaluated"] == 2
    )
    assert row["storage_readback"] == {
        "stores": 2,
        "required": 6,
        "usable": 4,
        "disagreement_rows": [1],
        "incomplete_rows": [1, 3],
    }
    assert data["control_summary"][0]["with_failed_rows"] == 1
    assert data["control_summary"][0]["selected"] == 1
    assert data["findings"][0]["owasp_category"].startswith(category)
    pdf = tmp_path / "observations.pdf"
    save_pdf_report(result, str(pdf), offline=True)
    rendered = " ".join(
        " ".join(p.extract_text() for p in PdfReader(pdf).pages).split()
    )
    html = generate_html_report(result)
    print_report(result)
    console = capsys.readouterr().out
    summary = generate_ai_security_summary(result)
    for report in (html, rendered):
        assert "Storage readback" in report and "4 of 6" in report
    for report in (
        html,
        rendered,
        console,
        json.dumps(data),
        json.dumps(sarif),
        str(summary),
    ):
        assert "private-" not in report
    assert "4 of 6" in summary["executive_summary"]
