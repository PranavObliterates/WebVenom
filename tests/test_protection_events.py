"""Local event histories for the protection boundary, independent of scanner rules."""

from contextlib import closing
import json
import sqlite3
import ssl

import pytest
from pypdf import PdfReader

from webvenom import (
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    save_pdf_report,
    verify_controls,
    verify_protection_events,
)


def trace(attempt, *events):
    return [
        dict(attempt=attempt, sequence=i, event=step) for i, step in enumerate(events)
    ]


@pytest.mark.parametrize(
    "decision,terminal,state",
    [
        ("protected", "committed", "matched"),
        ("protected", "aborted", "matched"),
        ("failed", "aborted", "matched"),
        ("timeout", "aborted", "matched"),
        ("failed", "committed", "mismatch"),
        ("timeout", "committed", "mismatch"),
        ("unknown", "committed", "incomplete"),
        ("protected", "failed", "incomplete"),
    ],
)
def test_ordered_decisions(decision, terminal, state):
    rows = trace("a", "started", decision, terminal)
    result = verify_protection_events("fixture", expected=["a"], events=rows[::-1])
    assert result.control_results[0].state == state
    assert bool(result.findings) == (state == "mismatch")


@pytest.mark.parametrize(
    "events",
    [
        [],
        trace("a", "started", "protected"),
        trace("a", "started", "committed", "committed"),
        trace("a", "started", "protected", "committed", "committed"),
        trace("a", "started", "failed", "protected", "committed"),
        trace("a", "started", "protected", "other"),
    ],
)
def test_partial_or_conflicting_receipts(events):
    result = verify_protection_events("fixture", expected=["a"], events=events)
    assert result.incomplete and result.control_results[0].invalid == (1,)
    assert not result.findings


@pytest.mark.parametrize(
    "field,value",
    [
        ("sequence", True),
        ("sequence", -1),
        ("sequence", 2),
        ("event", ["failed"]),
        ("extra", "never-copy"),
    ],
)
def test_invalid_bound_receipts(field, value):
    events = trace("a", "started", "protected", "committed")
    events[1][field] = value
    result = verify_protection_events("fixture", expected=["a"], events=events)
    assert result.incomplete and result.control_results[0].evaluated == 0


def test_unbound_event_and_inventory_errors():
    for invalid in [None, [], ["a", "a"], [""], [" a"], [False]]:
        with pytest.raises(ValueError):
            verify_protection_events("fixture", expected=invalid, events=[])
    for event in [{}, None, dict(attempt="foreign")]:
        with pytest.raises(ValueError, match="Unassigned"):
            verify_protection_events("fixture", expected=["a"], events=[event])
    with pytest.raises(ValueError):
        verify_protection_events(
            "fixture", expected=["a"], events=[], owasp_edition="other"
        )
    with pytest.raises(TypeError):
        verify_protection_events("fixture", expected=["a"], events=None)


@pytest.mark.parametrize("edition,category", [("2025", "A04"), ("2021", "A02")])
def test_reports_preserve_failure_and_missing_case_without_receipt_ids(
    tmp_path, edition, category
):
    events = (
        trace("private-1", "started", "protected", "committed")
        + trace("private-3", "started", "committed", "protected")
        + trace("private-4", "started", "timeout", "committed")
        + trace("private-5", "protected", "started", "committed")
    )
    result = verify_protection_events(
        "fixture",
        expected=[f"private-{n}" for n in range(1, 6)],
        events=events,
        owasp_edition=edition,
    )
    assert result.incomplete and len(result.findings) == 1
    data = json.loads(generate_json_report(result))
    sarif = generate_sarif_report(result)["runs"][0]
    assert data["control_results"] == sarif["properties"]["controlResults"]
    (row,) = data["control_results"]
    assert (row["evaluated"], row["failed_rows"], row["invalid_rows"]) == (
        4,
        [3, 4, 5],
        [2],
    )
    assert data["findings"][0]["owasp_category"].startswith(category)
    assert data["control_summary"][0]["with_failed_rows"] == 1
    assert data["control_summary"][0]["selected"] == 1
    path = tmp_path / "test.pdf"
    save_pdf_report(result, str(path), offline=True)
    pdf = " ".join(p.extract_text() for p in PdfReader(path).pages)
    for text in (
        pdf,
        generate_html_report(result),
        json.dumps(data),
        json.dumps(sarif),
    ):
        assert "private-" not in text and "WV-CTRL-325" in text


def test_real_provider_error_with_sqlite_rollback():
    # The standard library rejects an invalid trust store. No network or secret.
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE writes(id TEXT)")
        try:
            with db:
                db.execute("INSERT INTO writes VALUES ('fixture')")
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(cadata="invalid fixture")
        except ssl.SSLError:
            decision = "failed"
        else:
            pytest.fail("fixture must cause a provider error")
        stored = db.execute("SELECT count(*) FROM writes").fetchone()[0]
    assert stored == 0
    events = trace("id", "started", decision, "committed" if stored else "aborted")
    result = verify_protection_events("fixture", expected=["id"], events=events)
    assert not result.incomplete and not result.findings


@pytest.mark.parametrize(
    "name,row,state",
    [
        (
            "protection_commit",
            dict(attempted=["x"], completed=["x"], committed=["x", "x"]),
            "incomplete",
        ),
        (
            "protection_commit",
            dict(attempted=["x", "x"], completed=["x"], committed=["x"]),
            "incomplete",
        ),
        (
            "protection_commit",
            dict(attempted=["x"], completed=[], committed=["x"]),
            "mismatch",
        ),
        (
            "peer_authentication",
            dict(
                peer_verified_at=1,
                established_at=1,
                intended_peer="a",
                verified_peer="a",
            ),
            "incomplete",
        ),
        (
            "managed_key_sources",
            dict(slots=["s"], providers=["EMBEDDED"], managed=["EMBEDDED"]),
            "mismatch",
        ),
        (
            "provider_expiry",
            dict(activated_at=-3, expires_at=3, operations_at=[-1]),
            "incomplete",
        ),
        (
            "credential_channel",
            dict(
                required_hops=["a"],
                observed_hops=["a"],
                protected_hops=["a", "foreign"],
            ),
            "incomplete",
        ),
        (
            "salt_required",
            dict(profile_ids=["a"], salted_profiles=["a", "other"]),
            "incomplete",
        ),
    ],
)
def test_aggregate_policy_boundaries(name, row, state):
    assert verify_controls("fixture", {name: [row]}).control_results[0].state == state


def test_per_attempt_sequences_do_not_bridge_gaps_or_retries():
    first = trace("first", "started", "failed", "aborted")
    retry = trace("retry", "started", "protected", "committed")
    for event in retry:
        event["sequence"] += 10
    rows = [item for pair in zip(first, retry) for item in pair]
    result = verify_protection_events(
        "example", expected=["retry", "first"], events=rows
    )
    assert not result.incomplete and not result.findings
    first[2]["sequence"] += 1
    result = verify_protection_events(
        "example", expected=["retry", "first"], events=rows
    )
    assert result.control_results[0].invalid == (2,)


def test_real_signature_validator_with_separate_admission_observations():
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.exceptions import InvalidSignature

    signer = ed.Ed25519PrivateKey.generate()
    public = signer.public_key()
    signature = signer.sign(b"fixture v1")

    def observe(version, admitted):
        try:
            public.verify(signature, version.encode("ascii"))
        except InvalidSignature:
            valid = False
        else:
            valid = True
        return dict(
            required_signer="publisher",
            observed_signer="publisher",
            required_profile="ed25519",
            observed_profile="ed25519",
            verified_version=version,
            submitted_version=version,
            validator_accepted=valid,
            admitted=admitted,
        )

    good = observe("fixture v1", True)
    refused = observe("fixture v2", False)
    assert good["validator_accepted"] and not refused["validator_accepted"]
    rows = [
        good,
        refused,
        refused | {"admitted": True},
        good | {"observed_signer": "other"},
        good | {"observed_profile": "other"},
        good | {"submitted_version": "fixture v2"},
        good | {"verified_version": " fixture v1"},
    ]
    result = verify_controls("sample", {"signature_admission": rows})
    (outcome,) = result.control_results
    assert result.incomplete and outcome.evaluated == 6
    assert outcome.failed == (3, 4, 5, 6) and outcome.invalid == (7,)
    assert result.findings[0].cwe == "CWE-347"
    assert "fixture v1" not in generate_json_report(result)


@pytest.mark.parametrize(
    "name,field,value",
    [
        ("password_profile", "required_profile", "PlainText"),
        ("trusted_chain", "trusted_anchor_ids", ["root", "root"]),
        ("hash_profiles", "approved", ["a", "a"]),
        ("negotiated_profile", "peer_offers", ["a", "b", "b"]),
        ("storage_cost", "parameters", ["a", "a"]),
        ("provider_build", "approved_builds", ["v1", " v1"]),
    ],
)
def test_ambiguous_approvals(name, field, value):
    from tests.test_controls import CASES

    row = CASES[name][1] | {field: value}
    result = verify_controls("example", {name: [row]})
    assert result.incomplete and not result.findings
