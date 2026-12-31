"""Release review integrity and complete catalogue reconciliation."""

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.reconcile_catalog import reconcile
from webvenom import observation_message, review_message, verify_suite
from webvenom.receipts import java_throws_row, php_includes_row
from webvenom.review import main


def test_reconciliation():
    rows = reconcile()
    assert len(rows) == 249
    assert sum("policy_trials" in row for row in rows) == 196
    assert sum(bool(row["scanner_sources"]) for row in rows) == 54
    assert sum(row["scope"] == "partial" for row in rows) == 241


@pytest.mark.parametrize(
    "decision,state", [("approved", "invalid"), ("rejected", "rejected")]
)
def test_blank_supporting_record(decision, state):
    release, evidence = b"release", b" \n\t"
    key = Ed25519PrivateKey.generate()
    terms = dict(issued_at=1, expires_at=5, decision=decision)
    message = review_message(
        cwe="CWE-506",
        release_sha256=hashlib.sha256(release).hexdigest(),
        evidence_sha256=hashlib.sha256(evidence).hexdigest(),
        **terms,
    )
    record = dict(evidence=evidence, signature=key.sign(message), **terms)
    result = verify_suite(
        "case",
        {},
        release=release,
        as_of=2,
        reviews={"CWE-506": record},
        trusted_keys={"CWE-506": key.public_key().public_bytes_raw()},
    )
    assert dict(result.specialist_reviews)["CWE-506"] == state
    assert result.incomplete


@pytest.mark.parametrize("container", [{}, []])
def test_cyclic_receipts_are_rejected_consistently(container):
    if isinstance(container, list):
        container.append(container)
    else:
        container["self"] = container
    observations = {"object_access": container}
    with pytest.raises(ValueError, match="finite JSON"):
        observation_message(
            release=b"fixture", observations=observations, issued_at=0, expires_at=1
        )
    with pytest.raises(ValueError, match="finite JSON"):
        verify_suite(
            "test",
            observations,
            release=b"fixture",
            as_of=0,
            require_signed_observations=True,
        )


def test_non_utf8_inventory_cannot_be_summarized_as_complete():
    with pytest.raises(ValueError):
        java_throws_row(["\ud800"], [{"method": "\ud800", "throws": []}])
    with pytest.raises(ValueError):
        php_includes_row(["sample"], r'["\udfff"]')


@pytest.mark.parametrize("problem", ["collision", "duplicate", "directory", "render"])
def test_output_preflight(tmp_path, monkeypatch, problem):
    source = tmp_path / "records"
    source.write_text("{}")
    first = tmp_path / "first.json"
    last = tmp_path / "last.pdf"
    if problem == "collision":
        last.write_bytes(b"keep")
    elif problem == "duplicate":
        last = first
    elif problem == "directory":
        last = tmp_path / "missing" / "file"
    else:

        def fail(*args, **kwargs):
            raise OSError("render failed")

        monkeypatch.setattr("webvenom.review.save_pdf_report", fail)
    args = [
        "--release",
        str(source),
        "--observations",
        str(source),
        "--json",
        str(first),
        "--pdf",
        str(last),
    ]
    assert main(args) == 2
    assert not first.exists()
    if problem == "collision":
        assert last.read_bytes() == b"keep"
    else:
        assert not last.exists()
