"""Offline control fixtures with ephemeral runner and specialist signing keys."""

from hashlib import sha256
import json
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pypdf import PdfReader

from tests.test_controls import CASES
from tests.test_offline_suite import RELEASE, SPECIALIST, encode, signed_review
from webvenom import control_catalog, observation_message, verify_suite
from webvenom.review import main


@pytest.fixture
def bundle():
    runner = Ed25519PrivateKey.generate()
    specialists = {cwe: Ed25519PrivateKey.generate() for cwe in SPECIALIST}
    samples = {k: [good.copy()] for k, (_, good, _) in CASES.items()}
    samples["switch_path"] = [
        dict(expected_labels=["private-ß"], visited_labels=["private-ß"])
    ]
    times = dict(issued_at=11, expires_at=23)
    message = observation_message(release=RELEASE, observations=samples, **times)
    return dict(
        observations=samples,
        release=RELEASE,
        as_of=11,
        trusted_keys={
            k: v.public_key().public_bytes_raw() for k, v in specialists.items()
        },
        reviews={k: signed_review(v, k) for k, v in specialists.items()},
        observation_receipt=dict(**times, signature=runner.sign(message)),
        observation_key=runner.public_key().public_bytes_raw(),
        require_signed_observations=True,
    )


def test_wire_format_and_order(bundle):
    def canonical(obj):
        return json.dumps(
            obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode()

    catalog = sha256(canonical(control_catalog())).hexdigest()
    inputs = bundle["observations"]
    expected = canonical(
        [
            "webvenom:observations:v1",
            sha256(RELEASE).hexdigest(),
            catalog,
            sha256(canonical(inputs)).hexdigest(),
            11,
            23,
        ]
    )
    assert (
        observation_message(
            release=RELEASE, observations=inputs, issued_at=11, expires_at=23
        )
        == expected
    )
    bundle["observations"] = dict(reversed(inputs.items()))
    result = verify_suite("offline", **bundle)
    assert result.observation_signature == "verified"
    assert not result.incomplete and not result.findings
    assert len(result.control_results) == 196
    with patch("webvenom.attestation.control_catalog", return_value=[]):
        assert verify_suite("offline", **bundle).observation_signature == "invalid"


def test_signed_inventory_cannot_be_replaced_by_other_passing_cases(bundle):
    bundle["observations"]["switch_path"] = [
        dict(expected_labels=["other"], visited_labels=["other"])
    ]
    result = verify_suite("offline", **bundle)
    assert (
        not result.findings
        and result.incomplete
        and result.observation_signature == "invalid"
    )
    assert all(r.state == "matched" for r in result.control_results)
    assert set(dict(result.specialist_reviews).values()) == {"approved"}
    bundle["observations"]["switch_path"][0]["visited_labels"] = ["different"]
    result = verify_suite("offline", **bundle)
    assert result.incomplete and len(result.findings) == 1


def test_receipt_and_trust_boundaries(bundle):
    receipt = bundle["observation_receipt"]
    for changes, status in [
        (dict(as_of=10), "out-of-window"),
        (dict(as_of=23), "out-of-window"),
        (dict(release=b"replacement"), "invalid"),
        (dict(observation_key=b"short"), "invalid"),
        (dict(observation_key=bundle["trusted_keys"]["CWE-331"]), "invalid"),
        (dict(observation_key=None, require_signed_observations=False), "untrusted"),
        (dict(observation_receipt=None, require_signed_observations=False), "missing"),
        (dict(observation_receipt=None, observation_key=None), "missing"),
        *[
            (dict(observation_receipt=receipt | change), "invalid")
            for change in (
                {"extra": 1},
                {"issued_at": True},
                {"expires_at": 25},
                {"expires_at": 8},
                {"signature": b"x"},
            )
        ],
    ]:
        result = verify_suite("offline", **(bundle | changes))
        assert result.incomplete and result.observation_signature == status
    legacy = bundle | dict(
        observation_receipt=None,
        observation_key=None,
        require_signed_observations=False,
    )
    result = verify_suite("offline", **legacy)
    assert not result.incomplete and result.observation_signature == "unsigned"


def test_unambiguous_data(bundle):
    for change in [
        dict(observations=[]),
        dict(observations={1: []}),
        dict(observations={"x": ()}),
        dict(observations={"x": float("nan")}),
        dict(require_signed_observations=1),
    ]:
        with pytest.raises(ValueError):
            verify_suite("offline", **(bundle | change))
    with pytest.raises(ValueError):
        observation_message(release=b"", observations={}, issued_at=1, expires_at=2)
    common = dict(issued_at=1, expires_at=2, release=RELEASE)
    assert observation_message(
        observations={"items": [1, 2]}, **common
    ) != observation_message(observations={"items": [2, 1]}, **common)


def test_cli_all_reports_and_no_downgrade(tmp_path, bundle, capsys):
    def store(name, data):
        path = tmp_path / name
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        return str(path)

    signed = bundle["observation_receipt"]
    reviews = {
        k: r | dict(evidence=encode(r["evidence"]), signature=encode(r["signature"]))
        for k, r in bundle["reviews"].items()
    }
    args = [
        "--release",
        store("blob", RELEASE),
        "--observations",
        store("cases", bundle["observations"]),
        "--reviews",
        store("reviews", reviews),
        "--trusted-keys",
        store("keys", {k: encode(v) for k, v in bundle["trusted_keys"].items()}),
        "--require-signed-observations",
    ]
    runner = [
        "--observation-key",
        store("runner.pub", bundle["observation_key"]),
        "--observation-receipt",
        store("receipt", signed | {"signature": encode(signed["signature"])}),
    ]
    paths = {
        fmt: tmp_path / ("review." + fmt) for fmt in ["json", "sarif", "html", "pdf"]
    }
    outputs = [v for fmt, path in paths.items() for v in ["--" + fmt, str(path)]]
    with patch("webvenom.review.time.time", return_value=12):
        assert main(args) == 2
        assert main(args + runner + outputs) == 0
        assert main(args + runner + outputs) == 2
        store(
            "cases",
            bundle["observations"]
            | {"switch_path": [dict(expected_labels=["two"], visited_labels=["two"])]},
        )
        assert main(args + runner) == 2
        store("receipt", b'{"signature":"bad","signature":"bad"}')
        assert main(args + runner) == 2
    pdf = " ".join(
        " ".join(p.extract_text() for p in PdfReader(paths["pdf"]).pages).split()
    )
    html = paths["html"].read_text("utf8")
    data = paths["json"].read_text("utf8")
    sarif = paths["sarif"].read_text("utf8")
    assert json.loads(data)["observation_signature"] == "verified"
    assert (
        json.loads(sarif)["runs"][0]["properties"]["observationSignature"] == "verified"
    )
    console = capsys.readouterr().out
    for text in (console, pdf, html):
        assert "Observation signature: verified" in text
    for text in (console, pdf, html, data, sarif):
        assert "private-" not in text and encode(signed["signature"]) not in text


def test_catalog_and_required_cli_arguments(capsys):
    assert main(["--catalog"]) == 0
    catalog = json.loads(capsys.readouterr().out)
    assert len(catalog["plan"]) == 249 and catalog["controls"] == control_catalog()
    for flags in [[], ["--catalog", "--require-signed-observations"]]:
        with pytest.raises(SystemExit) as exc:
            main(flags)
        assert exc.value.code == 2


@pytest.mark.parametrize(
    "flag,raw",
    [
        ("--reviews", '{"CWE-331": []}'),
        ("--reviews", '{"CWE-331": {}}'),
        ("--review-documents", '{"CWE-331": "private-document"}'),
        ("--observation-receipt", '{"issued_at":NaN}'),
        ("--observation-receipt", "{}"),
        ("--observation-receipt", "[]"),
        ("--observation-receipt", '{"signature":":::private-invalid:::"}'),
    ],
)
def test_bad_cli_input_cannot_succeed_or_echo_private_data(tmp_path, capsys, flag, raw):
    source = tmp_path / "observations"
    source.write_text("{}")
    extra = tmp_path / "extra"
    extra.write_text(raw)
    args = ["--release", str(source), "--observations", str(source), flag, str(extra)]
    assert main(args) == 2
    out = capsys.readouterr()
    assert "private-" not in out.err + out.out


def test_missing_signing_backend_blocks_publication(tmp_path, capsys):
    source = tmp_path / "input"
    source.write_text("{}")
    target = tmp_path / "report"
    with patch("webvenom.review.verify_suite", side_effect=ImportError):
        assert (
            main(
                [
                    "--release",
                    str(source),
                    "--observations",
                    str(source),
                    "--json",
                    str(target),
                ]
            )
            == 2
        )
    assert not target.exists()
    assert "signing extra" in capsys.readouterr().err


@pytest.mark.parametrize(
    "decision,expected", [("approved", "runner-key-reused"), ("rejected", "rejected")]
)
def test_runner_cannot_approve_its_own_review(bundle, decision, expected, tmp_path):
    from webvenom import (
        generate_json_report,
        generate_html_report,
        generate_sarif_report,
        save_pdf_report,
    )

    runner = Ed25519PrivateKey.generate()
    bundle["observation_key"] = runner.public_key().public_bytes_raw()
    receipt = bundle["observation_receipt"]
    receipt["signature"] = runner.sign(
        observation_message(
            release=bundle["release"],
            observations=bundle["observations"],
            issued_at=receipt["issued_at"],
            expires_at=receipt["expires_at"],
        )
    )
    cwe = "CWE-506"
    bundle["trusted_keys"][cwe] = bundle["observation_key"]
    bundle["reviews"][cwe] = signed_review(runner, cwe, decision)
    result = verify_suite("local", **bundle)
    assert result.observation_signature == "verified"
    assert dict(result.specialist_reviews)[cwe] == expected
    assert result.incomplete and not result.findings
    assert sum(state == "approved" for _, state in result.specialist_reviews) == 3
    assert (
        json.loads(generate_json_report(result))["specialist_reviews"][cwe] == expected
    )
    assert (
        generate_sarif_report(result)["runs"][0]["properties"]["specialistReviews"][cwe]
        == expected
    )
    assert expected in generate_html_report(result)
    path = tmp_path / "report.pdf"
    save_pdf_report(result, str(path), offline=True)
    assert expected in " ".join(page.extract_text() for page in PdfReader(path).pages)
