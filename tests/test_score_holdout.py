"""Protocol tests using synthesized counters only, no independent performance claim."""

from hashlib import sha256
import json

import pytest

from scripts.score_holdout import main, score, ROOT


def digest(data):
    return sha256(data).hexdigest()


def records(uid="1" * 64):
    labels = {
        "salt": "c" * 64,
        "units": {
            uid: ["SAST", "Django", "positive"],
            "2" * 64: ["DAST", "Flask", "negative"],
            "3" * 64: ["SAST", "FastAPI", "ambiguous"],
        },
    }
    run = {uid: False, "2" * 64: True, "3" * 64: False}
    return json.dumps(labels).encode(), [run, run.copy()]


def fixture(labels, runs):
    doc = {"labels_sha256": digest(labels), "revision": "b" * 64, "runs": runs}
    raw = json.dumps(doc).encode()
    return dict(
        labels=labels,
        observations=raw,
        labels_sha256=digest(labels),
        observations_sha256=digest(raw),
    )


def test_failures_are_scored_and_ambiguity_is_separate(tmp_path, capsys):
    args = fixture(*records())
    keys = []
    for name in ("labels", "observations"):
        path = tmp_path / name
        path.write_bytes(args[name])
        keys.append(str(path))
    assert (
        main(
            keys
            + [
                "--labels-sha256",
                args["labels_sha256"],
                "--observations-sha256",
                args["observations_sha256"],
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report == score(**args)
    assert set(report["scores"]) == {"DAST", "SAST"}
    assert report["scores"]["SAST"]["fn"] == report["scores"]["DAST"]["fp"] == 1
    assert report["scores"]["SAST"]["ambiguous_miss"] == 1


@pytest.mark.parametrize("value", [1, None, {}, True, "private"])
def test_no_credit_for_invalid_or_inconsistent_observations(value):
    labels, runs = records()
    runs[-1]["1" * 64] = value
    result = score(**fixture(labels, runs))
    assert not result["valid"] and result["scores"] == {}
    assert result["outcomes"]["1" * 64] == "error" and "private" not in str(result)


def test_commitments_and_inventory():
    labels, runs = records()
    args = fixture(labels, runs)
    for name in ("labels", "observations"):
        with pytest.raises(ValueError, match="commitment"):
            score(**(args | {name: args[name] + b" "}))
    with pytest.raises(ValueError, match="Duplicate"):
        score(**fixture(b'{"units":{},"units":{}}', runs))
    with pytest.raises(ValueError, match="commitment"):
        other = labels.replace(b"negative", b"positive")
        score(**(args | dict(labels=other, labels_sha256=digest(other))))
    runs[-1].pop("1" * 64)
    with pytest.raises(ValueError, match="every unit"):
        score(**fixture(labels, runs))


@pytest.mark.parametrize("version", range(1, 5))
def test_reject_public_data(version):
    units = json.loads((ROOT / f"v{version}/first.json").read_text())["units"]
    with pytest.raises(ValueError, match="Public"):
        score(**fixture(*records(next(iter(units.values()))["digest"])))


@pytest.mark.parametrize(
    "field,value",
    [
        ("salt", ""),
        ("mode", "other"),
        ("framework", None),
        ("label", "yes"),
        ("unit", "not-a-digest"),
    ],
)
def test_invalid_anonymous_labels(field, value):
    labels, runs = records()
    key = json.loads(labels)
    if field == "salt":
        key[field] = value
    elif field == "unit":
        key["units"][value] = key["units"].pop("1" * 64)
        for run in runs:
            run[value] = run.pop("1" * 64)
    else:
        key["units"]["1" * 64][("mode", "framework", "label").index(field)] = value
    with pytest.raises(ValueError):
        score(**fixture(json.dumps(key).encode(), runs))


def test_cli_rejects_invalid_key_without_printing_record_contents(tmp_path, capsys):
    path = tmp_path / "external"
    private = b"private-record"
    path.write_bytes(private)
    with pytest.raises(SystemExit) as exc:
        main(
            [
                str(path),
                str(path),
                "--labels-sha256",
                digest(private),
                "--observations-sha256",
                digest(private),
            ]
        )
    assert exc.value.code == 2
    assert private.decode() not in capsys.readouterr().err
