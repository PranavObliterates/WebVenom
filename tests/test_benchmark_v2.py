"""Exercise the scorer, including invalid, non-reproducible and duplicate inputs."""

import json
from collections import Counter

import pytest

from scripts import benchmark_v2 as suite


def test_pinned_inputs_and_first_measurement():
    inputs = suite.frozen("inputs")
    oracle = suite.frozen("oracle")
    first = json.loads((suite.ROOT / "first.json").read_text())
    assert inputs.keys() == oracle["units"].keys() == first["units"].keys()
    assert first["valid"] and first["pins"] == suite.PINS
    assert len({r["digest"] for r in first["units"].values()}) == 30
    for mode in suite.MODES:
        runs = first["runs"][mode]
        assert len(runs) == 2 and runs[0]["rows"] == runs[1]["rows"]
        assert Counter(oracle["units"][key][1] for key in runs[0]["rows"]) == {
            "positive": 6,
            "negative": 6,
            "ambiguous": 3,
        }
        assert first["scores"][mode]["total"]["scored"] == 12


def test_first_result_independent_counts(monkeypatch):
    first = json.loads((suite.ROOT / "first.json").read_text())
    monkeypatch.setattr(suite, "repeat", lambda mode: first["runs"][mode][0])
    replay = suite.evaluate()
    assert replay["scores"] == first["scores"] and replay["units"] == first["units"]
    static = replay["scores"]["SAST"]["total"]
    assert (static["tp"], static["fp"], static["tn"], static["fn"]) == (6, 2, 4, 0)
    assert (static["precision"], static["recall"], static["f1"], static["fpr"]) == (
        6 / 8,
        1,
        12 / 14,
        2 / 6,
    )
    dynamic = replay["scores"]["DAST"]["total"]
    assert (dynamic["tp"], dynamic["fp"], dynamic["tn"], dynamic["fn"]) == (6, 0, 6, 0)
    assert dynamic["fpr"] == 0 and dynamic["f1"] == 1


def test_no_duplicate_credit_or_wrong_metadata():
    hit = ["SAST", "rule", "CWE-1", 6, "potential"]

    def assess(label, rows):
        return suite.classify(label, "SAST", "rule", "CWE-1", "potential", rows)

    assert assess("positive", [hit, hit]) == "tp"
    assert assess("positive", []) == "fn"
    assert assess("ambiguous", []) == "ambiguous_miss"
    assert assess("negative", [hit]) == "fp"
    assert assess("negative", [["SAST", "another", "CWE-1", 6, "potential"]]) == "tn"
    for bad in [
        None,
        {},
        [hit[:-1]],
        [hit, hit[:2] + ["CWE-2", 1, "potential"]],
        [[*hit[:3], True, "potential"]],
    ]:
        assert assess("negative", bad) == "error"
    with pytest.raises(ValueError):
        assess("unknown", [])


def test_failed_or_unstable_worker_suppresses_scores(monkeypatch):
    first = json.loads((suite.ROOT / "first.json").read_text())
    runs = first["runs"]["SAST"]
    runs[1]["rows"]["01"] = []
    assert runs[0]["rows"]["01"]
    it = iter(runs + [dict(rows={}, error="timeout")] * 2)
    monkeypatch.setattr(suite, "repeat", lambda mode: next(it))
    result = suite.evaluate()
    assert not result["valid"] and not result["scores"]
    assert result["units"]["01"]["outcome"] == "error"
    assert result["units"]["23"]["outcome"] == "error"


def test_hash_and_duplicate_refusal(monkeypatch, tmp_path):
    monkeypatch.setattr(suite, "ROOT", tmp_path)
    (tmp_path / "inputs.json").write_text("{}")
    with pytest.raises(ValueError):
        suite.frozen("inputs")
    with pytest.raises(ValueError):
        suite.unique_fields([("01", 0), ("01", 1)])


def test_synthetic_repeats_work():
    # Do not assert benchmark performance or train against holdout outcomes.
    report = suite.evaluate()
    assert report["valid"] and len(report["units"]) == 30
    assert report["scores"]["pooled"]["total"]["scored"] == 24
