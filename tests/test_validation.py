import pytest

from scripts import benchmark
from scripts.coverage_gate import check
from security_scanner.core.source_scan import scan_source


def test_arithmetic():
    m = benchmark.metrics(
        ["tp", "tp", "tn", "fp", "fn", "fn", "error", "ambiguous_hit"]
    )
    assert (m["scored"], m["errors"], m["ambiguous_hit"]) == (6, 1, 1)
    assert (m["precision"], m["recall"], m["f1"], m["fpr"]) == (
        2 / 3,
        1 / 2,
        4 / 7,
        1 / 2,
    )
    assert benchmark.metrics(["tn"])["precision"] is None
    assert benchmark.metrics(["tp"])["fpr"] is None
    assert benchmark.metrics(["fn"])["f1"] == 0


def test_classification():
    match = ["SAST", "rule", "CWE-79", 3, "potential"]
    assert benchmark.classify("positive", match, [match, match]) == "tp"
    assert benchmark.classify("negative", match, [match]) == "fp"
    assert benchmark.classify("negative", match, None) == "error"
    assert benchmark.classify("ambiguous", match, []) == "ambiguous_miss"
    for i in range(len(match)):
        wrong = match.copy()
        wrong[i] = "other"
        assert benchmark.classify("positive", match, [wrong]) == "fn"
    with pytest.raises(ValueError):
        benchmark.classify("unknown", match, [])


def test_pins(tmp_path, monkeypatch):
    assert (
        benchmark.frozen("oracle")["units"].keys() == benchmark.frozen("inputs").keys()
    )
    monkeypatch.setattr(benchmark, "ROOT", tmp_path)
    (tmp_path / "inputs.json").write_text("{}")
    with pytest.raises(ValueError):
        benchmark.frozen("inputs")


def test_missing_worker_invalidates_result(monkeypatch):
    monkeypatch.setattr(
        benchmark.subprocess, "check_output", lambda *a, **k: b'{"rows":{}}'
    )
    report = benchmark.evaluate()
    assert not report["valid"]
    assert report["scores"]["pooled"]["total"]["errors"] == 16
    assert report["scores"]["pooled"]["total"]["scored"] == 0


def test_gate():
    baseline = dict(
        covered_lines=4655,
        num_statements=5616,
        covered_branches=2116,
        num_branches=2872,
    )
    check(baseline)
    for name in ("covered_lines", "covered_branches"):
        with pytest.raises(ValueError):
            check({**baseline, name: baseline[name] - 1})
    with pytest.raises(ValueError):
        check({**baseline, "num_branches": 0, "covered_branches": 0})


def test_discovery_error_preserves_partial_scan(tmp_path, monkeypatch):
    (tmp_path / "sample.py").write_text("value = 1")

    def walk(path, *, followlinks, onerror):
        onerror(PermissionError())
        yield path, [], ["sample.py"]

    monkeypatch.setattr("security_scanner.core.source_scan.os.walk", walk)
    result = scan_source(str(tmp_path))
    assert result.incomplete and result.files_scanned == 1
    assert "Source discovery failed: PermissionError" in result.warnings


def test_bounded_source(tmp_path, monkeypatch):
    file = tmp_path / "sample.py"
    file.write_text("x = 1")
    monkeypatch.setattr("security_scanner.core.source_scan._MAX_SOURCE_BYTES", 4)
    result = scan_source(str(file))
    assert result.incomplete and result.files_scanned == 0
    assert "Source skipped" in result.warnings[0]
