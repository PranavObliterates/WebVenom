"""The evidence gate needs a matching origin, rule, test and successful outcome."""

import json
from types import SimpleNamespace

import pytest

from scripts.candidate_evidence import Evidence, contracts
from security_scanner.models.finding import Finding, Severity, VulnerabilityType


@pytest.mark.parametrize(
    "change",
    [
        "none",
        "missing",
        "failed",
        "skipped",
        "teardown",
        "wrong rule",
        "wrong origin",
        "wrong test",
    ],
)
def test_selection_and_exit_status(tmp_path, change):
    target = tmp_path / "observed.json"
    test = "tests/test_sample.py::test_case"
    expected = {"CWE-20": dict(test=test, rule="fixed", origin=__name__)}
    observer = Evidence(target, expected)
    item = SimpleNamespace(
        nodeid=test + ("_other" if change == "wrong test" else "") + "[private value]"
    )
    session = SimpleNamespace(exitstatus=0)
    if change == "wrong origin":
        expected["CWE-20"]["origin"] = "another_module"
    hook = observer.pytest_runtest_call(item)
    original = Finding.__init__
    next(hook)
    if change != "missing":
        Finding(
            VulnerabilityType.INPUT_VALIDATION,
            Severity.LOW,
            "",
            "",
            0,
            "",
            "",
            "",
            cwe="CWE-20",
            rule_id="other" if change == "wrong rule" else "fixed",
        )
    with pytest.raises(StopIteration):
        next(hook)
    assert Finding.__init__ is original
    for stage in ("call", "teardown"):
        failure = change == ("failed" if stage == "call" else "teardown")
        skipped = stage == "call" and change == "skipped"
        observer.pytest_runtest_logreport(
            SimpleNamespace(
                nodeid=item.nodeid,
                when=stage,
                passed=not failure and not skipped,
                failed=failure,
                skipped=skipped,
            )
        )
    observer.pytest_sessionfinish(session, 0)
    raw = target.read_text("utf-8")
    assert "private value" not in raw
    result = json.loads(raw)
    assert result["complete"] == (change == "none") == (session.exitstatus == 0)
    assert result["missing"] == ([] if change == "none" else ["CWE-20"])


def test_registered_candidates():
    rows = contracts()
    assert len(rows) == 54
    for row in rows.values():
        assert row["test"].startswith("tests/test_") and "[" not in row["test"]
        assert row["origin"].startswith(
            (
                "security_scanner.analyzers.",
                "security_scanner.dynamic.",
                "security_scanner.core.",
            )
        )
        assert row["rule"]
