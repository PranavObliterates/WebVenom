"""Optional pytest observer for the repository's local regression fixtures only."""

import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from scripts.benchmark_v2 import unique_fields
from security_scanner.models.finding import Finding
from security_scanner.models.owasp2025_cwes import CWE_MODES

CONTRACTS = Path(__file__).resolve().parents[1] / "tests/candidate_contracts.json"


def contracts():
    data = json.loads(CONTRACTS.read_text("utf-8"), object_pairs_hook=unique_fields)
    if data.keys() != {f"CWE-{number}" for number in CWE_MODES}:
        raise ValueError("Expected one test contract per scanner candidate")
    return data


def pytest_addoption(parser):
    parser.addoption(
        "--candidate-evidence", help="Require registered emission tests and write JSON"
    )


def pytest_configure(config):
    output = config.getoption("--candidate-evidence")
    if output:
        config.pluginmanager.register(Evidence(Path(output), contracts()))


class Evidence:
    """Credit a construction only in its designated passing test and source module."""

    def __init__(self, output, expected):
        self.output = output
        self.expected = expected
        self.tracked = {spec["test"] for spec in expected.values()}
        self.observed = {}
        self.passed = set()

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item):
        test = item.nodeid.partition("[")[0]
        if test not in self.tracked:
            yield
            return
        init = Finding.__init__
        hits = self.observed[item.nodeid] = set()

        def record(finding, *args, **kwargs):
            init(finding, *args, **kwargs)
            spec = self.expected.get(finding.cwe)
            if (
                spec
                and spec["test"] == test
                and spec["rule"] == (finding.rule_id or finding.vuln_type.value)
                and spec["origin"] == sys._getframe(1).f_globals.get("__name__")
            ):
                hits.add(finding.cwe)

        with patch.object(Finding, "__init__", record):
            yield

    def pytest_runtest_logreport(self, report):
        if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
            self.passed.add(report.nodeid)
        elif report.failed or report.skipped:
            self.passed.discard(report.nodeid)

    def pytest_sessionfinish(self, session, exitstatus):
        # Keep parameter values, locations, application data and snippets private.
        outcomes = {}
        for cwe, spec in self.expected.items():
            count = sum(
                cwe in hits
                for case, hits in self.observed.items()
                if case in self.passed
            )
            outcomes[cwe] = dict(spec, passing_emissions=count)
        missing = [cwe for cwe, row in outcomes.items() if not row["passing_emissions"]]
        data = dict(
            complete=not missing and exitstatus == 0,
            missing=missing,
            candidates=outcomes,
        )
        self.output.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if missing and exitstatus == 0:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
