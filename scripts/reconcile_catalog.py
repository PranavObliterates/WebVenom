"""Developer audit of the shipped 2025 catalogue, test cases and report exports.

Requires the development dependencies. No application is loaded or scanned.
Literal references help reviewers navigate source. They confer no test credit.
"""

import ast
import json
from pathlib import Path

from security_scanner.models.owasp2025_cwes import CWE_GROUPS
from scripts.candidate_evidence import contracts
from tests.test_controls import CASES
from webvenom import (
    control_catalog,
    generate_json_report,
    generate_sarif_report,
    review_plan,
    verify_controls,
)

ROOT = Path(__file__).resolve().parents[1]


def references(directory):
    index = {}
    for path in sorted((ROOT / directory).rglob("*.py")):
        if directory == "security_scanner" and path.parent.name in {
            "models",
            "verification",
            "reporting",
        }:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        ids = {
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and type(node.value) is str
            and node.value.startswith("CWE-")
        }
        for cwe in ids:
            index.setdefault(cwe, []).append(path.relative_to(ROOT).as_posix())
    return index


def check(condition, subject):
    if not condition:
        raise ValueError("Catalogue discrepancy for " + subject)


def reconcile():
    tasks = review_plan()
    registered = contracts()
    policies = control_catalog()
    checks = {c["name"]: c for c in policies}
    check(len(policies) == len(checks) and checks.keys() == CASES.keys(), "policy set")
    check(len({c["rule_id"] for c in policies}) == len(checks), "rule IDs")
    source, tests = references("security_scanner"), references("tests")
    expected = {
        f"CWE-{n}": f"A{group:02}:2025"
        for group, ids in CWE_GROUPS.items()
        for n in ids
    }
    index = {r["cwe"]: r for r in tasks}
    check(len(index) == len(tasks) and index.keys() == expected.keys(), "review tasks")
    check(
        {r["control"] for r in tasks if r["control"]} == checks.keys(), "policy links"
    )
    for cwe, task in index.items():
        check(
            task["category"].startswith(expected[cwe]) and task["review"].strip(), cwe
        )
        task["scanner_sources"] = source.get(cwe, [])
        task["literal_test_references"] = tests.get(cwe, [])
        check(not task["scanner_modes"] or task["scanner_sources"], cwe)
        if task["scanner_modes"]:
            contract = registered[cwe]
            origin = contract["origin"].replace(".", "/") + ".py"
            check(origin in task["scanner_sources"], cwe)
            task["emission_contract"] = contract
        name = task["control"]
        if name:
            policy = checks[name]
            check(
                cwe == policy["cwe"] == f"CWE-{CASES[name][0]}"
                and policy["category"] == expected[cwe]
                and policy["asvs"] == task["asvs"],
                cwe,
            )
            task["policy_rule"] = policy["rule_id"]
            task["policy_trials"] = {}
        check((task["scope"] == "partial") == bool(name or task["scanner_modes"]), cwe)
        check((task["scope"] == "manual") == bool(task["document_roles"]), cwe)
        check((task["scope"] == "reference-only") == bool(task["related_cwes"]), cwe)

    for trial, expected_state, count, failed, invalid in (
        ("match", "matched", 1, [], []),
        ("difference", "mismatch", 1, [1], []),
        ("omitted", "incomplete", 0, [], []),
        ("mixed", "incomplete", 2, [2], [3]),
    ):
        observations = {}
        for name, (_, good, change) in CASES.items():
            bad = good | change
            if trial != "omitted":
                observations[name] = {
                    "match": [good],
                    "difference": [bad],
                    "mixed": [good, bad, {}],
                }[trial]
        result = verify_controls("catalogue", observations, required=checks)
        report = json.loads(generate_json_report(result))
        sarif = generate_sarif_report(result)["runs"][0]["properties"]
        check(
            report["incomplete"]
            == sarif["incomplete"]
            == (expected_state == "incomplete"),
            trial,
        )
        check(
            report["cwe_coverage"] == sarif["cweCoverage"]
            and report["control_results"] == sarif["controlResults"],
            trial,
        )
        evidence = {r["name"]: r for r in report["control_results"]}
        check(
            evidence.keys() == checks.keys()
            and len(evidence) == len(report["control_results"]),
            trial,
        )
        coverage = {r["cwe"]: r for r in report["cwe_coverage"]}
        check(
            coverage.keys() == index.keys()
            and len(coverage) == len(report["cwe_coverage"]),
            trial,
        )
        for cwe, task in index.items():
            row = coverage[cwe]
            check(
                all(
                    row[k] == task[k]
                    for k in ("category", "scope", "control", "companion_evidence")
                ),
                cwe,
            )
            check(
                row["candidate_modes"] == task["scanner_modes"]
                and row["state"]
                == ("skipped" if task["scanner_modes"] else "unsupported"),
                cwe,
            )
            name = task["control"]
            check(row["findings"] == int(bool(name and failed)), cwe)
            if not name:
                check(row["control_state"] == "not-run", cwe)
                continue
            entry = evidence[name]
            check(
                entry["cwe"] == cwe
                and entry["rule_id"] == task["policy_rule"]
                and row["control_state"] == entry["state"] == expected_state
                and entry["evaluated"] == count
                and entry["failed_rows"] == failed
                and entry["invalid_rows"] == invalid,
                f"{cwe} {trial}",
            )
            task["policy_trials"][trial] = entry["state"]
    return tasks


if __name__ == "__main__":
    print(json.dumps(reconcile(), indent=2, sort_keys=True))
