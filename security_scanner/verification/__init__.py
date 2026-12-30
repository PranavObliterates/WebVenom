"""Offline verification against policy and observations supplied by the Python caller."""

from collections.abc import Iterable, Mapping
from typing import get_args, get_origin

from ..models.finding import Finding, Severity, VulnerabilityType as VT
from ..models.owasp import EDITIONS
from ..models.owasp2025_cwes import CWE_CATEGORY
from ..models.scan_result import ScanResult, ControlOutcome
from .checks import CHECKS

_BY_NAME = {check.key: check for check in CHECKS}
_DEFAULTS = {
    1: VT.BROKEN_ACCESS_CONTROL,
    5: VT.INPUT_VALIDATION,
    6: VT.INSECURE_DESIGN,
    7: VT.AUTHENTICATION_FAILURE,
}
_FAMILIES = {79: VT.XSS, 83: VT.XSS, 89: VT.SQL_INJECTION, 88: VT.COMMAND_INJECTION}


def control_catalog() -> list[dict]:
    """Return fresh descriptions with required field names and exact Python types."""
    return [
        {
            "name": c.key,
            "rule_id": c.rule_id,
            "cwe": f"CWE-{c.cwe}",
            "category": f"A{CWE_CATEGORY[f'CWE-{c.cwe}']:02}:2025",
            "asvs": c.reference,
            "guidance": c.guidance,
            "fields": {
                name: str(kind) if get_origin(kind) else kind.__name__
                for name, kind in c.fields.items()
            },
        }
        for c in CHECKS
    ]


def _valid(value, kind):
    if get_origin(kind) is list:
        return type(value) is list and all(
            _valid(item, get_args(kind)[0]) for item in value
        )
    return type(value) is kind and (kind is not str or bool(value.strip()))


def _evaluate(check, samples):
    """Never turn missing data into a success or count duplicate rows twice."""
    bad, missing, seen = [], [], set()
    fields = check.fields
    if type(samples) is not list or not samples:
        return ControlOutcome(check.key, 0, (), ())

    for index, row in enumerate(samples, 1):
        if type(row) is not dict or row.keys() != fields.keys():
            missing.append(index)
            continue
        # Strip rendering-specific behavior (e.g. Django SafeString and Markup)
        # before comparisons. Do not coerce other input types to strings.
        row = {k: str.__str__(v) if isinstance(v, str) else v for k, v in row.items()}
        if not all(_valid(row[k], t) for k, t in fields.items()):
            missing.append(index)
            continue
        key = tuple(tuple(row[k]) if type(row[k]) is list else row[k] for k in fields)
        if key in seen:
            missing.append(index)
            continue
        seen.add(key)
        try:
            if not check.predicate(**row):
                bad.append(index)
        except ValueError:
            missing.append(index)
    return ControlOutcome(
        check.key, len(samples) - len(missing), tuple(bad), tuple(missing)
    )


def verify_controls(
    app_name: str,
    observations: Mapping[str, list[dict]],
    *,
    required: Iterable[str] = (),
    owasp_edition: str = "2025",
) -> ScanResult:
    """Compare synthetic observations with their declared policy. No target or I/O.

    Use control_catalog() for the schema. Give each check a list of distinct cases.
    Missing required checks, malformed or repeated cases yield incomplete results.
    Unknown names raise ValueError. A mismatch adds one potential finding per check.
    """
    if owasp_edition not in EDITIONS:
        raise ValueError("Unsupported OWASP edition")
    if not isinstance(observations, Mapping) or isinstance(required, str):
        raise TypeError("Expected a mapping and an iterable of required check names")
    selected = set(required).union(observations)
    if not selected or selected.difference(_BY_NAME):
        raise ValueError(
            "Select at least one check and use only names in control_catalog()"
        )

    outcomes = tuple(
        _evaluate(c, observations.get(c.key)) for c in CHECKS if c.key in selected
    )
    result = ScanResult(
        app_name,
        scan_modes=["control-tests"],
        owasp_edition=owasp_edition,
        control_results=outcomes,
    )
    for item in outcomes:
        check = _BY_NAME[item.name]
        cwe = f"CWE-{check.cwe}"
        if item.state == "incomplete":
            result.incomplete = True
            result.warnings.append(
                f"{check.rule_id} has missing, invalid or duplicate evidence"
            )
        if item.failed:
            family = _FAMILIES.get(check.cwe, _DEFAULTS[CWE_CATEGORY[cwe]])
            result.findings.append(
                Finding(
                    family,
                    Severity.MEDIUM,
                    "",
                    "",
                    0,
                    "",
                    f"{len(item.failed)} of {item.evaluated} evaluated cases differed from the supplied policy. "
                    "Review the fixture and the application decision.",
                    check.guidance,
                    source="CONTROL",
                    status="potential",
                    confidence="MEDIUM",
                    rule_id=check.rule_id,
                    subtype=check.key.replace("_", "-"),
                    cwe=cwe,
                    reference="https://asvs.owasp.org/"
                    if check.asvs
                    else f"https://cwe.mitre.org/data/definitions/{check.cwe}.html",
                )
            )
    return result
