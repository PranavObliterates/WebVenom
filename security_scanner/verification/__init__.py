"""Offline verification against policy and observations supplied by the Python caller."""

from collections.abc import Iterable, Mapping
from typing import get_args, get_origin

from ..models.finding import Finding, Severity
from ..models.finding import VulnerabilityType as VT
from ..models.owasp import EDITIONS
from ..models.owasp2025_cwes import CWE_CATEGORY
from ..models.scan_result import ControlOutcome, ScanResult
from .checks import CHECKS
from .receipts import protection_outcome
from .spec import PartialMismatch, valid_text

_BY_NAME = {check.key: check for check in CHECKS}
_DEFAULTS = {
    1: VT.BROKEN_ACCESS_CONTROL,
    2: VT.SECURITY_MISCONFIGURATION,
    3: VT.SUPPLY_CHAIN_FAILURE,
    4: VT.WEAK_CRYPTO,
    5: VT.INPUT_VALIDATION,
    6: VT.INSECURE_DESIGN,
    7: VT.AUTHENTICATION_FAILURE,
    8: VT.DATA_INTEGRITY_FAILURE,
    9: VT.SECURITY_LOGGING_FAILURE,
    10: VT.EXCEPTIONAL_CONDITION,
}
_FAMILIES = {
    77: VT.COMMAND_INJECTION,
    80: VT.XSS,
    86: VT.XSS,
    79: VT.XSS,
    83: VT.XSS,
    89: VT.SQL_INJECTION,
    88: VT.COMMAND_INJECTION,
}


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
    return valid_text(value) if kind is str else type(value) is kind


def _evaluate(check, samples):
    """Never turn missing data into a success or count duplicate rows twice."""
    bad, missing, partial, seen = [], [], [], set()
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
        except PartialMismatch:
            bad.append(index)
            partial.append(index)
        except ValueError:
            missing.append(index)
    return ControlOutcome(
        check.key, len(samples) - len(missing), tuple(bad), tuple(missing),
        partial_failures=tuple(partial),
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
    return _control_result(app_name, owasp_edition, outcomes)


def verify_protection_events(
    app_name: str,
    *,
    expected: list[str],
    events: list[dict],
    stores: list[str] | None = None,
    readbacks: list[dict] | None = None,
    owasp_edition: str = "2025",
) -> ScanResult:
    """Check ordered protection attempts against a predeclared inventory.

    Each attempt needs started, one provider decision and one storage decision.
    Optionally give a store inventory and independent post-decision observations
    of one fresh mutation per attempt, expected on every store after commit and
    on none after abort. Readback fields are attempt, store, sequence, present.
    Positions refer to expected, never the order of the event stream. This is
    an alternative observation for WV-CTRL-325, not another coverage unit.
    """
    if owasp_edition not in EDITIONS:
        raise ValueError("Unsupported OWASP edition")
    outcome = protection_outcome(expected, events, stores=stores, readbacks=readbacks)
    return _control_result(app_name, owasp_edition, (outcome,), event_trace=True)


def _control_result(app_name, owasp_edition, outcomes, *, event_trace=False):
    result = ScanResult(
        app_name,
        scan_modes=["control-tests", "protection-events"]
        if event_trace
        else ["control-tests"],
        owasp_edition=owasp_edition,
        control_results=outcomes,
    )
    for item in outcomes:
        if item.storage:
            result.scan_modes.append("storage-readback")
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
                    check.guidance
                    + (
                        " Reconcile the recorded storage decision with each persisted mutation using a fresh reader."
                        if item.storage and item.storage.disagreed
                        else ""
                    ),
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


def verify_category(
    app_name: str,
    category: str,
    observations: Mapping[str, list[dict]],
    *,
    owasp_edition: str = "2025",
) -> ScanResult:
    """Require every Python policy check for one 2025 category.

    This runs no scanner and cannot validate manual tasks. The edition controls
    finding classification only. Missing controls stay visible as incomplete.
    """
    from .review import review_plan

    if not isinstance(category, str) or not isinstance(observations, Mapping):
        raise TypeError("Expected a category code and an observation mapping")
    required = {row["control"] for row in review_plan(category) if row["control"]}
    if set(observations) - required:
        raise ValueError("Observation outside the selected category")
    return verify_controls(
        app_name, observations, required=required, owasp_edition=owasp_edition
    )
