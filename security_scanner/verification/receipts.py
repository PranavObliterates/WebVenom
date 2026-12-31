"""Check application decisions recorded after a protection provider is called.

Only opaque attempt IDs, event names and per-attempt sequence numbers enter
this adapter. A retried operation must have its own attempt ID.
"""

from ..models.scan_result import ControlOutcome

_PROVIDER = {"protected", "failed", "timeout"}
_EFFECT = {"committed", "aborted"}
_FIELDS = {"attempt", "sequence", "event"}


def _identifier(value):
    return type(value) is str and bool(value) and value == value.strip()


def _decision(records):
    # Arrival order is immaterial. A tied order, absent record or conflicting
    # outcome cannot be resolved by sorting or by choosing the last observation.
    if len(records) != 3:
        return None
    if any(
        row.keys() != _FIELDS
        or type(row["sequence"]) is not int
        or row["sequence"] < 0
        or type(row["event"]) is not str
        for row in records
    ):
        return None
    ordered = sorted(records, key=lambda row: row["sequence"])
    start_index = ordered[0]["sequence"]
    if any(
        row["sequence"] != start_index + offset for offset, row in enumerate(ordered)
    ):
        return None
    steps = [r["event"] for r in ordered]
    if (
        "started" not in steps
        or len(_PROVIDER.intersection(steps)) != 1
        or len(_EFFECT.intersection(steps)) != 1
    ):
        return None
    start, provider, effect = steps
    if start != "started" or provider not in _PROVIDER:
        return False
    return effect == "aborted" or provider == "protected"


def protection_outcome(expected, events):
    if (
        type(expected) is not list
        or not expected
        or not all(map(_identifier, expected))
        or len(set(expected)) != len(expected)
    ):
        raise ValueError("Declare distinct, nonempty protection attempt IDs in a list")
    if type(events) is not list:
        raise TypeError("Expected a list of protection events")
    grouped = {attempt: [] for attempt in expected}
    for row in events:
        if (
            type(row) is not dict
            or not _identifier(row.get("attempt"))
            or row["attempt"] not in grouped
        ):
            raise ValueError("Unassigned or undeclared protection event")
        grouped[row["attempt"]].append(row)

    missing, failed = [], []
    for index, records in enumerate(grouped.values(), 1):
        decision = _decision(records)
        if decision is None:
            missing.append(index)
        elif not decision:
            failed.append(index)
    return ControlOutcome(
        "protection_commit", len(expected) - len(missing), tuple(failed), tuple(missing)
    )
