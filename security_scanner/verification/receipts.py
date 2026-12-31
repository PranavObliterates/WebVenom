"""Check application decisions recorded after a protection provider is called.

Use opaque attempt and store IDs, event names, per-attempt sequence numbers
and optional presence flags. A retry must have its own attempt ID.
"""

from ..models.scan_result import ControlOutcome, StorageEvidence
from .spec import valid_text

_PROVIDER = {"protected", "failed", "timeout"}
_EFFECT = {"committed", "aborted"}
_FIELDS = {"attempt", "sequence", "event"}


def _identifier(value):
    return valid_text(value) and value == value.strip()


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


def _inventory(expected):
    if (
        type(expected) is not list
        or not expected
        or not all(map(_identifier, expected))
        or len(set(expected)) != len(expected)
    ):
        raise ValueError("Declare distinct, nonempty identifiers in a list")


def _readback_index(stores, readbacks, grouped):
    _inventory(stores)
    if type(readbacks) is not list:
        raise TypeError("Expected a list of storage observations")
    declared = set(stores)
    index = {}
    for row in readbacks:
        if (
            type(row) is not dict
            or not _identifier(row.get("attempt"))
            or row["attempt"] not in grouped
            or not _identifier(row.get("store"))
            or row["store"] not in declared
        ):
            raise ValueError("Unassigned or undeclared storage observation")
        entries = index.setdefault(row["attempt"], {})
        store = row["store"]
        # A repeated pair invalidates both records regardless of arrival order.
        entries[store] = None if store in entries else row
    return index


def _reconcile(records, entries):
    last = max(row["sequence"] for row in records)
    committed = any(row["event"] == "committed" for row in records)
    usable = 0
    disagreed = False
    for row in entries.values():
        if (
            row is None
            or row.keys() != {"attempt", "store", "sequence", "present"}
            or type(row["present"]) is not bool
            or type(row["sequence"]) is not int
            or row["sequence"] <= last
        ):
            continue
        usable += 1
        disagreed |= row["present"] != committed
    return usable, disagreed


def protection_outcome(expected, events, *, stores=None, readbacks=None):
    _inventory(expected)
    if (stores is None) != (readbacks is None):
        raise ValueError("Supply the store inventory and storage observations together")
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

    index = _readback_index(stores, readbacks, grouped) if stores is not None else None
    missing, failed, gaps, conflicts = [], [], [], []
    usable = 0
    for position, (attempt, records) in enumerate(grouped.items(), 1):
        decision = _decision(records)
        if decision is None:
            missing.append(position)
            if index is not None:
                gaps.append(position)
            continue

        if index is not None:
            count, conflict = _reconcile(records, index.get(attempt, {}))
            usable += count
            if conflict:
                conflicts.append(position)
            if count < len(stores):
                gaps.append(position)
                # Missing evidence must not erase an independently established
                # discrepancy. Only undecidable attempts leave the denominator.
                if decision and not conflict:
                    missing.append(position)
                    continue
            decision = decision and not conflict
        if not decision:
            failed.append(position)

    storage = None
    if index is not None:
        storage = StorageEvidence(
            len(stores),
            len(expected) * len(stores),
            usable,
            tuple(conflicts),
            tuple(gaps),
        )
    return ControlOutcome(
        "protection_commit",
        len(expected) - len(missing),
        tuple(failed),
        tuple(missing),
        storage,
    )
