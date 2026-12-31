"""Offline logging policy contracts for local test observations."""

import json
from collections import Counter

from .spec import Check


def reject_constant(_):
    raise ValueError


def unique_fields(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError
    return dict(pairs)


def log_boundaries(message: str, physical_record: str):
    if not any(c in message for c in "\r\n"):
        raise ValueError
    if any(c in physical_record for c in "\r\n"):
        return False
    try:
        event = json.loads(
            physical_record,
            object_pairs_hook=unique_fields,
            parse_constant=reject_constant,
        )
        # A valid outer UTF-8 record can still contain escaped lone surrogates
        # or non-finite parsed numbers in its nested fields.
        json.dumps(event, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (json.JSONDecodeError, RecursionError):
        return False
    return isinstance(event, dict) and event.get("message") == message


def event_delivery(expected_ids: list[str], delivered_ids: list[str]):
    if not expected_ids or len(set(expected_ids)) != len(expected_ids):
        raise ValueError
    return Counter(expected_ids) == Counter(delivered_ids)


def event_metadata(
    required_fields: list[str], present_fields: list[str], empty_fields: list[str]
):
    if not required_fields or not set(empty_fields) <= set(present_fields):
        raise ValueError
    return set(required_fields) <= set(present_fields).difference(empty_fields)


CHECKS = (
    Check(
        117,
        "16.4.1",
        "Preserve one multiline message in a single physical JSON log record with a message field.",
        log_boundaries,
    ),
    Check(
        221,
        "16.2.4",
        "Reconcile the exact multiset of delivered event IDs in one isolated time window.",
        event_delivery,
    ),
    Check(
        223,
        "16.2.1",
        "Require the configured nonempty fields on each security event.",
        event_metadata,
    ),
)
