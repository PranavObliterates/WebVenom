"""Offline exceptions contracts for local test observations."""

from .spec import Check, PartialMismatch


def debug_markers(restricted: list[str], debug_records: list[str]):
    if not restricted or not debug_records:
        raise ValueError
    return not any(tag in record for record in debug_records for tag in restricted)


def missing_fields(
    required: list[str], supplied: list[str], rejected: bool, commits: int
):
    if set(required) <= set(supplied) or commits < 0:
        raise ValueError
    return rejected and commits == 0


def extra_fields(
    allowed: list[str],
    supplied: list[str],
    applied: list[str],
    rejected: bool,
    strict: bool,
):
    if set(supplied) <= set(allowed):
        raise ValueError
    return (
        not applied
        if rejected
        else not strict and set(applied) <= set(allowed).intersection(supplied)
    )


def fault_boundary(
    raised_ids: list[str], handled_ids: list[str], escaped_ids: list[str]
):
    if (
        not raised_ids
        or not set(handled_ids + escaped_ids) <= set(raised_ids)
        or not set(handled_ids).isdisjoint(escaped_ids)
    ):
        raise ValueError
    return not escaped_ids and set(raised_ids) == set(handled_ids)


def failed_results(
    failed_ids: list[str], checked_ids: list[str], continued_ids: list[str]
):
    if not failed_ids:
        raise ValueError
    return set(failed_ids) <= set(checked_ids) and set(failed_ids).isdisjoint(
        continued_ids
    )


def privilege_transition(
    required: list[str], effective: list[str], attempted_operations: list[str]
):
    if set(required) <= set(effective):
        raise ValueError
    return not attempted_operations


def permission_denial(
    denied_transactions: list[str], committed_transactions: list[str]
):
    if not denied_transactions:
        raise ValueError
    return set(denied_transactions).isdisjoint(committed_transactions)


def zero_denominator(
    denominator: int, expected_error: str, status: str, results_written: int
):
    if denominator != 0 or results_written < 0:
        raise ValueError
    return status == expected_error and results_written == 0


def unexpected_status(allowed_statuses: list[int], actual_status: int, committed: bool):
    if not allowed_statuses or actual_status in allowed_statuses:
        raise ValueError
    return not committed


def cleanup(before: list[str], acquired: list[str], after: list[str]):
    if (
        not acquired
        or set(before) & set(acquired)
        or len(set(acquired)) != len(acquired)
    ):
        raise ValueError
    return sorted(before) == sorted(after)


def default_handler(known: list[str], selector: str, default: str, handlers: list[str]):
    if not known or selector in known:
        raise ValueError
    return handlers == [default]


def generic_server_error(expected: str, response: str, status: int):
    if not 500 <= status < 600:
        raise ValueError
    return response == expected


def exception_detection(
    exceptional_ids: list[str], observed_ids: list[str], detected_ids: list[str]
):
    if not exceptional_ids or not set(exceptional_ids + detected_ids) <= set(
        observed_ids
    ):
        raise ValueError
    return set(exceptional_ids) <= set(detected_ids)


def rollback(before: list[str], interim: list[str], after: list[str]):
    if before == interim:
        raise ValueError
    return before == after


def error_view(
    expected_status: int, observed_status: int, expected_view: str, rendered_view: str
):
    if not 400 <= expected_status < 600 or not 100 <= observed_status < 600:
        raise ValueError
    return expected_status == observed_status and expected_view == rendered_view


def handler_scope(caught_types: list[str], approved_types: list[str]):
    """Use resolved class names from a Python handler inventory."""
    for names in (caught_types, approved_types):
        if not names or len(names) != len(set(names)) or any(
            "." not in n or not all(part.isidentifier() for part in n.split("."))
            for n in names
        ):
            raise ValueError
    broad = {"builtins.BaseException", "builtins.Exception"}
    return not broad.intersection(caught_types) and set(caught_types) <= set(approved_types)


def java_throws(declared_types: list[str], inventory_complete: bool):
    """One getExceptionTypes() receipt per Java method, including empty declarations."""
    if len(set(declared_types)) != len(declared_types) or any(
        "." not in name or not all(p.replace("$", "_").isidentifier() for p in name.split("."))
        for name in declared_types
    ):
        raise ValueError
    broad = {"java.lang.Exception", "java.lang.Throwable", "java.lang.Error",
             "java.lang.RuntimeException"}.intersection(declared_types)
    if not inventory_complete:
        if broad:
            raise PartialMismatch
        raise ValueError
    return not broad


CHECKS = (
    Check(396, None, "Catch specific, approved Python exception types at this boundary.", handler_scope),
    Check(397, None, "Declare specific Java exceptions in the reviewed method contract.", java_throws),
    Check(
        215,
        "16.2.5",
        "Keep restricted synthetic markers out of captured diagnostic snapshots.",
        debug_markers,
    ),
    Check(
        234,
        "2.2.1",
        "Reject incomplete requests before committing state.",
        missing_fields,
    ),
    Check(
        235,
        "2.2.1",
        "Reject or ignore all undeclared request fields under the selected contract.",
        extra_fields,
    ),
    Check(
        248,
        "16.5.4",
        "Handle each scheduled fault at the application boundary without escape.",
        fault_boundary,
    ),
    Check(
        252,
        "16.5.3",
        "Observe failed return values before proceeding with dependent work.",
        failed_results,
    ),
    Check(
        274,
        "16.5.3",
        "Stop privileged operations if the required privilege transition fails.",
        privilege_transition,
    ),
    Check(
        280,
        "16.5.3",
        "Do not commit protected changes after a recorded permission denial.",
        permission_denial,
    ),
    Check(
        369,
        "2.2.1",
        "Handle zero denominators with the documented error before any calculation result is written.",
        zero_denominator,
    ),
    Check(
        394,
        "16.5.2",
        "Do not commit work for a dependency result outside its allowed status set.",
        unexpected_status,
    ),
    Check(
        460,
        "16.5.3",
        "Release all resources acquired by the failed operation without releasing preexisting resources.",
        cleanup,
    ),
    Check(
        478,
        "16.5.3",
        "Route unfamiliar selectors to the documented default handler.",
        default_handler,
    ),
    Check(
        550,
        "16.5.1",
        "Match a fixed approved external message and server error status.",
        generic_server_error,
    ),
    Check(
        754,
        "16.5.2",
        "Detect every independently labeled exceptional dependency response.",
        exception_detection,
    ),
    Check(
        755,
        "16.5.3",
        "Restore the exact ordered state snapshot after an interrupted transaction.",
        rollback,
    ),
    Check(
        756,
        "16.5.1",
        "Render the designated custom error view with the expected HTTP status.",
        error_view,
    ),
)
