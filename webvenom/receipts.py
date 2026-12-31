"""Build policy rows from trusted test observations without executing a target."""

import json

from security_scanner.verification.spec import valid_text


def _labels(values):
    if (
        type(values) is not list
        or any(
            not valid_text(item) or item.strip() != item for item in values
        )
        or len(set(values)) != len(values)
    ):
        raise ValueError("Expected distinct nonempty labels")
    return list(values)


def java_throws_row(methods: list[str], declarations: list[dict]) -> dict:
    """Compare an expected method inventory to a single Java reflection batch.

    Use a distinct method ID per declaring class and overload. Provide each
    declared exception list once, even if empty. Only assessed types and
    completeness are needed by the policy.
    """
    expected = set(_labels(methods))
    if not expected or type(declarations) is not list:
        raise ValueError("Expected a method inventory and declarations")
    seen = set()
    types = set()
    for row in declarations:
        if (
            type(row) is not dict
            or row.keys() != {"method", "throws"}
            or type(row["method"]) is not str
            or row["method"] not in expected
            or row["method"] in seen
        ):
            raise ValueError("Unassigned or repeated method")
        seen.add(row["method"])
        types.update(_labels(row["throws"]))
    return dict(declared_types=sorted(types), inventory_complete=seen == expected)


def php_includes_row(approved_files: list[str], captured_json: str) -> dict:
    """Read an array of canonical include paths from a PHP fixture."""
    if type(captured_json) is not str:
        raise ValueError("Expected PHP output as text")
    return dict(
        approved_files=_labels(approved_files),
        included_files=_labels(json.loads(captured_json)),
    )


def handler_scope_row(caught, approved_types: list[str]) -> dict:
    """Use the resolved Python exception class or tuple from a trusted test.

    For a bare catch pass BaseException. Pass no instances or messages.
    """
    classes = caught if type(caught) is tuple else (caught,)
    if not classes or any(
        not isinstance(t, type) or not issubclass(t, BaseException) for t in classes
    ):
        raise ValueError("Expected resolved exception classes")
    return dict(
        caught_types=[f"{cls.__module__}.{cls.__qualname__}" for cls in classes],
        approved_types=_labels(approved_types),
    )
