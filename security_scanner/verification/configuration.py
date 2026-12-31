"""Offline configuration contracts for local test observations."""

import re

from .spec import Check, distinct_ids


def config_variation(configured: list[int], observed: list[int]):
    if (
        len(configured) < 2
        or len(set(configured)) != len(configured)
        or len(configured) != len(observed)
        or min(configured) < 1
    ):
        raise ValueError
    return configured == observed


def dtd_disabled(plain_accepted: bool, dtd_accepted: bool):
    if not plain_accepted:
        raise ValueError
    return not dtd_accepted


def production_debug(
    components: list[str], inspected: list[str], debug_enabled: list[str]
):
    distinct_ids(components, inspected, debug_enabled)
    if (
        not components
        or set(components) != set(inspected)
        or not set(debug_enabled) <= set(inspected)
    ):
        raise ValueError
    return not debug_enabled


def _cookie_flag(attributes, flag):
    # Attribute fragments only, never a cookie name/value pair. Unsupported
    # syntax and repeated attributes require direct framework review.
    names = set()
    for raw in attributes:
        fragment = raw.strip(" \t")
        if ";" in fragment or not fragment.isascii() or not fragment.isprintable():
            raise ValueError
        name, sep, value = fragment.partition("=")
        name = name.lower()
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name) or name in names:
            raise ValueError
        if not sep and name in {"path", "domain", "max-age", "expires", "samesite"}:
            raise ValueError
        if sep and (name in {"secure", "httponly", "partitioned"} or not value.strip()):
            raise ValueError
        names.add(name)
    return flag in names


def secure_cookie(attributes: list[str]):
    return _cookie_flag(attributes, "secure")


def private_cookie(attributes: list[str]):
    return _cookie_flag(attributes, "httponly")


CHECKS = (
    Check(
        489,
        "13.4.2",
        "Disable debug mode on all production components and recheck the effective settings.",
        production_debug,
    ),
    Check(
        614, "3.3.1", "Set Secure on each designated sensitive cookie.", secure_cookie
    ),
    Check(
        1004,
        "3.3.4",
        "Set HttpOnly on each cookie that scripts do not need to read.",
        private_cookie,
    ),
    Check(
        547,
        None,
        "Check that the effective security limit tracks two distinct approved configuration values.",
        config_variation,
    ),
    Check(
        776,
        "1.5.1",
        "Under a no-DTD policy accept the plain fixture and reject its inert DTD counterpart.",
        dtd_disabled,
    ),
)
