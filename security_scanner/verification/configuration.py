"""Offline configuration contracts for local test observations."""

from .spec import Check


def config_variation(configured: list[int], observed: list[int]):
    if (
        len(set(configured)) < 2
        or len(configured) != len(observed)
        or min(configured) < 1
    ):
        raise ValueError
    return configured == observed


def dtd_disabled(plain_accepted: bool, dtd_accepted: bool):
    if not plain_accepted:
        raise ValueError
    return not dtd_accepted


CHECKS = (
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
