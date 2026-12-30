"""Offline supply contracts for local test observations."""

import re
from datetime import date

from .spec import Check


def advertised_actions(
    advertised: list[str], exercised: list[str], supported: list[str]
):
    if not advertised or not set(advertised + supported) <= set(exercised):
        raise ValueError
    return set(advertised) <= set(supported)


def component_support(release_date: str, supported_through: str):
    # Keep the supported format identical on Python 3.10 and later.
    if not all(
        re.fullmatch("[0-9]{4}-[0-9]{2}-[0-9]{2}", v)
        for v in (release_date, supported_through)
    ):
        raise ValueError
    return date.fromisoformat(release_date) <= date.fromisoformat(supported_through)


def upgrade_path(
    inventory: list[str], attempted: list[str], updated: list[str], replaced: list[str]
):
    if not inventory or not set(inventory + updated + replaced) <= set(attempted):
        raise ValueError
    return set(inventory) <= set(updated + replaced)


CHECKS = (
    Check(
        447,
        None,
        "Support every security action advertised by this build in the interface.",
        advertised_actions,
    ),
    Check(
        1104,
        "15.2.1",
        "Replace components outside the documented maintenance window.",
        component_support,
    ),
    Check(
        1329,
        None,
        "Demonstrate a completed update or replacement for every component in scope.",
        upgrade_path,
    ),
)
