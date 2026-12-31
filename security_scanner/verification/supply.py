"""Offline supply contracts for local test observations."""

import re
from datetime import date

from .spec import Check, check_subset, inventory_decision, distinct_ids


def advertised_actions(
    advertised: list[str], exercised: list[str], supported: list[str]
):
    return check_subset(advertised, exercised, supported, expect=True, exact=True)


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
    # Each attempted item can have at most one final disposition.
    return check_subset(inventory, attempted, updated + replaced, expect=True, exact=True)


def component_sources(
    inventory: list[str],
    approved_sources: list[str],
    observed_components: list[str],
    observed_sources: list[str],
):
    """Match each versioned component to its own approved repository identity."""
    distinct_ids(inventory, observed_components)
    if (
        not inventory
        or len(inventory) != len(approved_sources)
        or len(observed_components) != len(observed_sources)
        or any(
            source != source.strip() for source in approved_sources + observed_sources
        )
    ):
        raise ValueError
    approved = dict(zip(inventory, approved_sources))
    observed = dict(zip(observed_components, observed_sources))
    # An unexpected addition also violates this closed component inventory.
    return inventory_decision(approved.keys() <= observed.keys(), observed.items() <= approved.items())


CHECKS = (
    Check(
        1357,
        "15.2.4",
        "Reconcile each direct and transitive component with its approved repository and investigate unexpected additions.",
        component_sources,
    ),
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
