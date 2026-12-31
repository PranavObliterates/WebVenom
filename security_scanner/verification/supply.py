"""Offline supply contracts for local test observations."""

import re
from datetime import date

from .spec import Check, distinct_ids


def advertised_actions(
    advertised: list[str], exercised: list[str], supported: list[str]
):
    distinct_ids(advertised, exercised, supported)
    if (
        not advertised
        or set(advertised) != set(exercised)
        or not set(supported) <= set(exercised)
    ):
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
    # One final disposition per component within a single release window.
    distinct_ids(inventory, attempted, updated, replaced)
    if (
        not inventory
        or set(inventory) != set(attempted)
        or not set(updated + replaced) <= set(inventory)
        or not set(updated).isdisjoint(replaced)
    ):
        raise ValueError
    return set(inventory) == set(updated + replaced)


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
        or not set(inventory) <= set(observed_components)
    ):
        raise ValueError
    return dict(zip(inventory, approved_sources)) == dict(
        zip(observed_components, observed_sources)
    )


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
