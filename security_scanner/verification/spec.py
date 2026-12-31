"""Schema shared by the offline policy checks."""

from dataclasses import dataclass
from inspect import signature
from typing import Callable


class PartialMismatch(ValueError):
    """The observed subset establishes a mismatch despite missing evidence."""


@dataclass(frozen=True)
class Check:
    cwe: int
    asvs: str | None
    guidance: str
    predicate: Callable[..., bool]

    @property
    def key(self):
        return self.predicate.__name__

    @property
    def reference(self):
        return f"v5.0.0-{self.asvs}" if self.asvs else None

    @property
    def rule_id(self):
        return f"WV-CTRL-{self.cwe}"

    @property
    def fields(self):
        return {
            k: v.annotation for k, v in signature(self.predicate).parameters.items()
        }


def valid_text(value) -> bool:
    # JSON escapes can represent unpaired surrogates that cannot be included
    # in the UTF-8 snapshot signed by the application test runner.
    if type(value) is not str or not value.strip():
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def distinct_ids(*groups: list[str]) -> None:
    """Reject ambiguous identities before converting receipt lists to sets."""
    for group in groups:
        if len(group) != len(set(group)) or any(name != name.strip() for name in group):
            raise ValueError


def inventory_decision(complete: bool, matches: bool) -> bool:
    """A valid comparison on an observed subset can disprove a policy only."""
    if complete:
        return matches
    if not matches:
        raise PartialMismatch
    raise ValueError


def check_subset(
    required: list[str],
    observed: list[str],
    positive: list[str],
    *,
    expect: bool,
    exact: bool = False,
) -> bool:
    """Compare outcomes on required IDs that actually have observations.

    A row declares the entire positive subset of the observed IDs. An outcome
    outside that inventory or a duplicate ID makes the whole row ambiguous.
    Closed inventories also disallow observations outside the declared scope.
    """
    distinct_ids(required, observed, positive)
    scope, seen, yes = set(required), set(observed), set(positive)
    if not scope or not yes <= seen or (exact and not seen <= scope):
        raise ValueError
    checked = scope & seen
    matches = checked <= yes if expect else checked.isdisjoint(yes)
    return inventory_decision(scope <= seen, matches)
