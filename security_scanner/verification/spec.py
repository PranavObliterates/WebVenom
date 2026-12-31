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


def distinct_ids(*groups: list[str]) -> None:
    """Reject ambiguous identities before converting receipt lists to sets."""
    for group in groups:
        if len(group) != len(set(group)) or any(name != name.strip() for name in group):
            raise ValueError
