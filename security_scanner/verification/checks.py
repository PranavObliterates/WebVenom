"""Deterministic registry of the ten offline policy modules, in category order."""

from . import (
    access,
    authentication,
    configuration,
    design,
    exceptions,
    injection,
    integrity,
    logging_policy,
    protection,
    supply,
)

CHECKS = (
    *access.CHECKS,
    *configuration.CHECKS,
    *supply.CHECKS,
    *protection.CHECKS,
    *injection.CHECKS,
    *design.CHECKS,
    *authentication.CHECKS,
    *integrity.CHECKS,
    *logging_policy.CHECKS,
    *exceptions.CHECKS,
)
