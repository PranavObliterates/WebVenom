"""Deterministic registry of offline policy modules."""

from . import (
    access,
    authentication,
    configuration,
    design,
    exceptions,
    injection,
    integrity,
    logging_policy,
    observations,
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
    *observations.CHECKS,
)
