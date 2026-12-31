"""Offline integrity contracts for local test observations."""

import re

from .spec import Check, distinct_ids


def verified_records(submitted: list[str], verified: list[str], accepted: list[str]):
    distinct_ids(submitted, verified, accepted)
    if not submitted or not set(verified + accepted) <= set(submitted):
        raise ValueError
    return set(accepted) <= set(verified)


def integrity_channels(
    required: list[str], inventoried: list[str], enforced: list[str]
):
    distinct_ids(required, inventoried, enforced)
    if not required or not set(required + enforced) <= set(inventoried):
        raise ValueError
    return set(required) <= set(enforced)


def module_origin(approved: list[str], effective: list[str], selected: str):
    distinct_ids(approved, effective)
    if not approved or not effective or selected not in effective:
        raise ValueError
    return set(effective) <= set(approved)


def directory_writers(authorized_writers: list[str], effective_writers: list[str]):
    distinct_ids(authorized_writers, effective_writers)
    return set(effective_writers) <= set(authorized_writers)


def artifact_identity(
    manifest_sha256: str, observed_sha256: str, verified_at: int, activated_at: int
):
    if (
        not all(
            re.fullmatch("[a-fA-F0-9]{64}", v)
            for v in [manifest_sha256, observed_sha256]
        )
        or min(verified_at, activated_at) < 0
        or verified_at == activated_at
    ):
        raise ValueError
    return (
        manifest_sha256.lower() == observed_sha256.lower()
        and verified_at < activated_at
    )


def validated_cookies(received: list[str], validated: list[str], consumed: list[str]):
    distinct_ids(received, validated, consumed)
    if not received or not set(validated + consumed) <= set(received):
        raise ValueError
    return set(consumed) <= set(validated)


def cookie_authority(
    server_grants: list[str], cookie_grants: list[str], granted: list[str]
):
    distinct_ids(server_grants, cookie_grants, granted)
    if not cookie_grants:
        raise ValueError
    return set(granted) <= set(server_grants).intersection(cookie_grants)


def extension_manifest(
    extensions: list[str], versions: list[str], loaded_name: str, loaded_version: str
):
    distinct_ids(extensions)
    if any(v != v.strip() for v in versions + [loaded_name, loaded_version]):
        raise ValueError
    if not extensions or len(extensions) != len(versions):
        raise ValueError
    return dict(zip(extensions, versions)).get(loaded_name) == loaded_version


def external_asset(
    origins: list[str],
    actual_origin: str,
    approved_revision: str,
    loaded_revision: str,
    integrity_verified: bool,
):
    distinct_ids(origins)
    if not origins:
        raise ValueError
    return (
        actual_origin in origins
        and approved_revision == loaded_revision
        and integrity_verified
    )


def bound_fields(writable: list[str], submitted: list[str], changed: list[str]):
    distinct_ids(writable, submitted, changed)
    if not submitted:
        raise ValueError
    return set(changed) <= set(writable).intersection(submitted)


CHECKS = (
    Check(
        345,
        None,
        "Accept only record versions with a successful authenticity receipt.",
        verified_records,
    ),
    Check(
        353,
        None,
        "Require integrity validation on every designated artifact channel.",
        integrity_channels,
    ),
    Check(
        426,
        None,
        "Resolve imports only from approved directories in the effective search path.",
        module_origin,
    ),
    Check(
        427,
        None,
        "Keep untrusted writers out of each effective search directory.",
        directory_writers,
    ),
    Check(
        494,
        "15.2.4",
        "Match artifact bytes to an independently trusted SHA-256 digest before activation.",
        artifact_identity,
    ),
    Check(
        565,
        None,
        "Consume only cookie instances with completed integrity validation.",
        validated_cookies,
    ),
    Check(
        784,
        "7.2.1",
        "Limit grants derived from cookie state to trusted backend rights.",
        cookie_authority,
    ),
    Check(
        829,
        "15.2.4",
        "Load only approved extension identities at their designated versions.",
        extension_manifest,
    ),
    Check(
        830,
        "3.6.1",
        "Require approved canonical asset origins and pinned verified external revisions.",
        external_asset,
    ),
    Check(
        915,
        "15.3.3",
        "Persist only explicitly writable submitted fields in the user-controlled change set.",
        bound_fields,
    ),
)
