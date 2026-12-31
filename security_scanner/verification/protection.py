"""Offline protection contracts for local test observations."""

from .spec import Check, PartialMismatch, distinct_ids


def password_profile(required_profile: str, effective_profile: str, reversible: bool):
    if required_profile.strip().casefold() == "plaintext":
        raise ValueError
    return not reversible and required_profile == effective_profile


def trusted_chain(
    trusted_anchor_ids: list[str],
    terminal_anchor_id: str,
    validator_accepted: bool,
    connected: bool,
):
    distinct_ids(trusted_anchor_ids)
    if not trusted_anchor_ids:
        raise ValueError
    return not connected or (
        validator_accepted and terminal_anchor_id in trusted_anchor_ids
    )


def transfer_protection(
    required_ids: list[str], observed_ids: list[str], secure_ids: list[str]
):
    distinct_ids(required_ids, observed_ids, secure_ids)
    if not required_ids or not set(required_ids + secure_ids) <= set(observed_ids):
        raise ValueError
    return set(required_ids) <= set(secure_ids)


def managed_key_sources(slots: list[str], providers: list[str], managed: list[str]):
    distinct_ids(slots, managed)
    if not slots or len(slots) != len(providers) or not managed:
        raise ValueError
    return set(providers) <= set(managed) and all(
        p.strip().casefold() != "embedded" for p in providers
    )


def peer_authentication(
    peer_verified_at: int, established_at: int, intended_peer: str, verified_peer: str
):
    if min(peer_verified_at, established_at) < 0 or peer_verified_at == established_at:
        raise ValueError
    return peer_verified_at < established_at and intended_peer == verified_peer


def provider_expiry(activated_at: int, expires_at: int, operations_at: list[int]):
    if (
        not operations_at
        or min(activated_at, min(operations_at)) < 0
        or expires_at <= activated_at
    ):
        raise ValueError
    return all(activated_at <= t < expires_at for t in operations_at)


def protection_commit(attempted: list[str], completed: list[str], committed: list[str]):
    distinct_ids(attempted, completed, committed)
    if not attempted or not set(completed + committed) <= set(attempted):
        raise ValueError
    return set(committed) <= set(completed)


def hash_profiles(approved: list[str], observed: list[str]):
    distinct_ids(approved)
    if not approved or not observed:
        raise ValueError
    return set(observed) <= set(approved)


def randomness_outage(failed_request_ids: list[str], issued_request_ids: list[str]):
    distinct_ids(failed_request_ids, issued_request_ids)
    if not failed_request_ids:
        raise ValueError
    return set(failed_request_ids).isdisjoint(issued_request_ids)


def output_length(minimum_bytes: int, observed_lengths: list[int]):
    if minimum_bytes <= 0 or not observed_lengths or min(observed_lengths) < 0:
        raise ValueError
    return min(observed_lengths) >= minimum_bytes


def signature_admission(
    required_signer: str,
    observed_signer: str,
    required_profile: str,
    observed_profile: str,
    verified_version: str,
    submitted_version: str,
    validator_accepted: bool,
    admitted: bool,
):
    """Compare one admission to the validator decision for the exact version."""
    for label in (
        required_signer,
        observed_signer,
        required_profile,
        observed_profile,
        verified_version,
        submitted_version,
    ):
        if label != label.strip():
            raise ValueError
    return not admitted or (
        validator_accepted
        and required_signer == observed_signer
        and required_profile == observed_profile
        and verified_version == submitted_version
    )


def credential_channel(
    required_hops: list[str], observed_hops: list[str], protected_hops: list[str]
):
    distinct_ids(required_hops, observed_hops, protected_hops)
    if (
        not required_hops
        or required_hops != observed_hops
        or not set(protected_hops) <= set(observed_hops)
    ):
        raise ValueError
    return set(required_hops) <= set(protected_hops)


def negotiated_profile(
    preference: list[str],
    peer_offers: list[str],
    local_enabled: list[str],
    selected: str,
):
    distinct_ids(preference, peer_offers, local_enabled)
    if not preference or not peer_offers or not local_enabled:
        raise ValueError
    common = set(peer_offers) & set(local_enabled)
    return selected == next((p for p in preference if p in common), None)


def salt_required(profile_ids: list[str], salted_profiles: list[str]):
    distinct_ids(profile_ids, salted_profiles)
    if not profile_ids or not set(salted_profiles) <= set(profile_ids):
        raise ValueError
    return set(profile_ids) <= set(salted_profiles)


def encryption_padding(operation: str, padding: str):
    if operation != "rsa-encryption":
        raise ValueError
    return padding == "OAEP"


def storage_cost(
    required_profile: str,
    actual_profile: str,
    parameters: list[str],
    minima: list[int],
    observed: list[int],
):
    distinct_ids(parameters)
    if (
        not parameters
        or len(parameters) != len(minima)
        or len(minima) != len(observed)
        or min(minima) <= 0
        or min(observed) < 0
    ):
        raise ValueError
    return required_profile == actual_profile and all(
        x >= m for x, m in zip(observed, minima)
    )


def provider_build(approved_builds: list[str], selected_build: str):
    distinct_ids(approved_builds)
    if not approved_builds:
        raise ValueError
    return selected_build in approved_builds


def nonce_accounting(operations: int, unique_key_nonce_pairs: int, complete: bool):
    """Compare aggregate provider receipts without accepting keys or nonces."""
    if operations <= 0 or not 0 < unique_key_nonce_pairs <= operations:
        raise ValueError
    if unique_key_nonce_pairs < operations:
        if not complete:
            raise PartialMismatch
        return False
    if not complete:
        raise ValueError
    return True


def encryption_approval(
    approved_profile: str, effective_profile: str, valid_from: int,
    expires_at: int, observed_at: int, revoked: bool,
):
    distinct_ids([approved_profile], [effective_profile])
    if valid_from < 0 or valid_from >= expires_at or observed_at < 0:
        raise ValueError
    return (
        not revoked and approved_profile == effective_profile
        and valid_from <= observed_at < expires_at
    )


def salt_management(records: int, provider_managed: int, overrides: int):
    if records <= 0 or not 0 <= provider_managed <= records or not 0 <= overrides <= records:
        raise ValueError
    return provider_managed == records and overrides == 0


def generator_approval(
    approved_provider: str, approved_version: str,
    active_provider: str, active_version: str, fallback_used: bool,
):
    distinct_ids([approved_provider], [approved_version], [active_provider], [active_version])
    return (
        not fallback_used and approved_provider == active_provider
        and approved_version == active_version
    )


CHECKS = (
    Check(323, "11.3.4", "Require a complete ledger of unique key and nonce pairs across restarts.", nonce_accounting),
    Check(326, "11.2.3", "Require a current, unrevoked approval for the effective encryption profile.", encryption_approval),
    Check(760, "11.4.2", "Use provider-managed salts without application overrides.", salt_management),
    Check(1241, "11.5.1", "Require the approved generator provider and version without fallback.", generator_approval),
    Check(
        261,
        "11.4.2",
        "Use the required password storage profile instead of reversible encoding.",
        password_profile,
    ),
    Check(
        296,
        "12.3.2",
        "Accept only a chain validated through an approved trust anchor.",
        trusted_chain,
    ),
    Check(
        319,
        "12.3.1",
        "Cover all designated sensitive transfers with an approved secure transport.",
        transfer_protection,
    ),
    Check(
        321,
        "13.3.1",
        "Resolve key slots using approved managed providers, excluding embedded constants.",
        managed_key_sources,
    ),
    Check(
        322,
        "12.3.5",
        "Establish the protected session only after the peer is authenticated.",
        peer_authentication,
    ),
    Check(
        324,
        "11.1.1",
        "Restrict new protection operations to the approved key activation interval.",
        provider_expiry,
    ),
    Check(
        325,
        "11.2.5",
        "Require protection success before commit. Abort on errors or timeouts and keep retries separate.",
        protection_commit,
    ),
    Check(
        328,
        "11.4.1",
        "Restrict general-purpose digest profile IDs to the purpose-specific approved list.",
        hash_profiles,
    ),
    Check(
        330,
        "11.5.2",
        "Do not issue identifiers from failed generation requests.",
        randomness_outage,
    ),
    Check(
        334,
        "11.5.1",
        "Match the approved minimum output byte length before encoding. This does not measure entropy.",
        output_length,
    ),
    Check(
        347,
        "11.6.1",
        "Require a successful signature check for the admitted version, expected signer and approved profile.",
        signature_admission,
    ),
    Check(
        523,
        "12.2.1",
        "Use approved protected channels throughout the recorded credential route.",
        credential_channel,
    ),
    Check(
        757,
        "12.1.2",
        "Select the highest mutually enabled profile according to the approved preference order.",
        negotiated_profile,
    ),
    Check(
        759,
        "11.4.2",
        "Enable individual salt handling for every password storage profile.",
        salt_required,
    ),
    Check(
        780,
        "11.3.1",
        "Require the approved OAEP configuration for the RSA encryption profile.",
        encryption_padding,
    ),
    Check(
        916,
        "11.4.2",
        "Apply each approved parameter minimum within the specified password storage profile.",
        storage_cost,
    ),
    Check(
        1240,
        "11.2.1",
        "Select the reviewed provider build for the designated operation.",
        provider_build,
    ),
)
