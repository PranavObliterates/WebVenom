"""Offline protection contracts for local test observations."""

from .spec import Check


def password_profile(required_profile: str, effective_profile: str, reversible: bool):
    return not reversible and required_profile == effective_profile


def trusted_chain(
    trusted_anchor_ids: list[str],
    terminal_anchor_id: str,
    validator_accepted: bool,
    connected: bool,
):
    if not trusted_anchor_ids:
        raise ValueError
    return not connected or (
        validator_accepted and terminal_anchor_id in trusted_anchor_ids
    )


def transfer_protection(
    required_ids: list[str], observed_ids: list[str], secure_ids: list[str]
):
    if not required_ids or not set(required_ids + secure_ids) <= set(observed_ids):
        raise ValueError
    return set(required_ids) <= set(secure_ids)


def managed_key_sources(slots: list[str], providers: list[str], managed: list[str]):
    if (
        not slots
        or len(slots) != len(set(slots))
        or len(slots) != len(providers)
        or not managed
    ):
        raise ValueError
    return set(providers) <= set(managed) and "embedded" not in providers


def peer_authentication(
    peer_verified_at: int, established_at: int, intended_peer: str, verified_peer: str
):
    if min(peer_verified_at, established_at) < 0:
        raise ValueError
    return peer_verified_at <= established_at and intended_peer == verified_peer


def provider_expiry(activated_at: int, expires_at: int, operations_at: list[int]):
    if expires_at <= activated_at or not operations_at:
        raise ValueError
    return all(activated_at <= t < expires_at for t in operations_at)


def protection_commit(attempted: list[str], completed: list[str], committed: list[str]):
    if not attempted or not set(completed + committed) <= set(attempted):
        raise ValueError
    return set(committed) <= set(completed)


def hash_profiles(approved: list[str], observed: list[str]):
    if not approved or not observed:
        raise ValueError
    return set(observed) <= set(approved)


def randomness_outage(failed_request_ids: list[str], issued_request_ids: list[str]):
    if not failed_request_ids:
        raise ValueError
    return set(failed_request_ids).isdisjoint(issued_request_ids)


def output_length(minimum_bytes: int, observed_lengths: list[int]):
    if minimum_bytes <= 0 or not observed_lengths or min(observed_lengths) < 0:
        raise ValueError
    return min(observed_lengths) >= minimum_bytes


def credential_channel(
    required_hops: list[str], observed_hops: list[str], protected_hops: list[str]
):
    if (
        not required_hops
        or required_hops != observed_hops
        or len(set(required_hops)) != len(required_hops)
    ):
        raise ValueError
    return set(required_hops) <= set(protected_hops)


def negotiated_profile(
    preference: list[str],
    peer_offers: list[str],
    local_enabled: list[str],
    selected: str,
):
    if (
        not preference
        or len(set(preference)) != len(preference)
        or not peer_offers
        or not local_enabled
    ):
        raise ValueError
    common = set(peer_offers) & set(local_enabled)
    return selected == next((p for p in preference if p in common), None)


def salt_required(profile_ids: list[str], salted_profiles: list[str]):
    if not profile_ids:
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
    if (
        not parameters
        or len(set(parameters)) != len(parameters)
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
    if not approved_builds:
        raise ValueError
    return selected_build in approved_builds


CHECKS = (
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
        "Commit only records with a successful protection receipt.",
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
