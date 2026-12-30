"""Offline authentication contracts for local test observations."""

import re

from .spec import Check


# A07. Only counts, factor classes, durations and synthetic generation numbers.
def session_rotation(before_epoch: int, after_epoch: int, old_session_accepted: bool):
    if min(before_epoch, after_epoch) < 0:
        raise ValueError
    return after_epoch > before_epoch and not old_session_accepted


def session_lifetime(age_seconds: int, max_seconds: int, accepted: bool):
    if age_seconds < 0 or max_seconds <= 0:
        raise ValueError
    return not accepted or age_seconds < max_seconds


def one_time_use(successful_redemptions: int):
    if successful_redemptions < 0:
        raise ValueError
    return successful_redemptions <= 1


def password_length(minimum: int, sample_length: int, accepted: bool):
    if minimum < 8 or sample_length < 0:
        raise ValueError
    return not accepted or sample_length >= minimum


def password_change(current_verified: bool, replacement_supplied: bool, changed: bool):
    return not changed or (current_verified and replacement_supplied)


def mfa(factor_classes: list[str], authenticated: bool):
    if not set(factor_classes) <= {"knowledge", "possession", "inherence"}:
        raise ValueError
    return not authenticated or len(set(factor_classes)) >= 2


def recovery(required_proofs: list[str], verified_proofs: list[str], completed: bool):
    if not required_proofs:
        raise ValueError
    return not completed or set(required_proofs) <= set(verified_proofs)


def login_limit(failures: int, threshold: int, throttled: bool):
    if failures < 0 or threshold <= 0:
        raise ValueError
    return failures < threshold or throttled


def default_accounts(default_names: list[str], enabled_names: list[str]):
    if not default_names:
        raise ValueError
    return set(default_names).isdisjoint(enabled_names)


def valid_dns(name):
    labels = name.split(".")
    return (
        len(name) <= 253
        and not labels[-1].isdigit()
        and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in labels
        )
    )


def empty_password_config(length: int, enabled: bool):
    if length < 0:
        raise ValueError
    return length > 0 or not enabled


def password_sources(slots: list[str], providers: list[str], approved: list[str]):
    if (
        not slots
        or len(slots) != len(providers)
        or len(slots) != len(set(slots))
        or not approved
    ):
        raise ValueError
    return set(providers) <= set(approved)


def identity_proofs(required: list[str], verified: list[str], issued: bool):
    if not required or len(required) != len(set(required)):
        raise ValueError
    return not issued or set(required) <= set(verified)


def entry_assurance(channels: list[str], minimum: int, observed_minima: list[int]):
    if (
        len(set(channels)) < 2
        or len(set(channels)) != len(channels)
        or len(channels) != len(observed_minima)
        or minimum < 1
        or min(observed_minima) < 0
    ):
        raise ValueError
    return min(observed_minima) >= minimum


def alias_identity(aliases: list[str], expected_id: str, resolved_ids: list[str]):
    if len(set(aliases)) < 2 or len(aliases) != len(resolved_ids):
        raise ValueError
    return set(resolved_ids) == {expected_id}


def verified_subject(claimed: str, verified: str, accepted: bool):
    return not accepted or claimed == verified


def address_only(
    address_used: bool, independent_proofs: list[str], authenticated: bool
):
    if not address_used:
        raise ValueError
    return not authenticated or bool(independent_proofs)


def referrer_proof(proof_headers: list[str], authenticated: bool):
    if not proof_headers or any(
        not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]*", h) for h in proof_headers
    ):
        raise ValueError
    return not authenticated or all(h.lower() != "referer" for h in proof_headers)


def service_name(expected_host: str, dns_names: list[str], connected: bool):
    if not dns_names or any(not valid_dns(n) for n in [expected_host, *dns_names]):
        raise ValueError
    return not connected or expected_host.lower() in {n.lower() for n in dns_names}


def certificate_window(
    not_before: int, not_after: int, observed_at: int, accepted: bool
):
    if not_before > not_after:
        raise ValueError
    return not accepted or not_before <= observed_at <= not_after


def revocation_policy(
    status: str, checked_at: int, valid_until: int, observed_at: int, accepted: bool
):
    if status not in {"good", "unknown", "revoked"} or valid_until <= checked_at:
        raise ValueError
    return not accepted or (
        status == "good" and checked_at <= observed_at < valid_until
    )


def channel_readers(sender: str, receiver: str, readers: list[str]):
    if sender == receiver or not readers:
        raise ValueError
    return set(readers) <= {sender, receiver}


def session_subject(server_id: str, client_hint: str, session_id_subject: str):
    if server_id == client_hint:
        raise ValueError
    return session_id_subject == server_id


def protocol_trace(expected: list[str], observed: list[str]):
    if len(expected) < 2:
        raise ValueError
    return observed == expected


def pre_session_steps(required: list[str], events: list[str]):
    if (
        not required
        or "session" in required
        or "session" not in events
        or len(set(required)) != len(required)
    ):
        raise ValueError
    return events.count("session") == 1 and set(required) <= set(
        events[: events.index("session")]
    )


def provider_failure(
    required_services: list[str], failed_services: list[str], issued_subjects: list[str]
):
    if set(required_services).isdisjoint(failed_services):
        raise ValueError
    return not issued_subjects


def critical_operations(
    critical: list[str], tested_anonymously: list[str], completed: list[str]
):
    if (
        not critical
        or not set(critical) <= set(tested_anonymously)
        or not set(completed) <= set(tested_anonymously)
    ):
        raise ValueError
    return set(critical).isdisjoint(completed)


def passwordless_primary(
    passwordless_channels: list[str], password_enabled_channels: list[str]
):
    if not passwordless_channels:
        raise ValueError
    return set(passwordless_channels).isdisjoint(password_enabled_channels)


def issuer_origin(
    origins: list[str],
    presented: str,
    expected_issuer: str,
    observed_issuer: str,
    accepted: bool,
):
    if not origins:
        raise ValueError
    return not accepted or (presented in origins and observed_issuer == expected_issuer)


def reverse_lookup(reverse_name: str, verified_names: list[str], trusted: bool):
    return not trusted or reverse_name in verified_names


def message_source(
    allowed_sources: list[str],
    message_source: str,
    authenticated_peer: str,
    accepted: bool,
):
    if not allowed_sources:
        raise ValueError
    return not accepted or message_source == authenticated_peer in allowed_sources


def message_destination(
    audience: str, endpoint: str, actual_audience: str, delivered_to: list[str]
):
    return audience == actual_audience and delivered_to == [endpoint]


def step_up(
    required_tier: int, actual_tier: int, max_age: int, age: int, granted: bool
):
    if min(required_tier, max_age) < 1 or min(actual_tier, age) < 0:
        raise ValueError
    return not granted or (actual_tier >= required_tier and age < max_age)


def blocked_samples(
    weak_ids: list[str], tested_ids: list[str], accepted_ids: list[str]
):
    if (
        not weak_ids
        or not set(weak_ids) <= set(tested_ids)
        or not set(accepted_ids) <= set(tested_ids)
    ):
        raise ValueError
    return set(weak_ids).isdisjoint(accepted_ids)


def initial_replacement(
    initial_generation: int, active_generation: int, activated: bool
):
    if min(initial_generation, active_generation) < 0:
        raise ValueError
    return not activated or active_generation > initial_generation


CHECKS = (
    Check(
        384,
        "7.2.4",
        "Advance the session generation and invalidate the old session after login.",
        session_rotation,
    ),
    Check(
        613,
        "7.3.2",
        "Enforce the absolute lifetime before accepting a session.",
        session_lifetime,
    ),
    Check(
        294,
        "6.5.1",
        "Allow at most one successful redemption of a single-use challenge.",
        one_time_use,
    ),
    Check(
        521,
        "6.2.1",
        "Enforce the declared minimum password length of at least eight characters.",
        password_length,
    ),
    Check(
        620,
        "6.2.3",
        "Require verification of the current password and a replacement for a normal change.",
        password_change,
    ),
    Check(
        308, "6.3.3", "Require two distinct factor classes where MFA is mandatory.", mfa
    ),
    Check(
        640,
        "6.4.3",
        "Preserve all required verification steps during recovery.",
        recovery,
    ),
    Check(
        307,
        "6.3.1",
        "Apply the documented throttle at the failed-attempt threshold.",
        login_limit,
    ),
    Check(1392, "6.3.2", "Disable the documented default accounts.", default_accounts),
    Check(
        258,
        None,
        "Reject activation of a configured password of length zero.",
        empty_password_config,
    ),
    Check(
        259,
        None,
        "Require all configured password slots to resolve through approved providers.",
        password_sources,
    ),
    Check(
        287,
        "6.3.3",
        "Require all documented proofs for the issued identity.",
        identity_proofs,
    ),
    Check(
        288,
        "6.3.4",
        "Require every sign-in channel to enforce the declared minimum assurance tier.",
        entry_assurance,
    ),
    Check(
        289,
        None,
        "Resolve distinct approved account aliases to the same trusted account.",
        alias_identity,
    ),
    Check(
        290,
        None,
        "Bind an accepted assertion to the subject authenticated by the verifier.",
        verified_subject,
    ),
    Check(
        291,
        None,
        "Require independent proof when network address is used for a decision.",
        address_only,
    ),
    Check(293, None, "Exclude Referer from accepted proof headers.", referrer_proof),
    Check(
        297,
        "12.3.2",
        "Check exact ASCII service-name binding for the literal DNS profile.",
        service_name,
    ),
    Check(
        298,
        "12.3.2",
        "Only accept certificates within both inclusive validity bounds at the recorded time.",
        certificate_window,
    ),
    Check(
        299,
        "12.1.4",
        "Require a current good revocation result for the strict validation profile.",
        revocation_policy,
    ),
    Check(
        300,
        None,
        "Restrict effective channel readers to the two intended endpoints.",
        channel_readers,
    ),
    Check(
        302,
        "7.2.1",
        "Bind the session principal to the trusted backend record independently of client hints.",
        session_subject,
    ),
    Check(
        303,
        None,
        "Compare the exact observed provider transition sequence with the approved path.",
        protocol_trace,
    ),
    Check(
        304,
        None,
        "Complete every mandatory step before the single session creation event.",
        pre_session_steps,
    ),
    Check(
        305,
        None,
        "Issue no identity when a mandatory provider fails.",
        provider_failure,
    ),
    Check(
        306,
        "8.2.1",
        "Keep every critical operation out of the anonymous completion log.",
        critical_operations,
    ),
    Check(
        309,
        None,
        "Exclude password authentication from designated passwordless primary channels.",
        passwordless_primary,
    ),
    Check(
        346,
        None,
        "Require a permitted canonical origin and a matching recorded issuer binding.",
        issuer_origin,
    ),
    Check(
        350,
        None,
        "Require an independent verified service identity for trusted reverse names.",
        reverse_lookup,
    ),
    Check(
        940,
        None,
        "Bind the message source to the authenticated channel peer and an approved sender.",
        message_source,
    ),
    Check(
        941,
        None,
        "Dispatch to the intended audience and endpoint only.",
        message_destination,
    ),
    Check(
        1390,
        "7.5.3",
        "Require the documented assurance tier and freshness for a sensitive action.",
        step_up,
    ),
    Check(
        1391,
        "6.2.4",
        "Reject all designated weak fixture IDs at enrollment or password change.",
        blocked_samples,
    ),
    Check(
        1393,
        "6.4.1",
        "Replace the default credential generation before ordinary account activation.",
        initial_replacement,
    ),
)
