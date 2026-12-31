"""Offline design contracts for local test observations."""

import re

from .spec import Check, distinct_ids


# A06. Test the application's own documented limits and state transitions.
def allowed_values(approved: list[str], configured: list[str]):
    return set(configured) <= set(approved)


def booking_capacity(capacity: int, committed_quantities: list[int]):
    if capacity < 0 or not committed_quantities or min(committed_quantities) <= 0:
        raise ValueError
    return sum(committed_quantities) <= capacity


def workflow(expected_steps: list[str], committed_steps: list[str]):
    if len(expected_steps) < 2:
        raise ValueError
    return expected_steps == committed_steps


def upload_type(allowed_types: list[str], measured_type: str, accepted: bool):
    return not accepted or measured_type in allowed_types


def sensitive_cache(cache_control: str):
    # Accept only a standalone, unquoted no-store directive. Reject ambiguous
    # quoted extension parameters instead of splitting inside quoted strings.
    if any(c in cache_control for c in '"\r\n'):
        raise ValueError
    # Restrict the input to unquoted HTTP tokens and reject duplicate
    # directives, even with different letter case or an added parameter.
    directives = {}
    for token in cache_control.split(","):
        match = re.fullmatch(
            r"([!#$%&'*+.^_`|~0-9A-Za-z-]+)(?:=([!#$%&'*+.^_`|~0-9A-Za-z-]+))?",
            token.strip(" \t"),
        )
        if not match or match[1].lower() in directives:
            raise ValueError
        directives[match[1].lower()] = match[2]
    if directives.get("no-store") is not None:
        raise ValueError
    return "no-store" in directives


def query_privacy(private_names: list[str], decoded_query_names: list[str]):
    if not private_names:
        raise ValueError
    return set(private_names).isdisjoint(decoded_query_names)


def interaction_quota(maximum: int, completed: int):
    if maximum <= 0 or completed < 0:
        raise ValueError
    return completed <= maximum


def storage_name(submitted: str, assigned: str, stored: str):
    if submitted == assigned:
        raise ValueError
    return stored == assigned


def password_storage(approved_profiles: list[str], observed_profiles: list[str]):
    distinct_ids(approved_profiles)
    if (
        not approved_profiles
        or not observed_profiles
        or any(
            profile.strip().casefold() == "plaintext" for profile in approved_profiles
        )
    ):
        raise ValueError
    return set(observed_profiles) <= set(approved_profiles)


def provisioning(role_permissions: list[str], granted: list[str]):
    return set(role_permissions) == set(granted)


def temporary_privilege(
    temporary: list[str], until: int, observed_at: int, effective: list[str]
):
    if not temporary or observed_at < until:
        raise ValueError
    return set(temporary).isdisjoint(effective)


def account_retirement(
    retired: list[str], enabled: list[str], session_owners: list[str]
):
    if not retired:
        raise ValueError
    return set(retired).isdisjoint(enabled + session_owners)


def protected_assets(
    sensitive: list[str], inventoried: list[str], encrypted: list[str]
):
    if not sensitive or not set(sensitive + encrypted) <= set(inventoried):
        raise ValueError
    return set(sensitive) <= set(encrypted)


def persistence_markers(marker: str, records: list[str]):
    if not records:
        raise ValueError
    return all(marker not in row for row in records)


def file_markers(marker: str, hex_files: list[str]):
    if not hex_files:
        raise ValueError
    marker_bytes = marker.encode("utf8")
    files = [bytes.fromhex(data) for data in hex_files]
    return all(marker_bytes not in data for data in files)


def primary_transport(observed_schemes: list[str]):
    if not observed_schemes:
        raise ValueError
    return all(s.lower() == "https" for s in observed_schemes)


def normalized_values(layers: list[str], values: list[str], expected: str):
    distinct_ids(layers)
    if len(layers) < 2 or len(layers) != len(values):
        raise ValueError
    return set(values) == {expected}


def message_boundaries(front_lengths: list[int], back_lengths: list[int]):
    if not front_lengths or not back_lengths or min(front_lengths + back_lengths) <= 0:
        raise ValueError
    return front_lengths == back_lengths


def confirmation(
    shown_recipient: str,
    shown_currency: str,
    shown_amount: int,
    recipient: str,
    currency: str,
    amount: int,
):
    if min(shown_amount, amount) < 0:
        raise ValueError
    return (shown_recipient, shown_currency, shown_amount) == (
        recipient,
        currency,
        amount,
    )


def trusted_initializers(approved_sources: list[str], effective_sources: list[str]):
    if not approved_sources or not effective_sources:
        raise ValueError
    return set(effective_sources) <= set(approved_sources)


def server_total(
    unit_price: int, quantity: int, submitted_total: int, committed_total: int
):
    total = unit_price * quantity
    if unit_price < 0 or quantity <= 0 or total == submitted_total:
        raise ValueError
    return committed_total == total


def trust_promotion(external: list[str], validated: list[str], trusted: list[str]):
    distinct_ids(external, validated, trusted)
    if not external or not set(validated) <= set(external):
        raise ValueError
    return set(external).intersection(trusted) <= set(validated)


def credential_destinations(permitted_services: list[str], recipients: list[str]):
    if not permitted_services or not recipients:
        raise ValueError
    return set(recipients) <= set(permitted_services)


def persistent_cookie(lifetime_seconds: int, sensitive: list[str], stored: list[str]):
    if lifetime_seconds <= 0 or not sensitive:
        raise ValueError
    return set(stored).isdisjoint(sensitive)


def server_validation(
    invalid: list[str], submitted_to_service: list[str], committed: list[str]
):
    distinct_ids(invalid, submitted_to_service, committed)
    if not invalid or not set(invalid + committed) <= set(submitted_to_service):
        raise ValueError
    return set(invalid).isdisjoint(committed)


def argument_units(
    parameters: list[str],
    required_units: list[str],
    bound_parameters: list[str],
    bound_units: list[str],
):
    distinct_ids(parameters, bound_parameters)
    if (
        not parameters
        or len(parameters) != len(required_units)
        or len(bound_parameters) != len(bound_units)
    ):
        raise ValueError
    return parameters == bound_parameters and required_units == bound_units


def state_version(authoritative: int, supplied: int, committed_versions: list[int]):
    if min([authoritative, supplied, *committed_versions]) < 0:
        raise ValueError
    return committed_versions == (
        [authoritative + 1] if supplied == authoritative else []
    )


def file_type_agreement(
    extensions: list[str],
    media_types: list[str],
    extension: str,
    measured: str,
    accepted: bool,
):
    if (
        not extensions
        or len(extensions) != len(media_types)
        or len(set(extensions)) != len(extensions)
    ):
        raise ValueError
    return not accepted or dict(zip(extensions, media_types)).get(extension) == measured


def compartment_access(
    private_resources: list[str], evaluated: list[str], reachable: list[str]
):
    distinct_ids(private_resources, evaluated, reachable)
    if not private_resources or not set(private_resources + reachable) <= set(
        evaluated
    ):
        raise ValueError
    return set(private_resources).isdisjoint(reachable)


def guarded_calls(invocations: list[str], guarded: list[str]):
    distinct_ids(invocations, guarded)
    if not invocations or not set(guarded) <= set(invocations):
        raise ValueError
    return set(invocations) <= set(guarded)


def decision_sources(authoritative: list[str], decision_inputs: list[str]):
    distinct_ids(authoritative, decision_inputs)
    if not authoritative or not decision_inputs:
        raise ValueError
    return set(decision_inputs) <= set(authoritative)


def frame_policy(enforced_csp: str):
    if not enforced_csp.isascii() or any(c in enforced_csp for c in ",\r\n"):
        raise ValueError
    parts = [part.split() for part in enforced_csp.split(";") if part.strip()]
    directives = [part[1:] for part in parts if part[0].lower() == "frame-ancestors"]
    if len(directives) > 1:
        raise ValueError
    return (
        len(directives) == 1
        and len(directives[0]) == 1
        and directives[0][0].lower() in {"'none'", "'self'"}
    )


def opener_isolation(
    untrusted_windows: list[str], observed_windows: list[str], with_opener: list[str]
):
    distinct_ids(untrusted_windows, observed_windows, with_opener)
    if not untrusted_windows or not set(untrusted_windows + with_opener) <= set(
        observed_windows
    ):
        raise ValueError
    return set(untrusted_windows).isdisjoint(with_opener)


def route_inventory(approved: list[str], enabled: list[str]):
    distinct_ids(approved, enabled)
    if not enabled:
        raise ValueError
    return set(enabled) <= set(approved)


CHECKS = (
    Check(
        183,
        "2.2.1",
        "Limit the effective allowlist to approved values.",
        allowed_values,
    ),
    Check(
        362,
        "2.3.4",
        "Enforce capacity atomically across all commitments in the window.",
        booking_capacity,
    ),
    Check(
        841,
        "2.3.1",
        "Enforce ordered completion for one subject and transaction.",
        workflow,
    ),
    Check(
        434,
        "5.2.2",
        "Use independently measured content type to enforce the upload policy.",
        upload_type,
    ),
    Check(
        525,
        "14.3.2",
        "Send a standalone no-store directive on sensitive responses.",
        sensitive_cache,
    ),
    Check(598, "14.2.1", "Keep private fields out of the URL query.", query_privacy),
    Check(
        799,
        "2.4.1",
        "Enforce the documented completion limit per subject and time window.",
        interaction_quota,
    ),
    Check(
        73,
        None,
        "Use the server-assigned opaque storage name independently of the submitted file name.",
        storage_name,
    ),
    Check(
        256,
        "11.4.2",
        "Limit recorded password representations to approved non-plaintext profiles.",
        password_storage,
    ),
    Check(
        266,
        "8.2.1",
        "Match the initial role grants to the minimum approved role.",
        provisioning,
    ),
    Check(
        269,
        "8.3.2",
        "Remove temporary privileges at the end of the assignment.",
        temporary_privilege,
    ),
    Check(
        286,
        "7.4.2",
        "Remove retired identities from enabled accounts and remaining session owners.",
        account_retirement,
    ),
    Check(
        311,
        "14.2.4",
        "Reconcile required asset protection against the effective protected asset inventory.",
        protected_assets,
    ),
    Check(
        312,
        "14.2.4",
        "Exclude synthetic cleartext markers from observed stored records.",
        persistence_markers,
    ),
    Check(
        313,
        "14.2.4",
        "Check binary fixture outputs for the supplied synthetic cleartext marker.",
        file_markers,
    ),
    Check(
        419,
        "12.2.1",
        "Use the required secure transport for the primary channel, including initial navigation.",
        primary_transport,
    ),
    Check(
        436,
        "1.5.3",
        "Require independent processing layers to agree on the canonical business value.",
        normalized_values,
    ),
    Check(
        444,
        "1.5.3",
        "Reconcile ordered message lengths recorded at both layers for an inert fixture stream.",
        message_boundaries,
    ),
    Check(
        451,
        None,
        "Reconcile confirmed and committed recipient, currency and amount in minor units.",
        confirmation,
    ),
    Check(
        454,
        None,
        "Require each critical setting to be initialized by an approved configuration source.",
        trusted_initializers,
    ),
    Check(
        472,
        "2.2.1",
        "Derive the final total from the authoritative unit price and quantity independently of a client hint.",
        server_total,
    ),
    Check(
        501,
        None,
        "Require independent validation before external fields become trusted.",
        trust_promotion,
    ),
    Check(
        522,
        "13.3.2",
        "Constrain recipient services for managed credential references.",
        credential_destinations,
    ),
    Check(
        539,
        "14.3.3",
        "Exclude sensitive field names from persistent cookie contents.",
        persistent_cookie,
    ),
    Check(
        602,
        "2.2.1",
        "Reject independently labeled invalid cases at the service boundary.",
        server_validation,
    ),
    Check(
        628,
        None,
        "Match ordered parameter names and measurement units at the call boundary.",
        argument_units,
    ),
    Check(
        642,
        None,
        "Commit a state change only from the authoritative revision and increment once.",
        state_version,
    ),
    Check(
        646,
        "5.2.2",
        "Enforce the extension to independently measured content type mapping before accepting a file.",
        file_type_agreement,
    ),
    Check(
        653,
        None,
        "Keep private resources inaccessible to identities in another compartment.",
        compartment_access,
    ),
    Check(
        676,
        "15.2.5",
        "Require all recorded sensitive invocation IDs to have the documented guard.",
        guarded_calls,
    ),
    Check(
        807,
        "8.3.1",
        "Authorize security decisions using only inputs from the authoritative source inventory.",
        decision_sources,
    ),
    Check(
        1021,
        "3.4.6",
        "Require a single enforced frame-ancestors directive limited to self or none.",
        frame_policy,
    ),
    Check(
        1022,
        None,
        "Prevent new untrusted windows from receiving an opener reference.",
        opener_isolation,
    ),
    Check(
        1125,
        "15.2.3",
        "Restrict enabled endpoints to the approved deployment manifest.",
        route_inventory,
    ),
)
