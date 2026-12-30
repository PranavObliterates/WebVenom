"""Pure predicates for synthetic test observations. Never open a target or execute input."""

from dataclasses import dataclass
from html import escape
from inspect import signature
from typing import Callable
from urllib.parse import quote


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


# A01. Use opaque labels from a fixture, never real identities or field values.
def object_access(permitted_objects: list[str], object_id: str, granted: bool):
    return (object_id in permitted_objects) == granted


def tenant_isolation(permitted_tenants: list[str], affected_tenants: list[str]):
    return set(affected_tenants) <= set(permitted_tenants)


def role_actions(allowed_actions: list[str], observed_actions: list[str]):
    return set(observed_actions) == set(allowed_actions)


def private_fields(allowed_fields: list[str], disclosed_fields: list[str]):
    return set(disclosed_fields) <= set(allowed_fields)


def delegation(
    caller_grants: list[str], service_grants: list[str], effective_grants: list[str]
):
    return set(effective_grants) <= set(caller_grants).intersection(service_grants)


def alternate_routes(
    routes: list[str],
    observed_routes: list[str],
    allowed: bool,
    granted_routes: list[str],
):
    if (
        not routes
        or set(routes) != set(observed_routes)
        or not set(granted_routes) <= set(routes)
    ):
        raise ValueError
    return set(granted_routes) == (set(routes) if allowed else set())


def permission_copy(before: int, after: int):
    if not (0 <= before <= 0o777 and 0 <= after <= 0o777):
        raise ValueError
    return not (after & ~before)


# A05. Explicit output contracts for a single component, never whole documents.
def html_text(original: str, rendered: str):
    if not any(c in original for c in "<>&"):
        raise ValueError
    return rendered in (
        escape(original, quote=False),
        escape(original),
        _markup(original),
    )


def _markup(original):
    return escape(original).replace("&quot;", "&#34;").replace("&#x27;", "&#39;")


def html_attribute(original: str, rendered: str):
    if not any(c in original for c in "\"'"):
        raise ValueError
    return rendered in (escape(original), _markup(original))


def query_component(original: str, rendered: str):
    encoded = quote(original, safe="")
    if encoded == original:
        raise ValueError
    return rendered == encoded


def index_range(index: int, length: int, accepted: bool):
    if length < 0:
        raise ValueError
    return accepted == (0 <= index < length)


def number_range(value: int, minimum: int, maximum: int, accepted: bool):
    if minimum > maximum:
        raise ValueError
    return accepted == (minimum <= value <= maximum)


def argument_vector(expected: list[str], observed: list[str]):
    if not expected:
        raise ValueError
    return observed == expected


def bound_query(
    template: str, statement: str, expected_args: list[str], bound_args: list[str]
):
    # Narrow DB-API qmark contract. No SQL parser or database access.
    if not expected_args or template.count("?") != len(expected_args):
        raise ValueError
    return statement == template and bound_args == expected_args


def header_value(value: str, accepted: bool):
    return accepted == ("\r" not in value and "\n" not in value)


# Optional metadata from a companion service. Never load code into the library.
def php_includes(approved_files: list[str], included_files: list[str]):
    if not approved_files or not included_files:
        raise ValueError
    return set(included_files) <= set(approved_files)


def java_critical_field(public: bool, static: bool, final: bool):
    # The caller identifies a critical public instance field.
    if not public or static:
        raise ValueError
    return final


def java_shared_field(public: bool, static: bool, final: bool):
    if not public or not static:
        raise ValueError
    return final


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
    return "no-store" in {s.strip().lower() for s in cache_control.split(",")}


def query_privacy(private_names: list[str], decoded_query_names: list[str]):
    if not private_names:
        raise ValueError
    return set(private_names).isdisjoint(decoded_query_names)


def interaction_quota(maximum: int, completed: int):
    if maximum <= 0 or completed < 0:
        raise ValueError
    return completed <= maximum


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


# ASVS 5.0.0 references are related requirements, never a claim of full verification.
CHECKS = (
    Check(
        639,
        "8.2.2",
        "Compare each object grant with the subject's approved object list.",
        object_access,
    ),
    Check(
        668,
        "8.4.1",
        "Restrict all affected tenants to those permitted for this subject.",
        tenant_isolation,
    ),
    Check(
        863,
        "8.2.1",
        "Match the complete effective action set to the role policy.",
        role_actions,
    ),
    Check(
        359, "8.2.3", "Return only fields approved for the recipient.", private_fields
    ),
    Check(
        441,
        "8.3.3",
        "Limit delegated rights to the intersection of caller and service grants.",
        delegation,
    ),
    Check(
        424,
        "8.2.1",
        "Apply the same decision at every equivalent entry point.",
        alternate_routes,
    ),
    Check(
        281,
        "8.2.2",
        "Preserve or narrow permission bits when copying the resource.",
        permission_copy,
    ),
    Check(
        79,
        "1.2.1",
        "Apply HTML text encoding to the individual text component.",
        html_text,
    ),
    Check(
        83,
        "1.2.1",
        "Encode both quotes and markup in quoted ordinary HTML attributes.",
        html_attribute,
    ),
    Check(
        116,
        "1.2.2",
        "Percent-encode one query component using UTF-8 and no extra safe characters.",
        query_component,
    ),
    Check(
        129,
        "2.2.1",
        "Enforce zero-based indexing within the actual collection length.",
        index_range,
    ),
    Check(
        20, "2.2.1", "Enforce the declared inclusive numeric interval.", number_range
    ),
    Check(
        88,
        "1.2.5",
        "Keep the documented argument order and boundaries.",
        argument_vector,
    ),
    Check(
        89,
        "1.2.4",
        "Keep the qmark statement fixed and pass the expected arguments separately.",
        bound_query,
    ),
    Check(
        113, "1.3.3", "Reject line breaks in a single HTTP header value.", header_value
    ),
    Check(
        98,
        "5.3.2",
        "Restrict the PHP include list to approved canonical file identities.",
        php_includes,
    ),
    Check(
        493,
        None,
        "Declare the designated public instance field final or reduce its visibility.",
        java_critical_field,
    ),
    Check(
        500,
        None,
        "Declare the public static field final or reduce its visibility.",
        java_shared_field,
    ),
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
)
