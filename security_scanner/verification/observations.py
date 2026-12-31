"""Policy checks on synthetic receipts supplied by trusted application tests.

These compare observations. They never load a target, generate key material,
infer entropy from samples, or inspect another process.
"""
from .spec import Check, distinct_ids


def _inventory(*groups):
    if not all(groups):
        raise ValueError
    distinct_ids(*groups)


def model_rejection(invalid_fields: list[str], errors: list[str], accepted: bool, writes: int):
    _inventory(invalid_fields)
    distinct_ids(errors)
    if writes < 0:
        raise ValueError
    return set(invalid_fields) <= set(errors) and not accepted and writes == 0


def iv_policy(approved_profile: str, active_profile: str, provider_managed: bool, override: bool):
    distinct_ids([approved_profile], [active_profile])
    return active_profile == approved_profile and provider_managed and not override


def generator_readiness(ready_at: int, first_issue_at: int):
    # Sequence numbers from a single monotonic event stream.
    if min(ready_at, first_issue_at) < 0 or ready_at == first_issue_at:
        raise ValueError
    return ready_at < first_issue_at


def initialization_owner(approved_owner: str, effective_owner: str, manual_seed_calls: int):
    distinct_ids([approved_owner], [effective_owner])
    if manual_seed_calls < 0:
        raise ValueError
    return approved_owner == effective_owner and manual_seed_calls == 0


def restart_initialization(instances: list[str], epochs: list[str]):
    # Opaque provider initialization receipt IDs, never seeds or derived outputs.
    _inventory(instances)
    if len(instances) < 2 or len(instances) != len(epochs) or any(e.strip() != e for e in epochs):
        raise ValueError
    return len(set(epochs)) == len(instances)


def seed_sources(approved_sources: list[str], observed_sources: list[str], fallback_used: bool):
    _inventory(approved_sources, observed_sources)
    return not fallback_used and set(observed_sources) <= set(approved_sources)


def identifier_access(approved_service: str, active_service: str, owner_allowed: bool, other_allowed: bool):
    distinct_ids([approved_service], [active_service])
    return approved_service == active_service and owner_allowed and not other_allowed


def form_validation(required_fields: list[str], validated_fields: list[str], skipped: list[str]):
    _inventory(required_fields)
    distinct_ids(validated_fields, skipped)
    if set(validated_fields).intersection(skipped):
        raise ValueError
    return set(required_fields) <= set(validated_fields)


def form_hierarchy(approved_bases: list[str], superclasses: list[str]):
    _inventory(approved_bases, superclasses)
    return bool(set(approved_bases).intersection(superclasses))


def hibernate_binding(approved_template: str, executed_template: str,
                      required_names: list[str], bound_names: list[str]):
    _inventory(required_names)
    distinct_ids(bound_names)
    return approved_template == executed_template and set(required_names) == set(bound_names)


def memory_lifetime(acquired_at: int, cleared_at: int, max_lifetime: int, included_in_dump: bool):
    if acquired_at < 0 or cleared_at < acquired_at or max_lifetime < 0:
        raise ValueError
    return cleared_at - acquired_at <= max_lifetime and not included_in_dump


def container_lifecycle(handled_requests: int, exit_requests: int, instance_survived: bool):
    if handled_requests <= 0 or exit_requests < 0:
        raise ValueError
    return exit_requests == 0 and instance_survived


def published_interface(authorized: bool, allowed_before: bool, allowed_after: bool):
    # Exercise the same subject and operation before and after disclosure.
    return allowed_before == allowed_after == authorized


def invariant_tests(required: list[str], owned: list[str], executed: list[str], passed: list[str]):
    _inventory(required)
    distinct_ids(owned, executed, passed)
    if not set(passed) <= set(executed):
        raise ValueError
    return set(required) <= set(owned).intersection(passed)


def component_export(allowed: bool, exported: bool, required_permissions: list[str],
                     enforced_permissions: list[str]):
    distinct_ids(required_permissions, enforced_permissions)
    if not allowed and required_permissions:
        raise ValueError
    return allowed == exported and set(required_permissions) <= set(enforced_permissions)


def native_null_contract(null_cases: list[str], rejected: list[str], dereferenced: list[str]):
    _inventory(null_cases)
    distinct_ids(rejected, dereferenced)
    if not set(rejected + dereferenced) <= set(null_cases):
        raise ValueError
    return not dereferenced and set(null_cases) == set(rejected)


def switch_path(expected_labels: list[str], visited_labels: list[str]):
    _inventory(expected_labels)
    if not visited_labels or any(v.strip() != v for v in visited_labels):
        raise ValueError
    return expected_labels == visited_labels


def fault_recovery(expected_faults: list[str], observed_faults: list[str],
                   recovered: list[str], unexpected_writes: list[str]):
    _inventory(expected_faults, observed_faults)
    distinct_ids(recovered, unexpected_writes)
    if not set(recovered + unexpected_writes) <= set(observed_faults):
        raise ValueError
    return set(expected_faults) == set(observed_faults) == set(recovered) and not unexpected_writes


CHECKS = (
    Check(1174, None, "Reject invalid ASP.NET models before changes and report all invalid fields.", model_rejection),
    Check(329, None, "Use the independently approved provider-managed IV profile without overrides.", iv_policy),
    Check(332, None, "Require provider readiness before issuance in each startup trace.", generator_readiness),
    Check(335, None, "Delegate initialization to the approved provider without application seed calls.", initialization_owner),
    Check(336, None, "Require distinct provider initialization receipts across restarts.", restart_initialization),
    Check(337, None, "Use only approved initialization sources with no fallback.", seed_sources),
    Check(340, None, "Use the approved ID service and enforce object ownership separately.", identifier_access),
    Check(103, None, "Exercise every required field in Struts form validation.", form_validation),
    Check(104, None, "Confirm a trusted validation base in the Java form superclass chain.", form_hierarchy),
    Check(564, None, "Match the approved Hibernate template and all named bindings.", hibernate_binding),
    Check(316, None, "Bound sensitive buffer lifetime and exclude the buffer from diagnostics.", memory_lifetime),
    Check(382, None, "Keep process termination under container control.", container_lifecycle),
    Check(656, None, "Enforce the same access policy when interface details are public.", published_interface),
    Check(657, None, "Assign each design invariant an owner and a passing regression test.", invariant_tests),
    Check(926, None, "Match resolved Android component exports and required permissions.", component_export),
    Check(476, None, "Require recorded rejection of each null input before any native access.", native_null_contract),
    Check(484, None, "Match the exact intended switch path, including approved continuations.", switch_path),
    Check(703, None, "Reconcile every expected fault with recovery and independent write observations.", fault_recovery),
)
