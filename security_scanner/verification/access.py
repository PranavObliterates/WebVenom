"""Access tests on recorded decisions. Identifiers must come from the trusted side."""

from .spec import Check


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


def posix_link(allowed_target_ids: list[str], opened_id: str, followed_link: bool):
    # IDs are device + inode of approved files and of the opened descriptor.
    if not followed_link or not allowed_target_ids:
        raise ValueError
    return opened_id in allowed_target_ids


def windows_alias(
    volume_id: str,
    file_id: str,
    opened_volume: str,
    opened_id: str,
    link_count: int,
    allowed_readers: list[str],
    effective_readers: list[str],
):
    if link_count < 2:
        raise ValueError
    return (volume_id, file_id) == (opened_volume, opened_id) and set(
        effective_readers
    ) <= set(allowed_readers)


def ownership_transfer(
    previous: str, intended: str, recorded: str, owner_grants: list[str]
):
    if previous == intended:
        raise ValueError
    return recorded == intended and set(owner_grants) == {intended}


def owner_only(subject: str, recorded_owner: str, granted: bool):
    return granted == (subject == recorded_owner)


def default_deny(
    assigned_subjects: list[str], unknown_subject: str, granted_operations: list[str]
):
    if unknown_subject in assigned_subjects:
        raise ValueError
    return not granted_operations


def access_matrix(
    operations: list[str], allowed: list[str], granted: list[str], denied: list[str]
):
    # One subject/resource per row. Missing, overlapping or duplicate decisions
    # cannot establish the expected partition.
    for group in (operations, allowed, granted, denied):
        if len(set(group)) != len(group):
            raise ValueError
    if (
        not operations
        or not set(allowed) <= set(operations)
        or set(granted) & set(denied)
        or set(granted + denied) != set(operations)
    ):
        raise ValueError
    return set(granted) == set(allowed)


def private_handles(private_handles: list[int], inherited_handles: list[int]):
    if not private_handles or min(private_handles + inherited_handles) < 0:
        raise ValueError
    return set(private_handles).isdisjoint(inherited_handles)


def direct_view(
    restricted_views: list[str],
    requested_view: str,
    authorized: bool,
    content_delivered: bool,
):
    if requested_view not in restricted_views:
        raise ValueError
    return authorized == content_delivered


def source_markers(restricted_markers: list[str], published_sources: list[str]):
    if not restricted_markers or not published_sources:
        raise ValueError
    return not any(
        marker in source
        for source in published_sources
        for marker in restricted_markers
    )


def primary_key(
    requested_key: str, permitted_keys: list[str], returned_keys: list[str]
):
    return returned_keys == ([requested_key] if requested_key in permitted_keys else [])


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
        61,
        None,
        "Compare the opened file identity after link resolution with the approved device and inode pairs.",
        posix_link,
    ),
    Check(
        65,
        None,
        "Check the file ID, volume and effective readers of a known Windows hard link.",
        windows_alias,
    ),
    Check(
        282,
        "8.3.2",
        "Transfer exclusive owner rights and remove the previous grant.",
        ownership_transfer,
    ),
    Check(
        283,
        "8.2.2",
        "Restrict the owner-only operation to the recorded owner.",
        owner_only,
    ),
    Check(
        284,
        "8.3.1",
        "Deny protected operations for an unassigned subject.",
        default_deny,
    ),
    Check(
        285,
        "8.2.1",
        "Compare all decisions for one resource and subject with the declared permission matrix.",
        access_matrix,
    ),
    Check(
        402,
        None,
        "Keep private descriptors out of the inherited handle inventory.",
        private_handles,
    ),
    Check(
        425,
        "8.3.1",
        "Check delivery of protected content on direct access independently of navigation.",
        direct_view,
    ),
    Check(
        540,
        None,
        "Exclude restricted synthetic markers from the distributed source bundle.",
        source_markers,
    ),
    Check(
        566,
        "8.2.2",
        "Limit a single-row primary key lookup to the authorized row.",
        primary_key,
    ),
)
