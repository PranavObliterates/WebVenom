"""Independent synthetic cases by category. Each row changes a specific decision."""

ACCESS = {
    "posix_link": (
        61,
        dict(allowed_target_ids=["1:2"], opened_id="1:2", followed_link=True),
        dict(opened_id="2:2"),
    ),
    "windows_alias": (
        65,
        dict(
            volume_id="V",
            file_id="7",
            opened_volume="V",
            opened_id="7",
            link_count=2,
            allowed_readers=["local"],
            effective_readers=["local"],
        ),
        dict(effective_readers=["external"]),
    ),
    "ownership_transfer": (
        282,
        dict(previous="a", intended="b", recorded="b", owner_grants=["b"]),
        dict(owner_grants=["a", "b"]),
    ),
    "owner_only": (
        283,
        dict(subject="a", recorded_owner="b", granted=False),
        dict(granted=True),
    ),
    "default_deny": (
        284,
        dict(assigned_subjects=["a"], unknown_subject="b", granted_operations=[]),
        dict(granted_operations=["read"]),
    ),
    "access_matrix": (
        285,
        dict(
            operations=["read", "write"],
            allowed=["read"],
            granted=["read"],
            denied=["write"],
        ),
        dict(granted=["read", "write"], denied=[]),
    ),
    "private_handles": (
        402,
        dict(private_handles=[5, 9], inherited_handles=[2]),
        dict(inherited_handles=[2, 9]),
    ),
    "direct_view": (
        425,
        dict(
            restricted_views=["file"],
            requested_view="file",
            authorized=False,
            content_delivered=False,
        ),
        dict(content_delivered=True),
    ),
    "source_markers": (
        540,
        dict(restricted_markers=["INTERNAL"], published_sources=["# greeting"]),
        dict(published_sources=["# INTERNAL data"]),
    ),
    "primary_key": (
        566,
        dict(requested_key="9", permitted_keys=["8"], returned_keys=[]),
        dict(returned_keys=["9"]),
    ),
}
AMBIGUOUS = [
    ("posix_link", dict(followed_link=False)),
    ("windows_alias", dict(link_count=1)),
    ("ownership_transfer", dict(previous="b")),
    ("default_deny", dict(unknown_subject="a")),
    ("access_matrix", dict(denied=[])),
    ("access_matrix", dict(denied=["write", "read"])),
    ("access_matrix", dict(allowed=["read", "read"])),
    ("private_handles", dict(private_handles=[-1])),
    ("direct_view", dict(restricted_views=[])),
    ("source_markers", dict(published_sources=[])),
]

INJECTION = {
    "downstream_record": (
        74,
        {"delimiter": ",", "original": "east,west", "decoded_fields": ["east,west"]},
        {"decoded_fields": ["east", "west"]},
    ),
    "equivalent_inputs": (
        76,
        {
            "representations": ["a b", "a%20b"],
            "canonical": "a b",
            "decoded": ["a b", "a b"],
            "accepted": [1, 1],
            "expected": True,
        },
        {"accepted": [1, 0]},
    ),
    "fixed_command": (
        77,
        {"approved_executable": "tool", "observed_executable": "tool", "shell": False},
        {"shell": True},
    ),
    "plain_fragment": (
        80,
        {"original": "<label>", "fragment": "&lt;label&gt;"},
        {"fragment": "<label>"},
    ),
    "element_identifier": (86, {"identifier": "item-1"}, {"identifier": "item 1"}),
    "ldap_filter_value": (
        90,
        {"original": "sample*", "encoded": "sample\\2A"},
        {"encoded": "sample*"},
    ),
    "xml_leaf": (
        91,
        {
            "original": "A & B",
            "parsed_text": "A & B",
            "child_count": 0,
            "attribute_count": 0,
        },
        {"child_count": 1},
    ),
    "one_line_record": (
        93,
        {"original": "one\ntwo", "record": "one two"},
        {"record": "one\ntwo"},
    ),
    "runtime_sources": (
        94,
        {"approved_ids": ["core"], "loaded_ids": ["core"]},
        {"loaded_ids": ["other"]},
    ),
    "expression_inputs": (
        95,
        {"external_fields": ["name"], "instruction_fields": ["template"]},
        {"instruction_fields": ["name"]},
    ),
    "generated_directives": (
        96,
        {"approved": ["import base"], "emitted": ["import base"]},
        {"emitted": ["import base", "import extra"]},
    ),
    "include_processing": (
        97,
        {"submitted_roots": ["public"], "include_enabled_roots": ["internal"]},
        {"include_enabled_roots": ["public"]},
    ),
    "resource_key": (
        99,
        {
            "keys": ["a", "b"],
            "resource_ids": ["1", "2"],
            "requested": "b",
            "resolved": ["2"],
        },
        {"resolved": ["1"]},
    ),
    "xml_required_fields": (
        112,
        {"required": ["a", "b"], "observed": ["a"], "admitted": False},
        {"admitted": True},
    ),
    "process_search": (
        114,
        {"approved_dirs": ["bin", "tools"], "effective_dirs": ["bin", "tools"]},
        {"effective_dirs": ["tools", "bin"]},
    ),
    "parser_agreement": (
        115,
        {"producer": ["a=1", "a=2"], "consumer": ["a=1", "a=2"]},
        {"consumer": ["a=2"]},
    ),
    "reserved_separator": (
        159,
        {"reserved": "|", "identifier": "p|q", "admitted": False},
        {"admitted": True},
    ),
    "class_dispatch": (
        470,
        {"approved_classes": ["Label"], "selected_class": "Label"},
        {"selected_class": "Note"},
    ),
    "resource_origin": (
        610,
        {"approved_origins": ["local"], "observed_chain": ["local"]},
        {"observed_chain": ["local", "other"]},
    ),
    "xpath_binding": (
        643,
        {
            "template": "item[$n]",
            "expression": "item[$n]",
            "variable": "n",
            "expected": "3",
            "bound": "3",
        },
        {"expression": "item[3]"},
    ),
    "response_type": (
        644,
        {"approved_media_type": "text/plain", "content_type": "Text/Plain"},
        {"content_type": "text/html"},
    ),
    "expression_template": (
        917,
        {"template": "name", "inputs": ["A", "B"], "expressions": ["name", "name"]},
        {"expressions": ["name", "B"]},
    ),
}
AMBIGUOUS += [
    ("downstream_record", {"delimiter": ";"}),
    ("equivalent_inputs", {"decoded": ["a b"]}),
    ("plain_fragment", {"original": "words"}),
    ("ldap_filter_value", {"original": "sample"}),
    ("xml_leaf", {"attribute_count": -1}),
    ("one_line_record", {"original": "sample"}),
    ("runtime_sources", {"loaded_ids": []}),
    ("expression_inputs", {"external_fields": []}),
    ("include_processing", {"submitted_roots": []}),
    ("resource_key", {"resource_ids": ["1"]}),
    ("xml_required_fields", {"required": []}),
    ("process_search", {"approved_dirs": []}),
    ("parser_agreement", {"producer": []}),
    ("reserved_separator", {"identifier": "p"}),
    ("class_dispatch", {"approved_classes": []}),
    ("resource_origin", {"observed_chain": []}),
    ("xpath_binding", {"variable": "x"}),
    ("response_type", {"approved_media_type": "text"}),
    ("expression_template", {"inputs": ["A", "A"]}),
]

AUTHENTICATION = {
    "empty_password_config": (258, {"length": 0, "enabled": False}, {"enabled": True}),
    "password_sources": (
        259,
        {"slots": ["db"], "providers": ["vault"], "approved": ["vault"]},
        {"providers": ["literal"]},
    ),
    "identity_proofs": (
        287,
        {"required": ["first", "second"], "verified": ["first"], "issued": False},
        {"issued": True},
    ),
    "entry_assurance": (
        288,
        {"channels": ["main", "backup"], "minimum": 2, "observed_minima": [2, 2]},
        {"observed_minima": [2, 1]},
    ),
    "alias_identity": (
        289,
        {"aliases": ["a", "b"], "expected_id": "id1", "resolved_ids": ["id1", "id1"]},
        {"resolved_ids": ["id1", "id2"]},
    ),
    "verified_subject": (
        290,
        {"claimed": "a", "verified": "b", "accepted": False},
        {"accepted": True},
    ),
    "address_only": (
        291,
        {"address_used": True, "independent_proofs": [], "authenticated": False},
        {"authenticated": True},
    ),
    "referrer_proof": (
        293,
        {"proof_headers": ["ReFeReR"], "authenticated": False},
        {"authenticated": True},
    ),
    "service_name": (
        297,
        {"expected_host": "one.test", "dns_names": ["ONE.test"], "connected": True},
        {"dns_names": ["two.test"]},
    ),
    "certificate_window": (
        298,
        {"not_before": 1, "not_after": 4, "observed_at": 4, "accepted": True},
        {"observed_at": 5},
    ),
    "revocation_policy": (
        299,
        {
            "status": "good",
            "checked_at": 1,
            "valid_until": 4,
            "observed_at": 3,
            "accepted": True,
        },
        {"status": "revoked"},
    ),
    "channel_readers": (
        300,
        {"sender": "a", "receiver": "b", "readers": ["b"]},
        {"readers": ["b", "other"]},
    ),
    "session_subject": (
        302,
        {"server_id": "one", "client_hint": "two", "session_id_subject": "one"},
        {"session_id_subject": "two"},
    ),
    "protocol_trace": (
        303,
        {
            "expected": ["request", "proof", "grant"],
            "observed": ["request", "proof", "grant"],
        },
        {"observed": ["proof", "request", "grant"]},
    ),
    "pre_session_steps": (
        304,
        {"required": ["proof"], "events": ["proof", "session"]},
        {"events": ["session", "proof"]},
    ),
    "provider_failure": (
        305,
        {
            "required_services": ["idp"],
            "failed_services": ["idp"],
            "issued_subjects": [],
        },
        {"issued_subjects": ["subject"]},
    ),
    "critical_operations": (
        306,
        {
            "critical": ["save"],
            "tested_anonymously": ["list", "save"],
            "completed": ["list"],
        },
        {"completed": ["save"]},
    ),
    "passwordless_primary": (
        309,
        {"passwordless_channels": ["a"], "password_enabled_channels": ["b"]},
        {"password_enabled_channels": ["a"]},
    ),
    "issuer_origin": (
        346,
        {
            "origins": ["site"],
            "presented": "site",
            "expected_issuer": "A",
            "observed_issuer": "A",
            "accepted": True,
        },
        {"observed_issuer": "B"},
    ),
    "reverse_lookup": (
        350,
        {"reverse_name": "a", "verified_names": [], "trusted": False},
        {"trusted": True},
    ),
    "message_source": (
        940,
        {
            "allowed_sources": ["a"],
            "message_source": "a",
            "authenticated_peer": "a",
            "accepted": True,
        },
        {"authenticated_peer": "b"},
    ),
    "message_destination": (
        941,
        {
            "audience": "a",
            "endpoint": "b",
            "actual_audience": "a",
            "delivered_to": ["b"],
        },
        {"delivered_to": ["b", "c"]},
    ),
    "step_up": (
        1390,
        {
            "required_tier": 2,
            "actual_tier": 2,
            "max_age": 10,
            "age": 9,
            "granted": True,
        },
        {"age": 10},
    ),
    "blocked_samples": (
        1391,
        {"weak_ids": ["w"], "tested_ids": ["w", "s"], "accepted_ids": ["s"]},
        {"accepted_ids": ["w"]},
    ),
    "initial_replacement": (
        1393,
        {"initial_generation": 1, "active_generation": 2, "activated": True},
        {"active_generation": 1},
    ),
}
AMBIGUOUS += [
    ("empty_password_config", {"length": -1}),
    ("password_sources", {"providers": []}),
    ("identity_proofs", {"required": []}),
    ("entry_assurance", {"observed_minima": [2]}),
    ("alias_identity", {"aliases": ["a", "a"]}),
    ("address_only", {"address_used": False}),
    ("referrer_proof", {"proof_headers": []}),
    ("service_name", {"dns_names": ["*.test"]}),
    ("certificate_window", {"not_before": 5}),
    ("revocation_policy", {"status": "unclear"}),
    ("channel_readers", {"sender": "b"}),
    ("session_subject", {"client_hint": "one"}),
    ("protocol_trace", {"expected": []}),
    ("pre_session_steps", {"events": ["proof"]}),
    ("provider_failure", {"failed_services": []}),
    ("critical_operations", {"tested_anonymously": ["list"]}),
    ("passwordless_primary", {"passwordless_channels": []}),
    ("issuer_origin", {"origins": []}),
    ("message_source", {"allowed_sources": []}),
    ("step_up", {"required_tier": 0}),
    ("blocked_samples", {"tested_ids": ["s"]}),
    ("initial_replacement", {"initial_generation": -1}),
]

DESIGN = {
    "storage_name": (
        73,
        {"submitted": "label", "assigned": "42", "stored": "42"},
        {"stored": "label"},
    ),
    "password_storage": (
        256,
        {"approved_profiles": ["managed"], "observed_profiles": ["managed"]},
        {"observed_profiles": ["plaintext"]},
    ),
    "provisioning": (
        266,
        {"role_permissions": ["read"], "granted": ["read"]},
        {"granted": ["read", "edit"]},
    ),
    "temporary_privilege": (
        269,
        {"temporary": ["edit"], "until": 5, "observed_at": 5, "effective": ["read"]},
        {"effective": ["edit"]},
    ),
    "account_retirement": (
        286,
        {"retired": ["a"], "enabled": ["b"], "session_owners": ["b"]},
        {"session_owners": ["a"]},
    ),
    "protected_assets": (
        311,
        {"sensitive": ["r"], "inventoried": ["r", "s"], "encrypted": ["r"]},
        {"encrypted": ["s"]},
    ),
    "persistence_markers": (
        312,
        {"marker": "LABEL", "records": ["entry"]},
        {"records": ["entry LABEL"]},
    ),
    "file_markers": (
        313,
        {"marker": "abc", "hex_files": ["646566"]},
        {"hex_files": ["616263"]},
    ),
    "primary_transport": (
        419,
        {"observed_schemes": ["https"]},
        {"observed_schemes": ["http", "https"]},
    ),
    "normalized_values": (
        436,
        {"layers": ["a", "b"], "values": ["5", "5"], "expected": "5"},
        {"values": ["5", "50"]},
    ),
    "message_boundaries": (
        444,
        {"front_lengths": [5, 7], "back_lengths": [5, 7]},
        {"back_lengths": [12]},
    ),
    "confirmation": (
        451,
        {
            "shown_recipient": "r",
            "shown_currency": "INR",
            "shown_amount": 50,
            "recipient": "r",
            "currency": "INR",
            "amount": 50,
        },
        {"amount": 51},
    ),
    "trusted_initializers": (
        454,
        {"approved_sources": ["local"], "effective_sources": ["local"]},
        {"effective_sources": ["request"]},
    ),
    "server_total": (
        472,
        {
            "unit_price": 50,
            "quantity": 2,
            "submitted_total": 99,
            "committed_total": 100,
        },
        {"committed_total": 99},
    ),
    "trust_promotion": (
        501,
        {"external": ["a"], "validated": ["a"], "trusted": ["a"]},
        {"validated": []},
    ),
    "credential_destinations": (
        522,
        {"permitted_services": ["a"], "recipients": ["a"]},
        {"recipients": ["a", "b"]},
    ),
    "persistent_cookie": (
        539,
        {"lifetime_seconds": 10, "sensitive": ["record"], "stored": ["theme"]},
        {"stored": ["record"]},
    ),
    "server_validation": (
        602,
        {"invalid": ["x"], "submitted_to_service": ["x", "y"], "committed": ["y"]},
        {"committed": ["x"]},
    ),
    "argument_units": (
        628,
        {
            "parameters": ["delay"],
            "required_units": ["ms"],
            "bound_parameters": ["delay"],
            "bound_units": ["ms"],
        },
        {"bound_units": ["s"]},
    ),
    "state_version": (
        642,
        {"authoritative": 5, "supplied": 4, "committed_versions": []},
        {"committed_versions": [5]},
    ),
    "file_type_agreement": (
        646,
        {
            "extensions": ["txt"],
            "media_types": ["text/plain"],
            "extension": "txt",
            "measured": "image/png",
            "accepted": False,
        },
        {"accepted": True},
    ),
    "compartment_access": (
        653,
        {"private_resources": ["a"], "evaluated": ["a", "b"], "reachable": ["b"]},
        {"reachable": ["a"]},
    ),
    "guarded_calls": (
        676,
        {"invocations": ["1", "2"], "guarded": ["2", "1"]},
        {"guarded": ["1"]},
    ),
    "decision_sources": (
        807,
        {"authoritative": ["role"], "decision_inputs": ["role"]},
        {"decision_inputs": ["hint"]},
    ),
    "frame_policy": (
        1021,
        {"enforced_csp": "default-src 'self'; frame-ancestors 'none'"},
        {"enforced_csp": "default-src 'self'"},
    ),
    "opener_isolation": (
        1022,
        {"untrusted_windows": ["w"], "observed_windows": ["w"], "with_opener": []},
        {"with_opener": ["w"]},
    ),
    "route_inventory": (
        1125,
        {"approved": ["home"], "enabled": ["home"]},
        {"enabled": ["home", "extra"]},
    ),
}
AMBIGUOUS += [
    ("storage_name", {"submitted": "42"}),
    ("password_storage", {"approved_profiles": ["plaintext"]}),
    ("temporary_privilege", {"observed_at": 4}),
    ("account_retirement", {"retired": []}),
    ("protected_assets", {"inventoried": []}),
    ("persistence_markers", {"records": []}),
    ("file_markers", {"hex_files": ["not hex"]}),
    ("primary_transport", {"observed_schemes": []}),
    ("normalized_values", {"layers": ["a", "a"]}),
    ("normalized_values", {"layers": ["a"], "values": ["5"]}),
    ("normalized_values", {"layers": ["a", "b"], "values": ["5"]}),
    ("message_boundaries", {"front_lengths": [0]}),
    ("confirmation", {"amount": -1}),
    ("trusted_initializers", {"effective_sources": []}),
    ("server_total", {"submitted_total": 100}),
    ("trust_promotion", {"external": []}),
    ("credential_destinations", {"recipients": []}),
    ("persistent_cookie", {"lifetime_seconds": 0}),
    ("server_validation", {"submitted_to_service": []}),
    ("argument_units", {"required_units": []}),
    ("state_version", {"authoritative": -1}),
    ("file_type_agreement", {"extensions": []}),
    ("compartment_access", {"evaluated": []}),
    ("guarded_calls", {"invocations": []}),
    ("decision_sources", {"decision_inputs": []}),
    ("frame_policy", {"enforced_csp": "a,b"}),
    ("opener_isolation", {"observed_windows": []}),
    ("route_inventory", {"enabled": []}),
]

CONFIGURATION = {
    "production_debug": (
        489,
        dict(
            components=["web", "worker"], inspected=["worker", "web"], debug_enabled=[]
        ),
        dict(debug_enabled=["worker"]),
    ),
    "secure_cookie": (
        614,
        dict(attributes=["Path=/", "Secure"]),
        dict(attributes=["Path=/Secure"]),
    ),
    "private_cookie": (
        1004,
        dict(attributes=["HTTPONLY", "SameSite=Strict"]),
        dict(attributes=[]),
    ),
    "config_variation": (
        547,
        {"configured": [10, 15], "observed": [10, 15]},
        {"observed": [10, 10]},
    ),
    "dtd_disabled": (
        776,
        {"plain_accepted": True, "dtd_accepted": False},
        {"dtd_accepted": True},
    ),
}
AMBIGUOUS += [
    ("config_variation", {"configured": [10, 10]}),
    ("dtd_disabled", {"plain_accepted": False}),
]

SUPPLY = {
    "component_sources": (
        1357,
        dict(
            inventory=["root@1", "leaf@2"],
            approved_sources=["first", "second"],
            observed_components=["leaf@2", "root@1"],
            observed_sources=["second", "first"],
        ),
        dict(observed_sources=["first", "second"]),
    ),
    "advertised_actions": (
        447,
        {"advertised": ["save"], "exercised": ["save"], "supported": ["save"]},
        {"supported": []},
    ),
    "component_support": (
        1104,
        {"release_date": "2026-01-01", "supported_through": "2026-01-01"},
        {"release_date": "2026-01-02"},
    ),
    "upgrade_path": (
        1329,
        {
            "inventory": ["a", "b"],
            "attempted": ["a", "b"],
            "updated": ["a"],
            "replaced": ["b"],
        },
        {"replaced": []},
    ),
}
AMBIGUOUS += [
    ("advertised_actions", {"exercised": []}),
    ("component_support", {"release_date": "2026-02-30"}),
    ("upgrade_path", {"attempted": ["a"]}),
]

PROTECTION = {
    "nonce_accounting": (
        323, dict(operations=4, unique_key_nonce_pairs=4, complete=True),
        dict(unique_key_nonce_pairs=3),
    ),
    "encryption_approval": (
        326, dict(approved_profile="alpha", effective_profile="alpha", valid_from=10,
                  expires_at=20, observed_at=10, revoked=False),
        dict(observed_at=20),
    ),
    "salt_management": (
        760, dict(records=4, provider_managed=4, overrides=0), dict(overrides=1),
    ),
    "generator_approval": (
        1241, dict(approved_provider="service", approved_version="1.2", active_provider="service",
                   active_version="1.2", fallback_used=False),
        dict(active_version="1.1"),
    ),
    "signature_admission": (
        347,
        dict(
            required_signer="publisher",
            observed_signer="publisher",
            required_profile="approved",
            observed_profile="approved",
            verified_version="v1",
            submitted_version="v1",
            validator_accepted=True,
            admitted=True,
        ),
        dict(validator_accepted=False),
    ),
    "password_profile": (
        261,
        {"required_profile": "p1", "effective_profile": "p1", "reversible": False},
        {"reversible": True},
    ),
    "trusted_chain": (
        296,
        {
            "trusted_anchor_ids": ["root"],
            "terminal_anchor_id": "root",
            "validator_accepted": True,
            "connected": True,
        },
        {"terminal_anchor_id": "other"},
    ),
    "transfer_protection": (
        319,
        {"required_ids": ["a"], "observed_ids": ["a", "b"], "secure_ids": ["a"]},
        {"secure_ids": ["b"]},
    ),
    "managed_key_sources": (
        321,
        {"slots": ["sign"], "providers": ["service"], "managed": ["service"]},
        {"providers": ["embedded"]},
    ),
    "peer_authentication": (
        322,
        {
            "peer_verified_at": 2,
            "established_at": 3,
            "intended_peer": "a",
            "verified_peer": "a",
        },
        {"peer_verified_at": 4},
    ),
    "provider_expiry": (
        324,
        {"activated_at": 1, "expires_at": 3, "operations_at": [1, 2]},
        {"operations_at": [3]},
    ),
    "protection_commit": (
        325,
        {"attempted": ["a", "b"], "completed": ["a"], "committed": ["a"]},
        {"committed": ["b"]},
    ),
    "hash_profiles": (
        328,
        {"approved": ["current"], "observed": ["current"]},
        {"observed": ["retired"]},
    ),
    "randomness_outage": (
        330,
        {"failed_request_ids": ["a"], "issued_request_ids": ["b"]},
        {"issued_request_ids": ["a"]},
    ),
    "output_length": (
        334,
        {"minimum_bytes": 20, "observed_lengths": [20, 21]},
        {"observed_lengths": [19]},
    ),
    "credential_channel": (
        523,
        {
            "required_hops": ["front", "back"],
            "observed_hops": ["front", "back"],
            "protected_hops": ["back", "front"],
        },
        {"protected_hops": ["front"]},
    ),
    "negotiated_profile": (
        757,
        {
            "preference": ["a", "b"],
            "peer_offers": ["b", "a"],
            "local_enabled": ["a", "b"],
            "selected": "a",
        },
        {"selected": "b"},
    ),
    "salt_required": (
        759,
        {"profile_ids": ["p"], "salted_profiles": ["p"]},
        {"salted_profiles": []},
    ),
    "encryption_padding": (
        780,
        {"operation": "rsa-encryption", "padding": "OAEP"},
        {"padding": "other"},
    ),
    "storage_cost": (
        916,
        {
            "required_profile": "p1",
            "actual_profile": "p1",
            "parameters": ["work", "memory"],
            "minima": [2, 3],
            "observed": [3, 3],
        },
        {"observed": [3, 2]},
    ),
    "provider_build": (
        1240,
        {"approved_builds": ["v2"], "selected_build": "v2"},
        {"selected_build": "v1"},
    ),
}
AMBIGUOUS += [
    ("trusted_chain", {"trusted_anchor_ids": []}),
    ("transfer_protection", {"observed_ids": []}),
    ("managed_key_sources", {"providers": []}),
    ("peer_authentication", {"established_at": -1}),
    ("provider_expiry", {"expires_at": 1}),
    ("protection_commit", {"attempted": []}),
    ("hash_profiles", {"observed": []}),
    ("randomness_outage", {"failed_request_ids": []}),
    ("output_length", {"observed_lengths": []}),
    ("credential_channel", {"observed_hops": ["front"]}),
    ("negotiated_profile", {"preference": []}),
    ("salt_required", {"profile_ids": []}),
    ("encryption_padding", {"operation": "other"}),
    ("storage_cost", {"observed": [3]}),
    ("provider_build", {"approved_builds": []}),
]

INTEGRITY = {
    "verified_records": (
        345,
        {"submitted": ["v1", "v2"], "verified": ["v1"], "accepted": ["v1"]},
        {"accepted": ["v2"]},
    ),
    "integrity_channels": (
        353,
        {"required": ["release"], "inventoried": ["release"], "enforced": ["release"]},
        {"enforced": []},
    ),
    "module_origin": (
        426,
        {"approved": ["lib"], "effective": ["lib"], "selected": "lib"},
        {"effective": ["extra", "lib"]},
    ),
    "directory_writers": (
        427,
        {"authorized_writers": ["owner"], "effective_writers": ["owner"]},
        {"effective_writers": ["owner", "other"]},
    ),
    "artifact_identity": (
        494,
        {
            "manifest_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "observed_sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "verified_at": 4,
            "activated_at": 5,
        },
        {
            "observed_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
    ),
    "validated_cookies": (
        565,
        {"received": ["a", "b"], "validated": ["a"], "consumed": ["a"]},
        {"consumed": ["b"]},
    ),
    "cookie_authority": (
        784,
        {
            "server_grants": ["read"],
            "cookie_grants": ["read", "edit"],
            "granted": ["read"],
        },
        {"granted": ["edit"]},
    ),
    "extension_manifest": (
        829,
        {
            "extensions": ["label"],
            "versions": ["1"],
            "loaded_name": "label",
            "loaded_version": "1",
        },
        {"loaded_version": "2"},
    ),
    "external_asset": (
        830,
        {
            "origins": ["cdn"],
            "actual_origin": "cdn",
            "approved_revision": "v1",
            "loaded_revision": "v1",
            "integrity_verified": True,
        },
        {"integrity_verified": False},
    ),
    "bound_fields": (
        915,
        {"writable": ["name"], "submitted": ["name", "role"], "changed": ["name"]},
        {"changed": ["role"]},
    ),
}
AMBIGUOUS += [
    ("verified_records", {"submitted": []}),
    ("integrity_channels", {"inventoried": []}),
    ("module_origin", {"effective": []}),
    ("artifact_identity", {"manifest_sha256": "short"}),
    ("validated_cookies", {"received": []}),
    ("cookie_authority", {"cookie_grants": []}),
    ("extension_manifest", {"versions": []}),
    ("external_asset", {"origins": []}),
    ("bound_fields", {"submitted": []}),
]

LOGGING_POLICY = {
    "log_boundaries": (
        117,
        {"message": "a\nb", "physical_record": '{"message":"a\\nb"}'},
        {"physical_record": "a\nb"},
    ),
    "event_delivery": (
        221,
        {"expected_ids": ["a", "b"], "delivered_ids": ["b", "a"]},
        {"delivered_ids": ["a", "a"]},
    ),
    "event_metadata": (
        223,
        {
            "required_fields": ["time", "actor"],
            "present_fields": ["actor", "time"],
            "empty_fields": [],
        },
        {"empty_fields": ["actor"]},
    ),
}
AMBIGUOUS += [
    ("log_boundaries", {"message": "plain"}),
    ("event_delivery", {"expected_ids": ["a", "a"]}),
    ("event_metadata", {"empty_fields": ["absent"]}),
]

EXCEPTIONS = {
    "handler_scope": (
        396, dict(caught_types=["builtins.ValueError"], approved_types=["builtins.ValueError"]),
        dict(caught_types=["builtins.Exception"]),
    ),
    "java_throws": (
        397, dict(declared_types=["java.io.IOException"], inventory_complete=True),
        dict(declared_types=["java.lang.Exception"]),
    ),
    "debug_markers": (
        215,
        {"restricted": ["LABEL"], "debug_records": ["trace"]},
        {"debug_records": ["trace LABEL"]},
    ),
    "missing_fields": (
        234,
        {"required": ["a", "b"], "supplied": ["a"], "rejected": True, "commits": 0},
        {"commits": 1},
    ),
    "extra_fields": (
        235,
        {
            "allowed": ["a"],
            "supplied": ["a", "b"],
            "applied": ["a"],
            "rejected": False,
            "strict": False,
        },
        {"applied": ["a", "b"]},
    ),
    "fault_boundary": (
        248,
        {"raised_ids": ["1"], "handled_ids": ["1"], "escaped_ids": []},
        {"handled_ids": [], "escaped_ids": ["1"]},
    ),
    "failed_results": (
        252,
        {"failed_ids": ["1"], "checked_ids": ["1"], "continued_ids": []},
        {"continued_ids": ["1"]},
    ),
    "privilege_transition": (
        274,
        {"required": ["write"], "effective": ["read"], "attempted_operations": []},
        {"attempted_operations": ["change"]},
    ),
    "permission_denial": (
        280,
        {"denied_transactions": ["a"], "committed_transactions": ["b"]},
        {"committed_transactions": ["a"]},
    ),
    "zero_denominator": (
        369,
        {
            "denominator": 0,
            "expected_error": "undefined",
            "status": "undefined",
            "results_written": 0,
        },
        {"results_written": 1},
    ),
    "unexpected_status": (
        394,
        {"allowed_statuses": [200, 201], "actual_status": 204, "committed": False},
        {"committed": True},
    ),
    "cleanup": (
        460,
        {"before": ["a"], "acquired": ["b"], "after": ["a"]},
        {"after": ["a", "b"]},
    ),
    "default_handler": (
        478,
        {
            "known": ["known"],
            "selector": "other",
            "default": "reject",
            "handlers": ["reject"],
        },
        {"handlers": []},
    ),
    "generic_server_error": (
        550,
        {"expected": "Error", "response": "Error", "status": 500},
        {"response": "More details"},
    ),
    "exception_detection": (
        754,
        {"exceptional_ids": ["1"], "observed_ids": ["1", "2"], "detected_ids": ["1"]},
        {"detected_ids": []},
    ),
    "rollback": (
        755,
        {"before": ["start"], "interim": ["changed"], "after": ["start"]},
        {"after": ["changed"]},
    ),
    "error_view": (
        756,
        {
            "expected_status": 404,
            "observed_status": 404,
            "expected_view": "custom",
            "rendered_view": "custom",
        },
        {"rendered_view": "default"},
    ),
}
AMBIGUOUS += [
    ("debug_markers", {"debug_records": []}),
    ("missing_fields", {"supplied": ["a", "b"]}),
    ("extra_fields", {"supplied": ["a"]}),
    ("fault_boundary", {"raised_ids": []}),
    ("failed_results", {"failed_ids": []}),
    ("privilege_transition", {"effective": ["write"]}),
    ("permission_denial", {"denied_transactions": []}),
    ("zero_denominator", {"denominator": 1}),
    ("unexpected_status", {"actual_status": 200}),
    ("cleanup", {"acquired": ["a"]}),
    ("default_handler", {"selector": "known"}),
    ("generic_server_error", {"status": 200}),
    ("exception_detection", {"observed_ids": []}),
    ("rollback", {"interim": ["start"]}),
    ("error_view", {"expected_status": 200}),
]

AMBIGUOUS += [
    ("nonce_accounting", {"operations": 0}),
    ("nonce_accounting", {"complete": False}),
    ("nonce_accounting", {"unique_key_nonce_pairs": 5}),
    ("encryption_approval", {"expires_at": 10}),
    ("salt_management", {"provider_managed": 5}),
    ("generator_approval", {"active_provider": " service"}),
    ("handler_scope", {"caught_types": ["Exception"]}),
    ("handler_scope", {"approved_types": []}),
    ("java_throws", {"inventory_complete": False}),
    ("java_throws", {"declared_types": ["Exception"]}),
]

OBSERVATIONS = {
    "model_rejection": (
        1174, dict(invalid_fields=["count"], errors=["count"], accepted=False, writes=0),
        dict(writes=1),
    ),
    "iv_policy": (
        329, dict(approved_profile="reviewed", active_profile="reviewed", provider_managed=True, override=False),
        dict(override=True),
    ),
    "generator_readiness": (332, dict(ready_at=2, first_issue_at=3), dict(first_issue_at=1)),
    "initialization_owner": (
        335, dict(approved_owner="service", effective_owner="service", manual_seed_calls=0),
        dict(manual_seed_calls=1),
    ),
    "restart_initialization": (
        336, dict(instances=["first", "second"], epochs=["a", "b"]), dict(epochs=["a", "a"]),
    ),
    "seed_sources": (
        337, dict(approved_sources=["platform"], observed_sources=["platform"], fallback_used=False),
        dict(observed_sources=["other"]),
    ),
    "identifier_access": (
        340, dict(approved_service="id", active_service="id", owner_allowed=True, other_allowed=False),
        dict(other_allowed=True),
    ),
    "form_validation": (
        103, dict(required_fields=["a", "b"], validated_fields=["b", "a"], skipped=[]),
        dict(validated_fields=["a"], skipped=["b"]),
    ),
    "form_hierarchy": (
        104, dict(approved_bases=["demo.Validated"], superclasses=["demo.Validated", "java.lang.Object"]),
        dict(superclasses=["java.lang.Object"]),
    ),
    "hibernate_binding": (
        564, dict(approved_template="Q1", executed_template="Q1", required_names=["id"], bound_names=["id"]),
        dict(bound_names=[]),
    ),
    "memory_lifetime": (
        316, dict(acquired_at=1, cleared_at=5, max_lifetime=4, included_in_dump=False), dict(cleared_at=6),
    ),
    "container_lifecycle": (
        382, dict(handled_requests=3, exit_requests=0, instance_survived=True), dict(exit_requests=1),
    ),
    "published_interface": (
        656, dict(authorized=False, allowed_before=False, allowed_after=False), dict(allowed_after=True),
    ),
    "invariant_tests": (
        657, dict(required=["i"], owned=["i"], executed=["i"], passed=["i"]), dict(owned=[]),
    ),
    "component_export": (
        926, dict(allowed=True, exported=True, required_permissions=["read"], enforced_permissions=["read"]),
        dict(enforced_permissions=[]),
    ),
    "native_null_contract": (
        476, dict(null_cases=["n"], rejected=["n"], dereferenced=[]), dict(dereferenced=["n"]),
    ),
    "switch_path": (
        484, dict(expected_labels=["case1"], visited_labels=["case1"]), dict(visited_labels=["case1", "case2"]),
    ),
    "fault_recovery": (
        703, dict(expected_faults=["timeout"], observed_faults=["timeout"],
                  recovered=["timeout"], unexpected_writes=[]),
        dict(unexpected_writes=["timeout"]),
    ),
}

AMBIGUOUS += [
    ("model_rejection", {"writes": -1}),
    ("model_rejection", {"invalid_fields": []}),
    ("iv_policy", {"active_profile": " padded"}),
    ("generator_readiness", {"first_issue_at": 2}),
    ("initialization_owner", {"manual_seed_calls": -1}),
    ("restart_initialization", {"epochs": ["a"]}),
    ("seed_sources", {"approved_sources": []}),
    ("identifier_access", {"owner_allowed": 1}),
    ("form_validation", {"skipped": ["a"]}),
    ("form_hierarchy", {"superclasses": []}),
    ("hibernate_binding", {"required_names": ["id", "id"]}),
    ("memory_lifetime", {"cleared_at": 0}),
    ("container_lifecycle", {"handled_requests": 0}),
    ("published_interface", {"authorized": 0}),
    ("invariant_tests", {"executed": []}),
    ("component_export", {"allowed": False}),
    ("native_null_contract", {"rejected": ["unexpected"]}),
    ("switch_path", {"visited_labels": []}),
    ("fault_recovery", {"recovered": ["unexpected"]}),
]
