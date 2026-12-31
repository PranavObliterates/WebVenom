"""Application policy regression cases. Assertions use declared fixture outcomes."""

import pytest

from webvenom import verify_controls
from tests.test_controls import CASES


def check_case(key, expected, **change):
    row = CASES[key][1] | change
    original = repr(row)
    result = verify_controls("fixture", {key: [row]})
    assert repr(row) == original
    (outcome,) = result.control_results
    assert outcome.state == expected
    assert result.incomplete == (expected == "incomplete")
    assert bool(result.findings) == (expected == "mismatch")
    assert outcome.evaluated == int(expected != "incomplete")


@pytest.mark.parametrize(
    "header,expected",
    [
        ("max-age=0, NO-store", "matched"),
        ("no-cache", "mismatch"),
        ("no-store, no-store=invalid", "incomplete"),
        ("no-store=1", "incomplete"),
        ("no-store,No-Store", "incomplete"),
        ("no-store,,private", "incomplete"),
        ("no-store,extension=abc", "matched"),
        ("no-store\u00a0", "incomplete"),
    ],
)
def test_design_cache(header, expected):
    check_case("sensitive_cache", expected, cache_control=header)


def test_design_distinct_decisions():
    check_case(
        "password_storage",
        "incomplete",
        approved_profiles=["Plaintext"],
        observed_profiles=["Plaintext"],
    )
    check_case(
        "normalized_values",
        "incomplete",
        layers=["front", "front", "back"],
        values=["5"] * 3,
    )
    check_case("guarded_calls", "incomplete", guarded=["1", "1", "2"])
    check_case("guarded_calls", "incomplete", guarded=["1", "2", "extra"])
    check_case(
        "argument_units",
        "incomplete",
        parameters=["delay", "delay"],
        required_units=["s", "ms"],
    )
    check_case("trust_promotion", "incomplete", validated=["a", "a"])
    check_case("workflow", "mismatch", committed_steps=["begin", "begin", "end"])
    check_case(
        "booking_capacity", "mismatch", capacity=2, committed_quantities=[1, 1, 1]
    )


def test_integrity_ambiguous_receipts():
    check_case("verified_records", "incomplete", accepted=["v1", "v1"])
    check_case("verified_records", "incomplete", verified=["v1", "v1"])
    check_case("verified_records", "mismatch", accepted=["v2"])
    check_case("verified_records", "matched", accepted=[])
    check_case("validated_cookies", "incomplete", received=["a", "a"])
    check_case("bound_fields", "incomplete", submitted=["name", "name"])
    check_case("integrity_channels", "incomplete", inventoried=["release", " release"])
    check_case("artifact_identity", "incomplete", verified_at=5, activated_at=5)
    check_case("artifact_identity", "mismatch", verified_at=6, activated_at=5)
    check_case("artifact_identity", "matched", verified_at=4, activated_at=5)


@pytest.mark.parametrize(
    "attributes",
    [
        ["Secure", "secure"],
        ["Secure=false"],
        ["HttpOnly=true"],
        ["Secure; Path=/"],
        ["Path="],
        ["Secure\n"],
        ["Sécure"],
        ["Secure flag"],
    ],
)
def test_ambiguous_cookie_flags(attributes):
    check_case("secure_cookie", "incomplete", attributes=attributes)


def test_real_response_attributes_and_production_inventory():
    from flask import Flask

    app = Flask(__name__)
    check_case("production_debug", "incomplete", inspected=["web"])
    check_case("production_debug", "incomplete", debug_enabled=["undeclared"])
    check_case(
        "production_debug",
        "matched",
        components=["web"],
        inspected=["web"],
        debug_enabled=["web"] if app.debug else [],
    )
    for secure, private in [(True, False), (False, True), (True, True), (False, False)]:
        response = app.response_class()
        response.set_cookie("label", "fixture", secure=secure, httponly=private)
        attrs = response.headers["Set-Cookie"].split(";")[1:]
        for name, flag in (("secure_cookie", secure), ("private_cookie", private)):
            check_case(name, "matched" if flag else "mismatch", attributes=attrs)


@pytest.mark.parametrize(
    "name,change",
    [
        ("server_validation", {"committed": ["y", "y"]}),
        ("trust_promotion", {"validated": ["a", "unrelated"]}),
        ("compartment_access", {"evaluated": ["a", "a", "b"]}),
        ("decision_sources", {"authoritative": ["a", "a"]}),
        ("opener_isolation", {"with_opener": ["b", "b"]}),
        ("route_inventory", {"enabled": ["web", "web"]}),
        ("module_origin", {"approved": ["approved", "approved"]}),
        ("directory_writers", {"effective_writers": ["service", "service"]}),
        ("cookie_authority", {"granted": ["read", "read"]}),
        ("extension_manifest", {"versions": ["v1 "]}),
        ("external_asset", {"origins": ["cdn", "cdn"]}),
        ("config_variation", {"configured": [10, 20, 10], "observed": [10, 20, 10]}),
        ("production_debug", {"inspected": ["web", "worker", "web"]}),
        ("private_cookie", {"attributes": ["HttpOnly", "Path"]}),
        ("secure_cookie", {"attributes": ["Secure", "Partitioned=false"]}),
        ("secure_cookie", {"attributes": ["Secure", "Path=/\x00"]}),
    ],
)
def test_unusable_evidence(name, change):
    check_case(name, "incomplete", **change)


def test_persisted_state_and_versions_after_rollback(tmp_path):
    from contextlib import closing
    import sqlite3

    path = tmp_path / "demo.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE records(id TEXT PRIMARY KEY, version INTEGER)")
        with db:
            db.execute("INSERT INTO records VALUES ('y', 1)")
        with pytest.raises(sqlite3.IntegrityError), db:
            db.execute("INSERT INTO records VALUES ('x', 1)")
            db.execute("UPDATE records SET version=2 WHERE id='y'")
            db.execute("INSERT INTO records VALUES ('y', 2)")
    with closing(sqlite3.connect(path)) as reader:
        saved = reader.execute("SELECT id, version FROM records").fetchall()
    assert saved == [("y", 1)]
    check_case("server_validation", "matched", committed=[name for name, _ in saved])
    check_case(
        "verified_records",
        "matched",
        submitted=["y:1", "y:2"],
        verified=["y:1"],
        accepted=[f"{name}:{version}" for name, version in saved],
    )


@pytest.mark.parametrize(
    "template",
    [
        "SELECT '?'",
        'SELECT "?"',
        "SELECT [?]",
        "SELECT `?`",
        "SELECT 1 -- ?",
        "SELECT 1 /* ? */",
        "SELECT ?1",
        "SELECT :label, ?",
        "SELECT ?, @label",
        "SELECT ?; SELECT 2",
        "SELECT ?\x00",
        "SELECT $label, ?",
        "SELECT ??",
    ],
)
def test_exclude_ambiguous_qmark_templates(template):
    check_case("bound_query", "incomplete", template=template, statement=template)


def test_binding_order_and_repeated_values():
    from contextlib import closing
    import sqlite3

    template = "SELECT ?, ?, ?"
    expected = ["x", "y", "x"]
    with closing(sqlite3.connect(":memory:")) as db:
        for args, state in [(expected, "matched"), (["x", "x", "y"], "mismatch")]:
            assert list(db.execute(template, args).fetchone()) == args
            check_case(
                "bound_query",
                state,
                template=template,
                statement=template,
                expected_args=expected,
                bound_args=args,
            )
    check_case(
        "expression_template",
        "incomplete",
        inputs=["a", "b", "a"],
        expressions=["name"] * 3,
    )
    check_case("expression_inputs", "incomplete", external_fields=["name", "name"])
    check_case("runtime_sources", "incomplete", approved_ids=["x", "x"])
    check_case("include_processing", "incomplete", submitted_roots=["x", "x"])
    check_case("parser_agreement", "matched", producer=["a", "a"], consumer=["a", "a"])


@pytest.mark.parametrize(
    "change",
    [
        {"inventory": []},
        {"inventory": ["root@1", "root@1"]},
        {"approved_sources": ["one"]},
        {"observed_components": ["root@1"], "observed_sources": ["first"]},
        {"observed_components": ["root@1", "root@1"]},
        {"observed_sources": ["one"]},
        {"observed_sources": ["second ", "first"]},
    ],
)
def test_incomplete_sources(change):
    check_case("component_sources", "incomplete", **change)


def test_component_inventory_has_closed_scope():
    check_case(
        "component_sources",
        "matched",
        approved_sources=["same", "same"],
        observed_sources=["same", "same"],
    )
    check_case(
        "component_sources",
        "mismatch",
        observed_components=["root@1", "leaf@2", "other@3"],
        observed_sources=["first", "second", "first"],
    )
    check_case("advertised_actions", "incomplete", exercised=["save", "save"])
    check_case("advertised_actions", "incomplete", exercised=["save", "extra"])
    check_case("upgrade_path", "incomplete", updated=["a", "b"], replaced=["b"])
    check_case("upgrade_path", "incomplete", updated=["a", "a"])
    check_case(
        "upgrade_path", "incomplete", attempted=["a", "b", "c"], updated=["a", "c"]
    )
    check_case("upgrade_path", "incomplete", replaced=["foreign"])
    check_case("upgrade_path", "matched", updated=[], replaced=["b", "a"])
    check_case("upgrade_path", "mismatch", updated=[], replaced=["b"])


def test_local_distribution_metadata_preserves_component_source_pairs(tmp_path):
    import json
    from importlib.metadata import distributions

    # Synthetic direct URL records. Read metadata only, without installation.
    for name, version, source in [("root", "1", "first"), ("leaf", "2", "second")]:
        folder = tmp_path / f"{name}-{version}.dist-info"
        folder.mkdir()
        (folder / "METADATA").write_text(
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        )
        (folder / "direct_url.json").write_text(
            json.dumps(
                {
                    "url": (tmp_path / source).as_uri(),
                    "dir_info": {},
                }
            )
        )
    approved = [(tmp_path / s).as_uri() for s in ("first", "second")]
    pairs = sorted(
        (
            f"{d.metadata['Name']}@{d.version}",
            json.loads(d.read_text("direct_url.json"))["url"],
        )
        for d in distributions(path=[str(tmp_path)])
    )
    assert pairs == [("leaf@2", approved[1]), ("root@1", approved[0])]
    components, sources = map(list, zip(*pairs))
    check_case(
        "component_sources",
        "matched",
        approved_sources=approved,
        observed_components=components,
        observed_sources=sources,
    )
    check_case(
        "component_sources",
        "mismatch",
        approved_sources=approved,
        observed_components=components,
        observed_sources=sources[::-1],
    )
