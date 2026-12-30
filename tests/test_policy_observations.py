"""Concrete local observations. No remote application or real identity."""

import os
import sqlite3
from contextlib import closing

import pytest

from webvenom import verify_controls


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX symlinks")
def test_link_target_identity(tmp_path):
    def identity(stat):
        return f"{stat.st_dev}:{stat.st_ino}"

    allowed = tmp_path / "allowed"
    other = tmp_path / "other"
    for target in (allowed, other):
        target.write_text("fixture")
    rows = []
    for index, target in enumerate((allowed, other)):
        link = tmp_path / str(index)
        link.symlink_to(target)
        with link.open() as stream:
            rows.append(
                dict(
                    allowed_target_ids=[identity(allowed.stat())],
                    opened_id=identity(os.fstat(stream.fileno())),
                    followed_link=link.is_symlink(),
                )
            )
    result = verify_controls("local", {"posix_link": rows})
    assert not result.incomplete and result.control_results[0].failed == (2,)


def test_row_access_and_transfer():
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE items (id TEXT PRIMARY KEY, owner TEXT)")
        db.executemany("INSERT INTO items VALUES (?, ?)", [("p", "old"), ("q", "new")])
        db.execute("UPDATE items SET owner = ? WHERE id = ?", ("new", "p"))
        (recorded,) = db.execute("SELECT owner FROM items WHERE id = 'p'").fetchone()
        grants, cases = [], []
        for actor, keys in [("old", []), ("new", ["p", "q"])]:
            result = db.execute(
                "SELECT id FROM items WHERE id = ? AND owner = ?", ("p", actor)
            )
            returned = [row[0] for row in result]
            if returned:
                grants.append(actor)
            cases.append(
                dict(requested_key="p", permitted_keys=keys, returned_keys=returned)
            )
        outcome = verify_controls(
            "local",
            {
                "primary_key": cases,
                "ownership_transfer": [
                    dict(
                        previous="old",
                        intended="new",
                        recorded=recorded,
                        owner_grants=grants,
                    )
                ],
            },
        )
        assert not outcome.incomplete and not outcome.findings


def test_inert_serialization_round_trips():
    import csv
    import io
    from html import escape
    from xml.etree import ElementTree as xml

    text = "A, B & <label>"
    buf = io.StringIO()
    csv.writer(buf).writerow([text])
    buf.seek(0)
    element = xml.Element("label")
    element.text = text
    decoded = xml.fromstring(xml.tostring(element))
    outcome = verify_controls(
        "local",
        {
            "xml_leaf": [
                dict(
                    original=text,
                    parsed_text=decoded.text,
                    child_count=len(decoded),
                    attribute_count=len(decoded.attrib),
                )
            ],
            "plain_fragment": [dict(original=text, fragment=escape(text))],
            "downstream_record": [
                dict(original=text, delimiter=",", decoded_fields=next(csv.reader(buf)))
            ],
        },
    )
    assert not outcome.incomplete and not outcome.findings


def test_offline_certificate_decisions():
    from ssl import cert_time_to_seconds

    end = cert_time_to_seconds("Jan  2 00:00:00 2020 GMT")
    rows = [
        dict(not_before=end - 86400, not_after=end, observed_at=t, accepted=True)
        for t in (end - 86401, end - 86400, end, end + 1)
    ]
    results = verify_controls(
        "fixture",
        {
            "certificate_window": rows,
            "revocation_policy": [
                dict(
                    status=status,
                    checked_at=1,
                    valid_until=5,
                    observed_at=t,
                    accepted=True,
                )
                for status, t in (("good", 4), ("unknown", 4), ("good", 5))
            ],
            "service_name": [
                dict(
                    expected_host="one.test",
                    dns_names=["one.test.extra"],
                    connected=True,
                )
            ],
        },
    )
    assert not results.incomplete
    assert {r.name: r.failed for r in results.control_results} == {
        "certificate_window": (1, 4),
        "service_name": (1,),
        "revocation_policy": (2, 3),
    }


def test_transaction_decisions_and_rollback():
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(
            "CREATE TABLE orders (revision INTEGER, quantity INTEGER CHECK(quantity > 0), price INTEGER)"
        )
        db.execute("INSERT INTO orders VALUES(4,1,50)")
        db.commit()
        changes = []
        for supplied in (3, 4):
            with db:
                cursor = db.execute(
                    "UPDATE orders SET revision=revision+1,quantity=2 WHERE revision=?",
                    (supplied,),
                )
                actual = db.execute("SELECT revision FROM orders").fetchone()[0]
                changes.append(
                    dict(
                        authoritative=4,
                        supplied=supplied,
                        committed_versions=[actual] if cursor.rowcount else [],
                    )
                )

        def snapshot():
            return [
                repr(row)
                for row in db.execute("SELECT * FROM orders ORDER BY revision")
            ]

        before = snapshot()
        with pytest.raises(sqlite3.IntegrityError), db:
            db.execute("UPDATE orders SET price=99")
            interim = snapshot()
            db.execute("UPDATE orders SET quantity=0")
        rev, qty, amount = db.execute(
            "SELECT revision,quantity,price*quantity FROM orders"
        ).fetchone()
        assert (rev, qty, amount) == (5, 2, 100)
        outcome = verify_controls(
            "local",
            {
                "state_version": changes,
                "rollback": [dict(before=before, interim=interim, after=snapshot())],
                "server_total": [
                    dict(
                        unit_price=50,
                        quantity=2,
                        submitted_total=99,
                        committed_total=amount,
                    )
                ],
                "booking_capacity": [dict(capacity=2, committed_quantities=[qty])],
            },
        )
        assert not outcome.incomplete and not outcome.findings


def test_local_artifact_identity(tmp_path):
    import hashlib

    path = tmp_path / "label.txt"
    rows = []
    for data, t in [(b"abc", 1), (b"abc", 3), (b"xyz", 1)]:
        path.write_bytes(data)
        rows.append(
            dict(
                manifest_sha256="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                observed_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                verified_at=t,
                activated_at=2,
            )
        )
    outcome = verify_controls("fixture", {"artifact_identity": rows})
    assert not outcome.incomplete and outcome.control_results[0].failed == (2, 3)


def test_structured_event_delivery():
    import io
    import json
    import logging

    stream = io.StringIO()
    logger = logging.Logger("fixture")
    logger.addHandler(logging.StreamHandler(stream))
    messages = ["a\nb", "c\rd"]
    for i, message in enumerate(messages):
        logger.info(json.dumps(dict(message=message, id=str(i))))
    records = stream.getvalue().splitlines()
    result = verify_controls(
        "fixture",
        {
            "log_boundaries": [
                dict(message=m, physical_record=r)
                for m, r in zip(messages, records, strict=True)
            ],
            "event_delivery": [
                dict(
                    expected_ids=["0", "1"],
                    delivered_ids=[json.loads(r)["id"] for r in records],
                )
            ],
        },
    )
    assert not result.incomplete and not result.findings


def test_configuration_variation_and_inert_doctype():
    from configparser import ConfigParser
    from xml.parsers import expat

    def accepts(data):
        parser = expat.ParserCreate()

        def reject(*_):
            raise ValueError("DTD disallowed")

        parser.StartDoctypeDeclHandler = reject
        try:
            parser.Parse(data, True)
        except ValueError:
            return False
        return True

    observed = []
    for n in (10, 20):
        config = ConfigParser()
        config.read_string(f"[local]\nlimit = {n}")
        observed.append(config.getint("local", "limit"))
    outcome = verify_controls(
        "fixture",
        {
            "config_variation": [dict(configured=[10, 20], observed=observed)],
            "dtd_disabled": [
                dict(
                    plain_accepted=accepts("<label/>"),
                    dtd_accepted=accepts("<!DOCTYPE label><label/>"),
                )
            ],
        },
    )
    assert not outcome.incomplete and not outcome.findings


@pytest.mark.parametrize("framework", ["flask", "django", "fastapi"])
def test_access_matrix_real_responses(framework):
    """Compare the actual decisions of a local read-only view to an external matrix."""
    from contextlib import ExitStack

    with ExitStack() as stack:
        if framework == "flask":
            from flask import Flask

            app = Flask(__name__)

            @app.get("/label")
            def label():
                return "sample"

            client = stack.enter_context(app.test_client())
        elif framework == "fastapi":
            from fastapi import FastAPI
            from fastapi.testclient import TestClient

            app = FastAPI()

            @app.get("/label")
            def label():
                return "sample"

            client = stack.enter_context(TestClient(app))
        else:
            import django
            from django.conf import settings
            from django.http import HttpResponse
            from django.test import Client, override_settings
            from django.urls import path
            from django.views.decorators.http import require_GET

            if not settings.configured:
                settings.configure(SECRET_KEY="synthetic-fixture", USE_I18N=False)
                django.setup()

            @require_GET
            def label(request):
                return HttpResponse("sample")

            class LocalUrls:
                urlpatterns = [path("label", label)]

            stack.enter_context(
                override_settings(
                    ROOT_URLCONF=LocalUrls, MIDDLEWARE=[], ALLOWED_HOSTS=["testserver"]
                )
            )
            client = Client()
        observed = {
            "read": client.get("/label").status_code,
            "write": client.post("/label").status_code,
        }
        assert observed == {"read": 200, "write": 405}
        decisions = dict(
            operations=["read", "write"],
            granted=[op for op, status in observed.items() if status == 200],
            denied=[op for op, status in observed.items() if status == 405],
        )
        result = verify_controls(
            framework,
            {
                "access_matrix": [
                    dict(allowed=["read"], **decisions),
                    dict(allowed=["write"], **decisions),
                ]
            },
        )
        assert not result.incomplete and result.control_results[0].failed == (2,)
