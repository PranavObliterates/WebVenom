"""Optional real runtime observations. No framework behavior is inferred from these tests."""

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from webvenom import verify_controls

FIXTURES = Path(__file__).parent / "fixtures" / "controls"


def test_java_field_modifiers():
    java = shutil.which("java")
    if not java:
        pytest.skip("Java source launcher unavailable")
    output = subprocess.check_output(
        [java, str(FIXTURES / "FieldProbe.java")], text=True, timeout=30
    )
    rows = {}
    for line in output.splitlines():
        name, *values = line.split()
        assert set(values) <= {"true", "false"}
        rows[name] = dict(
            zip(
                ("public", "static", "final"),
                (v == "true" for v in values),
                strict=True,
            )
        )
    result = verify_controls(
        "synthetic",
        {
            "java_critical_field": [rows["immutable"], rows["mutable"]],
            "java_shared_field": [rows["sharedConstant"], rows["sharedVariable"]],
        },
    )
    assert not result.incomplete
    assert [r.failed for r in result.control_results] == [(2,), (2,)]
    assert {f.cwe for f in result.findings} == {"CWE-493", "CWE-500"}


def test_php_included_files():
    php = shutil.which("php")
    if not php:
        pytest.skip("PHP CLI unavailable")
    output = subprocess.check_output(
        [php, "-n", str(FIXTURES / "includes.php")], text=True, timeout=15
    )
    actual = json.loads(output)
    assert actual == [str((FIXTURES / "label.php").resolve())]
    result = verify_controls(
        "synthetic",
        {
            "php_includes": [
                {
                    "approved_files": [str((FIXTURES / name).resolve())],
                    "included_files": actual,
                }
                for name in ("label.php", "includes.php")
            ]
        },
    )
    assert not result.incomplete
    assert result.control_results[0].failed == (2,)
    assert result.findings[0].cwe == "CWE-98"


@pytest.mark.parametrize("framework", ["flask", "django", "fastapi"])
@pytest.mark.parametrize("directive", ["private, no-store", "private"])
def test_response_observations(framework, directive):
    """Use real response classes and independent expectations. No listening sockets."""
    from webvenom import generate_json_report

    if framework == "flask":
        from flask import Flask, jsonify

        app = Flask(__name__)

        @app.get("/label")
        def label():
            return jsonify(city="sample"), 200, {"Cache-Control": directive}

        response = app.test_client().get("/label")
        fields = list(response.get_json())
    elif framework == "django":
        from django.http import HttpResponse

        response = HttpResponse(b'{"city":"sample"}', content_type="application/json")
        response.headers["Cache-Control"] = directive
        fields = list(json.loads(response.content))
    else:
        from fastapi import FastAPI
        from fastapi.responses import JSONResponse
        from fastapi.testclient import TestClient

        app = FastAPI()

        @app.get("/label")
        def label():
            return JSONResponse(
                {"city": "sample"}, headers={"Cache-Control": directive}
            )

        with TestClient(app) as client:
            response = client.get("/label")
        fields = list(response.json())

    assert response.status_code == 200
    result = verify_controls(
        framework,
        {
            "sensitive_cache": [{"cache_control": response.headers["Cache-Control"]}],
            "private_fields": [
                {"allowed_fields": ["city"], "disclosed_fields": fields}
            ],
        },
    )
    assert not result.incomplete
    assert [f["cwe"] for f in json.loads(generate_json_report(result))["findings"]] == (
        ["CWE-525"] if directive == "private" else []
    )


def test_python_rendering_and_binding():
    from django.utils.html import escape
    from markupsafe import escape as markup
    from sqlite3 import connect
    from urllib.parse import quote

    label = 'Dawn "A" & B'
    statement = "SELECT ?"
    params = [label]
    connection = connect(":memory:")
    try:
        assert connection.execute(statement, params).fetchone() == (label,)
    finally:
        connection.close()
    result = verify_controls(
        "example",
        {
            "bound_query": [
                dict(
                    template="SELECT ?",
                    statement=statement,
                    expected_args=[label],
                    bound_args=params,
                )
            ],
            "html_attribute": [dict(original=label, rendered=markup(label))],
            "html_text": [dict(original=label, rendered=escape(label))],
            "query_component": [dict(original=label, rendered=quote(label, safe=""))],
        },
    )
    assert not result.incomplete and not result.findings
