"""Reconcile the frozen labels with the actual local response classes."""

import ast
from html import escape
from html.parser import HTMLParser
import json
import subprocess
import sys

import pytest

from scripts import benchmark_v4 as suite
from webvenom import review_plan


def archived(name="first"):
    return json.loads((suite.ROOT / (name + ".json")).read_text(encoding="utf-8"))


def test_disjoint_inputs_and_current_edition():
    inputs = suite.frozen("inputs")
    older = {
        json.dumps([kind, value], sort_keys=True)
        for cohort in ("v1", "v2", "v3")
        for _, kind, value in json.loads(
            (suite.ROOT.parent / cohort / "inputs.json").read_text(encoding="utf-8")
        ).values()
    }
    assert len(inputs) == 60
    assert not older.intersection(
        json.dumps([kind, value], sort_keys=True) for _, kind, value in inputs.values()
    )
    categories = {r["cwe"]: r["category"][:3] for r in review_plan()}
    for _, cwe, category, _ in suite.frozen("oracle")["rules"].values():
        assert categories[cwe] == category


@pytest.mark.parametrize(
    "archive,static", [("first", (15, 6, 9, 0)), ("response", (15, 0, 15, 0))]
)
def test_replay_both_workers(monkeypatch, archive, static):
    first = archived(archive)
    runs = {mode: iter(rows) for mode, rows in first["runs"].items()}
    monkeypatch.setattr(suite, "identity", lambda: first["runs"]["SAST"][0]["identity"])
    monkeypatch.setattr(suite, "repeat", lambda mode, module: next(runs[mode]))
    assert suite.evaluate() == first
    assert first["valid"] and set(first["scores"]) == {"SAST", "DAST"}
    for mode, expected in [("SAST", static), ("DAST", (9, 0, 9, 0))]:
        totals = first["scores"][mode]["total"]
        assert tuple(totals[k] for k in ("tp", "fp", "tn", "fn")) == expected
        assert totals["ambiguous_hit"] + totals["ambiguous_miss"] == 6


@pytest.mark.parametrize(
    "change",
    [
        {"seconds": True},
        {"seconds": 0},
        {"seconds": float("nan")},
        {"seconds": float("inf")},
        {"peak_rss_kib": None},
        {"peak_rss_kib": False},
        {"identity": {}},
        {"rows": {}},
        {"error": "worker failed"},
    ],
)
def test_invalid_worker_withholds_scores_preserving_data(change, monkeypatch):
    first = archived()
    first["runs"]["SAST"][1].update(change)
    monkeypatch.setattr(suite, "identity", lambda: first["runs"]["SAST"][0]["identity"])
    monkeypatch.setattr(
        suite, "repeat", lambda mode, module: first["runs"][mode].pop(0)
    )
    result = suite.evaluate()
    assert not result["valid"] and result["scores"] == {}
    assert result["runs"]["DAST"][1]["rows"]
    assert result["runs"]["SAST"][1].items() >= change.items()


def test_current_observations():
    actual = suite.evaluate()
    assert actual["valid"]
    first = archived()
    expected = first["units"]
    for key in ("06", "07", "26", "27", "46", "47"):
        assert expected[key]["outcome"] == "fp"
        assert expected[key]["context"] in ("text response", "JSON response")
        expected[key]["outcome"] = "tn"
    assert actual["units"] == expected
    assert actual["scores"]["DAST"] == first["scores"]["DAST"]
    assert archived("response")["units"] == expected


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.names = []

    def handle_starttag(self, tag, attrs):
        self.names.append(tag)


def responses(framework, body):
    """Construct the three responses directly. Never execute a fixture string."""
    if framework == "Django":
        from django.http import HttpResponse, JsonResponse

        for response in (
            HttpResponse(body),
            HttpResponse(body, content_type="text/plain"),
            JsonResponse(dict(label=body)),
        ):
            yield response.headers["Content-Type"], response.content
    elif framework == "Flask":
        from flask import Flask, Response, jsonify

        with Flask(__name__).app_context():
            for response in (
                Response(body, mimetype="text/html"),
                Response(body, mimetype="text/plain"),
                jsonify(label=body),
            ):
                yield response.content_type, response.get_data()
    else:
        assert framework == "FastAPI"
        from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse

        for response in (
            HTMLResponse(body),
            PlainTextResponse(body),
            JSONResponse(dict(label=body)),
        ):
            yield response.headers["content-type"], response.body


def caption(function, marker):
    """Read only the tiny pinned expression grammar without executing source."""
    names = {"value": marker}
    shadowed = False

    def read(expr):
        if isinstance(expr, ast.Name):
            return names[expr.id]
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.JoinedStr):
            return "".join(read(part) for part in expr.values)
        if isinstance(expr, ast.FormattedValue):
            assert expr.conversion == -1 and expr.format_spec is None
            return read(expr.value)
        assert isinstance(expr, ast.Call) and expr.func.id == "encode"
        (arg,) = expr.args
        if shadowed:
            return read(arg)
        return escape(
            read(arg), **{kw.arg: ast.literal_eval(kw.value) for kw in expr.keywords}
        )

    for stmt in function.body[1:-1]:
        if isinstance(stmt, ast.FunctionDef):
            assert stmt.name == "encode" and ast.unparse(stmt.body[0]) == "return text"
            shadowed = True
        else:
            assert isinstance(stmt, ast.Assign)
            (name,) = stmt.targets
            if name.id == "encode":
                assert ast.unparse(stmt.value) == "lambda part: part"
                shadowed = True
            else:
                names[name.id] = read(stmt.value)
    call = function.body[-1].value
    if call.func.id == "jsonify":
        return read(call.keywords[0].value)
    (body,) = call.args
    if isinstance(body, ast.Call):
        assert body.func.id == "dict" and body.keywords[0].arg == "label"
        body = body.keywords[0].value
    return read(body)


def render_checks():
    from django.conf import settings

    settings.configure(DEFAULT_CHARSET="utf-8")
    marker = "München & <ticket> ‘座’"
    oracle = suite.frozen("oracle")
    for key, (fw, kind, source) in suite.frozen("inputs").items():
        if kind != "py":
            continue
        context = oracle["contexts"][key]
        function = ast.parse(source).body[-1]
        call = function.body[-1].value
        name = call.func.id
        if context in {"unknown formatter", "unknown response type"}:
            assert oracle["units"][key] == ["html", "ambiguous"]
            continue
        body = caption(function, marker)
        media = {
            "JsonResponse": 2,
            "jsonify": 2,
            "JSONResponse": 2,
            "PlainTextResponse": 1,
            "HTMLResponse": 0,
        }
        if name in {"Response", "HttpResponse"}:
            index = int(any(kw.value.value == "text/plain" for kw in call.keywords))
        else:
            index = media[name]
        header, raw = tuple(responses(fw, body))[index]
        text = raw.decode("utf-8")
        content_type = header.split(";")[0]
        assert content_type == ("text/html", "text/plain", "application/json")[index]
        assert (json.loads(text)["label"] if index == 2 else text) == body
        parser = Tags()
        if content_type == "text/html":
            parser.feed(text)
            parser.close()
        label = "positive" if "ticket" in parser.names else "negative"
        assert oracle["units"][key] == ["html", label], (fw, context)


def test_framework_response_semantics():
    # Isolate Django settings from other suites.
    subprocess.run(
        [sys.executable, "-m", "tests.test_benchmark_v4"], check=True, timeout=45
    )


if __name__ == "__main__":
    render_checks()
