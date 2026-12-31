"""Recheck the rendering labels without importing scanner rules or executing fixtures."""

import ast
from collections import Counter
from html import escape
from html.parser import HTMLParser
import json

import pytest

from scripts import benchmark_v3 as suite
from scripts.benchmark_v2 import evaluate_cohort


class Structure(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, tuple(name for name, _ in attrs)))

    def handle_endtag(self, tag):
        self.tags.append(("/" + tag, ()))


def structure(function, sample):
    # Interpret only the fixed expression grammar. The first assignment reads
    # the sole input. The local shadow in these fixtures is an identity function.
    values = {"data": sample}
    shadow = False

    def render(expr):
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.Name):
            return values[expr.id]
        if isinstance(expr, ast.FormattedValue):
            assert expr.conversion == -1 and expr.format_spec is None
            return render(expr.value)
        if isinstance(expr, ast.JoinedStr):
            return "".join(map(render, expr.values))
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return render(expr.left) + render(expr.right)
        assert isinstance(expr, ast.Call)
        assert ast.unparse(expr.func) in {"escape", "codepoints.escape"}
        (arg,) = expr.args
        if shadow:
            return render(arg)
        return escape(
            render(arg), **{kw.arg: ast.literal_eval(kw.value) for kw in expr.keywords}
        )

    for stmt in function.body[1:-1]:
        if isinstance(stmt, ast.FunctionDef):
            assert stmt.name == "escape" and ast.unparse(stmt.body[0]) == "return s"
            shadow = True
        else:
            assert isinstance(stmt, ast.Assign)
            values[stmt.targets[0].id] = render(stmt.value)
    parser = Structure()
    parser.feed(render(function.body[-1].value))
    parser.close()
    return parser.tags


def test_independent_structural_oracle():
    inputs, oracle = suite.frozen("inputs"), suite.frozen("oracle")
    counts = Counter()
    old = {
        source
        for v in ("v1", "v2")
        for _, kind, source in json.loads(
            (suite.ROOT.parent / v / "inputs.json").read_text()
        ).values()
        if kind == "py"
    }
    for key, (framework, kind, text) in inputs.items():
        assert kind == "py" and text not in old
        function = ast.parse(text).body[-1]
        if any(
            isinstance(n, ast.Name) and n.id == "transform" for n in ast.walk(function)
        ):
            label = "ambiguous"
        else:
            normal = structure(function, "blue")
            markers = ["a b", "a' b='c", 'a" b="c', "<i>blue</i>", "blue & gold"]
            changed = any(structure(function, sample) != normal for sample in markers)
            label = "positive" if changed else "negative"
        assert oracle["units"][key] == ["html", label]
        counts[framework, label] += 1
    assert counts == Counter(
        {
            (fw, label): n
            for fw in ("Django", "Flask", "FastAPI")
            for label, n in (("positive", 9), ("negative", 7), ("ambiguous", 2))
        }
    )


@pytest.mark.parametrize("file,fp,tn", [("before", 18, 3), ("first", 0, 21)])
def test_archived_arithmetic_and_raw_replay(file, fp, tn):
    result = json.loads((suite.ROOT / (file + ".json")).read_text())
    runs = result["runs"]["SAST"]
    assert result["valid"] and result["pins"] == suite.PINS
    assert len(runs) == 2 and runs[0]["rows"] == runs[1]["rows"]
    assert runs[0]["classifier"] == runs[1]["classifier"]
    it = iter(runs)
    replay = evaluate_cohort(
        suite.frozen("inputs"),
        suite.frozen("oracle"),
        suite.PINS,
        ("SAST",),
        lambda mode: next(it),
    )
    score = result["scores"]["SAST"]["total"]
    assert replay["scores"]["SAST"]["total"] == score
    assert (score["tp"], score["fp"], score["tn"], score["fn"]) == (27, fp, tn, 0)
    assert score["scored"] == 48 and score["ambiguous_hit"] == 6
    assert score["precision"] == 27 / (27 + fp) and score["recall"] == 1
    assert score["fpr"] == fp / 21 and score["f1"] == 54 / (54 + fp)
    contexts = suite.frozen("oracle")["contexts"]
    for key, row in replay["units"].items():
        assert result["units"][key] == row | {"context": contexts[key]}


def test_no_score_after_source_substitution(monkeypatch):
    saved = json.loads((suite.ROOT / "first.json").read_text())
    wrong = dict(saved["runs"]["SAST"][0], classifier={})
    monkeypatch.setattr(suite, "repeat", lambda *args: wrong)
    result = suite.evaluate()
    assert not result["valid"] and not result["scores"]
    assert all("error" in r for r in result["runs"]["SAST"])


def test_no_score_for_empty_or_wrong_mode():
    for inputs in ({}, {"1": ("Flask", "http", {})}):
        with pytest.raises(ValueError, match="evaluation mode"):
            evaluate_cohort(inputs, {}, {}, ("SAST",), None)


def test_current_regression_preserves_each_unit():
    report = suite.evaluate()
    assert report["valid"]
    first = json.loads((suite.ROOT / "first.json").read_text())
    assert report["units"] == first["units"]
    assert report["scores"] == first["scores"]
