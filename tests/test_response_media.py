"""Inert unit fixtures for the response boundary. No application is executed."""

import pytest

from tests.test_html_context import findings, view


@pytest.mark.parametrize(
    "module,name,wrapper",
    [
        ("flask", "Response", "Send(BODY, content_type='text/plain')"),
        ("flask", "Response", "Send(BODY, mimetype='application/json')"),
        ("flask", "jsonify", "Send(summary=BODY)"),
        (
            "django.http",
            "HttpResponse",
            "Send(BODY, content_type='text/plain; charset=utf-8')",
        ),
        ("django.http", "JsonResponse", "Send({'title': BODY})"),
        ("fastapi.responses", "JSONResponse", "Send(dict(title=BODY))"),
        ("fastapi.responses", "PlainTextResponse", "Send(BODY)"),
        ("starlette.responses", "JSONResponse", "Send([BODY])"),
    ],
)
@pytest.mark.parametrize(
    "expression",
    [
        "f'<div>{value}</div>'",
        "'<div>' + value + '</div>'",
        "'<div>%s</div>' % value",
        "'<div>{}</div>'.format(value)",
    ],
)
def test_explicit_non_html_return(module, name, wrapper, expression):
    imports = f"from {module} import {name} as Send"
    assert not findings(view(wrapper.replace("BODY", expression), imports=imports))


@pytest.mark.parametrize(
    "imports,setup,expression",
    [
        ("from flask import Response as Send", "", "Send(BODY, mimetype='text/html')"),
        ("from flask import Response as Send", "", "Send(BODY, mimetype=kind)"),
        (
            "from flask import Response as Send",
            "",
            "Send(BODY, mimetype='text/plain', headers=options)",
        ),
        (
            "from flask import Response as Send",
            "",
            "Send(BODY, mimetype='text/plain', content_type='text/html')",
        ),
        (
            "from flask import Response as Send",
            "",
            "Send(BODY, content_type='text/plain; other=unknown')",
        ),
        ("from fastapi.responses import HTMLResponse as Send", "", "Send(BODY)"),
        (
            "from fastapi.responses import PlainTextResponse as Send",
            "",
            "Send(BODY, media_type='text/html')",
        ),
        (
            "from fastapi.responses import PlainTextResponse as Send",
            "",
            "later(Send(BODY))",
        ),
        (
            "from django.http import JsonResponse as Send",
            "Send = transform",
            "Send({'label': BODY})",
        ),
        (
            "from django.http import JsonResponse as Send",
            "dict = transform",
            "Send(dict(label=BODY))",
        ),
        ("from django.http import JsonResponse as Send", "", "Send(formatter(BODY))"),
        (
            "from flask import jsonify as Send",
            "def Send(**kw): return kw",
            "Send(label=BODY)",
        ),
        (
            "from flask import jsonify as Send\nfrom vendor import *",
            "",
            "Send(label=BODY)",
        ),
        ("from other import jsonify as Send", "", "Send(label=BODY)"),
        ("if enabled:\n    from flask import jsonify as Send", "", "Send(label=BODY)"),
        ("from .flask import jsonify as Send", "", "Send(label=BODY)"),
        ("", "", "Send(label=BODY)"),
    ],
)
def test_no_inference_for_indirect_overridden_or_uncertain_output(
    imports, setup, expression
):
    assert findings(
        view(
            expression.replace("BODY", "f'<div>{value}</div>'"),
            imports=imports,
            setup=setup,
        )
    )


def test_media_does_not_apply_to_another_expression_on_same_line():
    source = view(
        "Send(f'<div>{value}</div>') if choice else f'<div>{value}</div>'",
        imports="from fastapi.responses import PlainTextResponse as Send",
    )
    assert len(findings(source)) == 2


@pytest.mark.parametrize(
    "response",
    [
        "Send(f'<div>{value}</div>', **options)",
        "Send(f'<div>{value}</div>', 200)",
        "Send(f'<div>{value}</div>')",
        "Send(f'<div>{value}</div>', *options)",
    ],
)
def test_generic_response_requires_explicit_and_unambiguous_media(response):
    assert findings(view(response, imports="from flask import Response as Send"))
