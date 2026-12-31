"""Development fixtures only. No frozen examples or browser execution."""

import json

import pytest
from pypdf import PdfReader

from security_scanner.analyzers.a03_cross_site_scripting import XSSAnalyzer
from security_scanner.core.source_scan import scan_source
from webvenom import (
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    save_pdf_report,
)

RULE = "WV-XSS-HTML-CONSTRUCTION"


def findings(source):
    return [
        f
        for f in XSSAnalyzer("/local", "demo.py", source).analyze()
        if f.rule_id == RULE
    ]


def view(expr, *, setup="", imports="import html", args="value"):
    return f"{imports}\ndef page({args}):\n    {setup}\n    return {expr}\n"


@pytest.mark.parametrize(
    "expr",
    [
        "'<h4>' + encoded + '</h4>'",
        "'<h4>' + (encoded + '</h4>')",
        "'<textarea>' + encoded + '</textarea>'",
        "'<title>' + encoded + '</title>'",
        "f'<div>{encoded}</div>'",
        "'<div>%s</div>' % encoded",
        "'<div>{0}</div>'.format(encoded)",
        "'<div>{text}</div>'.format(text=encoded)",
        "'<div>{}</div>'.format(encoded)",
        """f'<div TITLE="{encoded}">Read</div>'""",
        """'<img alt="' + encoded + '">'""",
        """'<div aria-label="' + encoded + '">' + encoded + '</div>'""",
    ],
)
def test_same_context_across_construction_styles(expr):
    for rhs in ("html.escape(value)", "html.escape(value, True)"):
        assert not findings(view(expr, setup="encoded = " + rhs))
    (hit,) = findings(view(expr, setup="encoded = value"))
    assert hit.cwe == "CWE-79" and hit.status == "potential"


@pytest.mark.parametrize(
    "ctx",
    [
        '<a href="{out}">Go</a>',
        "<p title={out}>Note</p>",
        '<i style="{out}"></i>',
        '<button onclick="{out}">Info</button>',
        "<script>{out}</script>",
        "<style>{out}</style>",
        "<svg><title>{out}</title></svg>",
        '<p data-item="{out}">Info</p>',
        '<p class="{out}">Note</p>',
        '<x-widget title="{out}"></x-widget>',
        "<div><!--{out}--></div>",
        '<p title="{out}>Note</p>',
        "<div><{out}></div>",
        "<textarea><i>{out}</i></textarea>",
        "<noscript>{out}</noscript>",
        '<span title="{out}">{value}</span>',
        "<p>{out!r}</p>",
        "<p>{out:>8}</p>",
    ],
)
def test_non_text_unknown_or_unsupported_context_remains_visible(ctx):
    assert findings(view("f" + repr(ctx), setup="out = html.escape(value)"))


@pytest.mark.parametrize(
    "imports,call",
    [
        ("import html as h", "h.escape(value, quote=False)"),
        ("from html import escape as h", "h(value, False)"),
        ("from markupsafe import escape as h", "h(value)"),
        ("from django.utils.html import escape", "escape(value)"),
    ],
)
def test_qualified_output_and_aliases(imports, call):
    expr = "'<details>' + copy + '</details>'"
    assert not findings(
        view(expr, imports=imports, setup=f"out: str = {call}\n    copy = out")
    )
    assert findings(
        view(
            expr,
            imports=imports,
            setup=f"out = {call}\n    copy = out\n    copy = value",
        )
    )


def test_quotes_off_and_uncertain_quote_option():
    attr = """'<aside title="' + label + '">Tip</aside>'"""
    for option in ("False", "quote=False", "quote=flag", "**options", "False, True"):
        assert findings(view(attr, setup=f"label = html.escape(value, {option})"))
    assert not findings(view("'<p>' + html.escape(value, quote=False) + '</p>'"))
    assert not findings(view(attr, setup="label = html.escape(value, quote=True)"))


@pytest.mark.parametrize(
    "setup",
    [
        "out = value",
        "out = other.escape(value)",
        "out = escape(value)",
        "out = html.escape(value).strip()",
        "out = html.escape(value)\n    if flag:\n        out = value",
        "out = value\n    if flag:\n        out = html.escape(value)",
        "out = html.escape(value)\n    out += value",
        "out = html.escape(value)\n    for out in values:\n        pass",
        "out = html.escape(value)\n    (out := value)",
        "out = html.escape(value)\n    out, other = value, value",
        "out = html.escape(value)\n    out = transform(out)",
        "html.escape = other\n    out = html.escape(value)",
        "out = html.escape(value)\n    out = value",
    ],
)
def test_no_proof_survives_uncertainty_or_mutation(setup):
    assert findings(view("'<div>' + out + '</div>'", setup=setup))


@pytest.mark.parametrize(
    "imports,setup,args",
    [
        ("from custom import escape", "", "value"),
        ("from html import escape", "", "value, escape"),
        ("from html import escape", "def escape(v): return v", "value"),
        ("from html import escape", "escape = convert", "value"),
        ("from html import escape\nfrom unknown import *", "", "value"),
        ("def separate():\n    from html import escape", "", "value"),
    ],
)
def test_shadowing_and_import_ownership(imports, setup, args):
    assert findings(
        view(
            "f'<header>{escape(value)}</header>'",
            imports=imports,
            args=args,
            setup=setup,
        )
    )


def test_no_proof_crosses_functions_or_template_boundary():
    source = view("'<h4>' + out + '</h4>'", setup="out = html.escape(value)")
    source += "def next_view(out):\n    return '<aside>' + out + '</aside>'\n"
    (finding,) = findings(source)
    assert finding.line == 6
    assert findings(view("render_template_string(html.escape(value))"))
    assert findings(view("'<b>{x!r}</b>'.format(x=html.escape(value))"))
    assert findings(view("'<b>%r</b>' % html.escape(value)"))


@pytest.mark.parametrize("edition,code", [("2021", "A03:2021"), ("2025", "A05:2025")])
def test_static_finding_survives_all_formats(tmp_path, edition, code):
    file = tmp_path / "fixture.py"
    file.write_text(
        view("'<aside>' + html.escape(value) + '</aside>'")
        + view("'<aside>' + value + '</aside>'").replace("def page", "def raw")
    )
    result = scan_source(str(file))
    result.owasp_edition = edition
    assert not result.incomplete
    (hit,) = [f for f in result.findings if f.rule_id == RULE]
    assert (
        hit.status == "potential"
        and hit.line == 8
        and hit.subtype == "server-html-construction"
    )
    pdf = tmp_path / "example.pdf"
    save_pdf_report(result, str(pdf), offline=True)
    for report in (
        generate_html_report(result),
        generate_json_report(result),
        json.dumps(generate_sarif_report(result)),
        " ".join(page.extract_text() for page in PdfReader(pdf).pages),
    ):
        assert RULE in report and code in report and "CWE-79" in report


@pytest.mark.parametrize(
    "expr",
    [
        """'<div class="panel" title="' + out + '">Hi</div>'""",
        """'<img alt="' + out + '"/>'""",
        """'<p>%s has %s</p>' % (out, out)""",
        """'<p>{name} {{label}}</p>'.format(name=out)""",
        "f'<div>{out}</div>' + '<br>'",
    ],
)
def test_literal_boundaries(expr):
    assert not findings(view(expr, setup="out = html.escape(value)"))


@pytest.mark.parametrize(
    "expr",
    [
        """'<i title="a" title="' + out + '">x</i>'""",
        """'<i title=' + out + '>x</i>'""",
        """'<p>%s: %s</p>' % (out, value)""",
        """'<p>{}</p><b>{}</b>'.format(out, value)""",
        """'<p>{1}</p>'.format(out)""",
        """'<p>{9.bad}</p>'.format(out)""",
        """'<p>{</p>'.format(out)""",
        """'<p>{}</p>'.format(**options, name=out)""",
        """'<p>{abc}</p>'.format(other=out)""",
        """'<p>{0}</p>'.format(*[out])""",
        """'<p>{0}</p>'.format(out, **options)""",
        """'<p>\\x01' + out + '</p>'""",
        """'<p>' + out + '</i>'""",
        """'<p>' + out + '</p/>'""",
        """'<p>' + out + '</p><span>'""",
        """'<p>' + unknown().escape(value) + '</p>'""",
        """'<p>' + html.escape(*[value]) + '</p>'""",
        """'<p>' + html.escape(value, quote=flag) + '</p>'""",
    ],
)
def test_uncertain_fragments_keep_the_candidate(expr):
    assert findings(view(expr, setup="out = html.escape(value)"))


def test_alias_and_module_boundaries():
    assert findings(
        view(
            "'<p>' + escape(value, False) + '</p>'",
            imports="from markupsafe import escape",
        )
    )
    assert findings(
        view(
            "'<p>' + out + '</p>'",
            setup="out = html.escape(value)\n    import other as out",
        )
    )
    assert findings(
        view(
            "'<p>' + out + '</p>'",
            setup="out = html.escape(value)\n    try:\n        audit()\n    except Exception as out:\n        pass",
        )
    )


def test_expansion_must_not_shift_a_static_field_onto_a_different_argument():
    expr = "'<p>{1}</p>'.format(*[value, value], html.escape(value))"
    assert findings(view(expr))
    assert not findings(view("'<p>{0}</p>'.format(*['blue'])"))
    assert not findings(view("'<p>{0}</p>'.format(*[value])", setup="value = 'blue'"))
    assert findings(
        view("'<p>{0}</p>'.format(*[value])", setup="if flag: value = 'blue'")
    )
    assert findings(view("'<p>{0}</p>'.format(*[escape(value)])", args="value, escape"))


def test_mapping_capture_cancels_prior_encoding():
    source = view(
        "'<div>' + label + '</div>'",
        setup="label = html.escape(value)\n    match fields:\n        case {'key': k, **label}: pass",
    )
    assert findings(source)


def test_html_context_never_certifies_template_source():
    assert not findings(view("render_template_string('<p>Fixed</p>')"))
    assert not findings(view("render_template_string(source=f'<p>{fixed}</p>')", setup="fixed = 'blue'"))
    assert findings(view("flask.render_template_string(source=value)"))
    assert not findings(view("safe_format('<p>Fixed</p>')"))
