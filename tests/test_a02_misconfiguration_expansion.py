"""A02 bounded candidates: source text only; no target execution."""
import json

import pytest
from pypdf import PdfReader

from security_scanner.analyzers import analyze_route
from security_scanner.analyzers.a02_misconfiguration import analyze_config_file
from security_scanner.core.source_scan import scan_source
from security_scanner.models.owasp import category_for, coverage_matrix, cwe_coverage
from security_scanner.reporting.html_report import generate_html_report
from security_scanner.reporting.json_report import generate_json_report
from security_scanner.reporting.pdf_report import save_pdf_report
from security_scanner.reporting.sarif_report import generate_sarif_report

MARKER = "synthetic-A02-marker-9032"
JAVA = '<web-app><security-constraint><web-resource-collection><url-pattern>/fixture/*</url-pattern></web-resource-collection><auth-constraint><role-name>member</role-name></auth-constraint><user-data-constraint><transport-guarantee>NONE</transport-guarantee></user-data-constraint></security-constraint></web-app>'
ASPNET = '<configuration><system.web><compilation debug="true"/></system.web><connectionStrings><add name="fixture" connectionString="Server=fixture;Password=' + MARKER + '"/></connectionStrings></configuration>'
INI = "[database]\npassword=" + MARKER
EXTERNAL = "from flask import current_app as app, request as req\ndef view():\n    app.config['DEBUG'] = req.args.get('debug')"
COOKIE = "from flask import Response as reply, request as req\ndef view():\n    response = reply('fixture')\n    response.set_cookie('sample', req.form['password'], secure=True, httponly=True)\n    return response"
ENV = "import os as system\nsystem.environ['DB_PASSWORD'] = " + repr(MARKER)
RULES = {
    "WV-A02-J2EE-TRANSPORT-001": 5, "WV-A02-ASPNET-DEBUG-001": 11,
    "WV-A02-ASPNET-PASSWORD-001": 13, "WV-A02-EXTCONFIG-001": 15,
    "WV-A02-INIPASSWORD-001": 260, "WV-A02-COOKIEVALUE-001": 315,
    "WV-A02-ENVSTORE-001": 526,
}


@pytest.mark.parametrize("name,source,expected", [
    ("web.xml", JAVA, {5}),
    ("web.xml", JAVA.replace("<web-app>", '<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">'), {5}),
    ("web.config", ASPNET, {11, 13}),
    ("database.ini", INI, {260}),
    ("app.py", EXTERNAL, {15}),
    ("app.py", COOKIE, {315}),
    ("app.py", ENV, {526}),
    ("app.py", ENV.replace(repr(MARKER), "req.form['password']").replace("import os", "from flask import request as req\nimport os"), {526}),
    ("app.py", COOKIE.replace("req.form['password']", "os.getenv('API_KEY')").replace("from flask", "import os\nfrom flask"), {315}),
])
def test_a02_positive(name, source, expected):
    findings = (analyze_route("/", name, source) if name == "app.py" else analyze_config_file(source, name))
    selected = [f for f in findings if f.rule_id in RULES]
    assert {RULES[f.rule_id] for f in selected} == expected
    assert len(selected) == len(expected)
    for finding in selected:
        assert finding.cwe == "CWE-" + str(RULES[finding.rule_id])
        assert finding.status == "potential"
        assert category_for(finding, "2025").startswith("A02:2025")
        assert category_for(finding, "2021").startswith(("A02:2021", "A05:2021"))
        assert MARKER not in repr(finding)


@pytest.mark.parametrize("name,source,absent", [
    ("web.xml", JAVA.replace(">NONE<", ">CONFIDENTIAL<"), {5}),
    ("web.xml", JAVA.replace("<role-name>member</role-name>", ""), {5}),
    ("web.xml", JAVA.replace("<web-app>", '<web-app xmlns="urn:other">'), {5}),
    ("web.xml", JAVA.replace("</web-app>", "<security-constraint/></web-app>"), {5}),
    ("web.xml", JAVA.replace("</user-data-constraint>", "<transport-guarantee>CONFIDENTIAL</transport-guarantee></user-data-constraint>"), {5}),
    ("web.xml", JAVA.replace("/fixture/*", ""), {5}),
    ("web.config", ASPNET.replace('debug="true"', 'debug="false"'), {11}),
    ("web.config", ASPNET.replace("<compilation ", '<compilation configSource="other.config" '), {11}),
    ("web.config", ASPNET.replace("</system.web>", '<compilation debug="false"/></system.web>'), {11}),
    ("web.config", ASPNET.replace(MARKER, "%DB_PASSWORD%"), {13}),
    ("web.config", ASPNET.replace(MARKER, MARKER + ";PWD=second"), {13}),
    ("web.config", ASPNET.replace("<connectionStrings>", '<connectionStrings configSource="other.config">'), {13}),
    ("web.config", ASPNET.replace("</connectionStrings>", "<clear/></connectionStrings>"), {13}),
    ("database.ini", INI.replace(MARKER, "%DB_PASSWORD%"), {260}),
    ("database.ini", INI.replace("[database]", "[display]"), {260}),
    ("database.ini", INI + "\npwd=other", {260}),
    ("database.ini", "[DEFAULT]\nother=fixture\n" + INI, {260}),
    ("app.py", EXTERNAL.replace("req.args.get('debug')", "False"), {15}),
    ("app.py", EXTERNAL.replace("['DEBUG']", "['DISPLAY_NAME']"), {15}),
    ("app.py", EXTERNAL.replace("def view():", "app = custom\ndef view():"), {15}),
    ("app.py", EXTERNAL.replace("def view():", "req = custom\ndef view():"), {15}),
    ("app.py", EXTERNAL.replace("from flask", "from other"), {15}),
    ("app.py", COOKIE.replace("req.form['password']", "'opaque-id'"), {315}),
    ("app.py", COOKIE.replace("req.form['password']", "encrypt(req.form['password'])"), {315}),
    ("app.py", COOKIE.replace("return response", "return other"), {315}),
    ("app.py", COOKIE.replace("def view():", "reply = custom\ndef view():"), {315}),
    ("app.py", COOKIE.replace("    response.set_cookie", "    response = custom\n    response.set_cookie"), {315}),
    ("app.py", COOKIE.replace("req.form['password']", "req.form['display_name']"), {315}),
    ("app.py", ENV.replace("DB_PASSWORD", "DISPLAY_NAME"), {526}),
    ("app.py", ENV.replace(repr(MARKER), "'%DB_PASSWORD%'"), {526}),
    ("app.py", ENV.replace("system.environ", "system = custom\nsystem.environ"), {526}),
    ("app.py", ENV.replace("import os", "import other"), {526}),
])
def test_a02_negative_or_ambiguous(name, source, absent):
    findings = (analyze_route("/", name, source) if name == "app.py" else analyze_config_file(source, name))
    assert not ({RULES[f.rule_id] for f in findings if f.rule_id in RULES} & absent)


@pytest.mark.parametrize("source", ['<!DOCTYPE web-app><web-app/>', '<!ENTITY x "fixture"><web-app/>', '<web-app>'])
def test_rejected_xml(source):
    with pytest.raises(ValueError):
        analyze_config_file(source, "web.xml")


def test_config_admission_and_all_formats(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    for name, source in (("web.xml", JAVA), ("web.config", ASPNET), ("database.ini", INI),
                         ("external.py", EXTERNAL), ("cookie.py", COOKIE), ("env.py", ENV)):
        (tmp_path / name).write_text(source, encoding="utf-8")
    result = scan_source(str(tmp_path))
    assert {"sast", "config-files"} <= set(result.scan_modes)
    assert set(RULES) <= {f.rule_id for f in result.findings}
    rows = {r["cwe"]: r for r in cwe_coverage(result)}
    for cwe in RULES.values():
        assert rows[f"CWE-{cwe}"]["state"] == "attempted"
        assert rows[f"CWE-{cwe}"]["findings"] == 1
    for cwe in (16, 547, 776, 1174):
        assert rows[f"CWE-{cwe}"]["state"] == "unsupported"
    assert all(r["category"].startswith("A02:2025") for r in coverage_matrix(result)
               if r["cwe"] in {f"CWE-{cwe}" for cwe in RULES.values()})
    pdf = tmp_path / "report.pdf"
    save_pdf_report(result, str(pdf))
    for output in (generate_json_report(result), generate_html_report(result),
                   json.dumps(generate_sarif_report(result)),
                   "\n".join(page.extract_text() or "" for page in PdfReader(pdf).pages)):
        assert MARKER not in output
        assert all(rule in output for rule in RULES)


def test_config_only_and_rejection(tmp_path):
    file = tmp_path / "web.config"
    file.write_text(ASPNET, encoding="utf-8")
    result = scan_source(str(file))
    assert result.scan_modes == ["config-files"]
    assert not result.incomplete
    file.write_text("<!DOCTYPE configuration><configuration/>", encoding="utf-8")
    rejected = scan_source(str(file))
    assert rejected.incomplete and not rejected.findings
