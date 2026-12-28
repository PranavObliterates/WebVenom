"""Bounded A01 candidate tests, with no target execution."""
import json
import pytest

from security_scanner.analyzers import analyze_route
from security_scanner.core.source_scan import scan_source
from security_scanner.models.owasp import category_for, cwe_coverage
from security_scanner.reporting.json_report import generate_json_report


@pytest.mark.parametrize("rule,cwe,positive,negative", [
    ("WV-A01-PERM-001", "CWE-732",
     "from os import chmod as setmode\nsetmode('credentials.json', 0o644)",
     "from os import chmod as setmode\nsetmode('credentials.json', 0o600)"),
    ("WV-A01-WEBROOT-001", "CWE-219",
     "open('static/credentials.json', 'w')", "open('private/credentials.json', 'w')"),
    ("WV-A01-LISTING-001", "CWE-548",
     "from http.server import HTTPServer, SimpleHTTPRequestHandler as Handler\nHTTPServer(('127.0.0.1', 0), Handler)",
     "from http.server import HTTPServer, BaseHTTPRequestHandler\nHTTPServer(('127.0.0.1', 0), BaseHTTPRequestHandler)"),
    ("WV-A01-TEMP-001", "CWE-377", "from tempfile import mktemp as name\nname()",
     "from tempfile import mkstemp as name\nname()"),
])
def test_rule_pair(rule, cwe, positive, negative):
    matches = [f for f in analyze_route("/", "app.py", positive) if f.rule_id == rule]
    assert len(matches) == 1
    assert matches[0].cwe == cwe and matches[0].status == "potential"
    assert category_for(matches[0]).startswith("A01:2025")
    assert not any(f.rule_id == rule for f in analyze_route("/", "app.py", negative))


@pytest.mark.parametrize("source", [
    "import os\nos.chmod('style.css', 0o644)",
    "from other import chmod\nchmod('credentials.json', 0o777)",
    "import os\nos.chmod = custom\nos.chmod('credentials.json', 0o777)",
    "def open(path, mode):\n    pass\nopen('static/credentials.json','w')",
    "open('static/credentials.json','r')",
    "open('static/../private/credentials.json','w')",
    "from http.server import HTTPServer\nfrom other import SimpleHTTPRequestHandler\nHTTPServer(('127.0.0.1',0), SimpleHTTPRequestHandler)",
    "from other import mktemp\nmktemp()",
])
def test_ambiguous_or_safe(source):
    assert not any(f.rule_id.startswith("WV-A01-") for f in analyze_route("/", "app.py", source))


def test_scan_report(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("import tempfile\ntempfile.mktemp()\nopen('public/.env', 'w')", encoding="utf-8")
    result = scan_source(str(path))
    assert not result.incomplete
    findings = [f for f in result.findings if f.rule_id.startswith("WV-A01-")]
    assert {f.cwe for f in findings} == {"CWE-219", "CWE-377"}
    data = json.loads(generate_json_report(result))
    rows = {r["cwe"]: r for r in cwe_coverage(result)}
    for f in findings:
        assert rows[f.cwe]["state"] == "attempted"
        assert rows[f.cwe]["findings"] == 1
        assert any(r["rule_id"] == f.rule_id and r["owasp_category"].startswith("A01:2025") for r in data["findings"])
