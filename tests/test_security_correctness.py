"""Regression controls for the security correctness changes."""
import pytest

from security_scanner.analyzers import analyze_route
from security_scanner.core.source_scan import scan_source
from security_scanner.dynamic.response_analyzer import check_cookie_security
from security_scanner.models.finding import VulnerabilityType
from security_scanner.reporting.json_report import generate_json_report
from webvenom.cli import main


def test_static_scan_does_not_execute_target(tmp_path):
    marker = tmp_path / "executed"
    target = tmp_path / "app.py"
    target.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
        'api_key = "test-only-fake-credential"\n',
        encoding="utf-8",
    )
    result = scan_source(str(target))
    assert result.files_scanned == 1
    assert not marker.exists()
    assert any(f.vuln_type == VulnerabilityType.HARDCODED_SECRET and f.line == 3 for f in result.findings)
    assert "test-only-fake-credential" not in generate_json_report(result)


def test_static_scan_marks_bad_source_incomplete(tmp_path):
    (tmp_path / "bad.py").write_text("def broken(\n", encoding="utf-8")
    result = scan_source(str(tmp_path))
    assert result.incomplete and result.warnings


def test_context_specific_sanitizer_does_not_clear_sql_taint():
    source = '''
def view():
    value = html.escape(request.args.get("q"))
    return f"SELECT * FROM entries WHERE name = '{value}'"
'''
    assert any(f.vuln_type == VulnerabilityType.SQL_INJECTION for f in analyze_route("/", "app.py", source))


def test_command_list_with_untrusted_executable():
    source = '''
def view():
    program = request.args.get("program")
    subprocess.run([program, "--version"], shell=False)
'''
    assert any(f.vuln_type == VulnerabilityType.COMMAND_INJECTION for f in analyze_route("/", "app.py", source))


def test_a04_a09_positive_and_negative_controls():
    positive = 'app.config["RATELIMIT_ENABLED"] = False\nlogging.disable(logging.CRITICAL)\n'
    negative = 'app.config["RATELIMIT_ENABLED"] = True\nlogging.disable(logging.NOTSET)\n'
    ids = {f.rule_id for f in analyze_route("/", "app.py", positive)}
    assert {"WV-A04-001", "WV-A09-001"} <= ids
    assert not analyze_route("/", "app.py", negative)


def test_cookie_values_are_not_reported():
    findings = check_cookie_security({"Set-Cookie": "session=synthetic-token-123"}, "/")
    assert len(findings) == 3
    assert all("synthetic-token-123" not in f.code_snippet for f in findings)


def test_severity_display_filter_cannot_override_fail_on(tmp_path):
    target = tmp_path / "app.py"
    target.write_text('def view():\n    value = request.args.get("q")\n    return f"<div>{value}</div>"\n', encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(target), "--static-only", "--severity", "CRITICAL", "--fail-on", "MEDIUM"])
    assert exc.value.code == 1

def test_sql_construction_and_execution_are_separate_evidence():
    construction = 'q = f"SELECT * FROM t WHERE name = {request.args.get(\'q\')}"'
    candidates = analyze_route("/", "app.py", construction)
    assert [(f.rule_id, f.severity.value) for f in candidates] == [("WV-SQL-CONSTRUCTION", "MEDIUM")]
    source = construction + "\ncursor.execute(q)"
    found = analyze_route("/", "app.py", source)
    assert any(f.rule_id == "WV-SQL-EXECUTION" and f.severity.value == "CRITICAL" for f in found)
    direct = analyze_route("/", "app.py", 'cursor.execute(request.args.get("query"))')
    assert any(f.rule_id == "WV-SQL-EXECUTION" for f in direct)
    assert not analyze_route("/", "app.py", 'cursor.execute("SELECT * FROM t WHERE x=?", (request.args.get("x"),))')


def test_header_protection_requires_effective_value():
    from security_scanner.dynamic.response_analyzer import check_security_headers
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "invalid",
        "Strict-Transport-Security": "max-age=0",
    }
    findings = check_security_headers(headers, "/")
    assert {f.code_snippet for f in findings} == {
        "Ineffective header: X-Content-Type-Options", "Ineffective header: Strict-Transport-Security",
    }

def test_lockfile_packages_are_collected_without_installation(tmp_path):
    from security_scanner.analyzers.a06_vulnerable_components import _pinned_requirements
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "demo-package"\nversion = "1.2.3"\n', encoding="utf-8")
    assert any(name == "demo-package" and version == "1.2.3" and line == 0
               for name, version, _, line in _pinned_requirements(str(tmp_path)))

def test_shadowed_sanitizer_cannot_clear_taint():
    source = '''
def escape(value):
    return value

def view():
    q = request.args.get("q")
    return f"<div>{escape(q)}</div>"
'''
    assert any(f.vuln_type == VulnerabilityType.XSS for f in analyze_route("/", "app.py", source))


def test_import_alias_sanitizer_and_untrusted_import_are_distinguished():
    template = '''
def view():
    value = request.args.get("q")
    clean = sanitize(value)
    return f"<div>{clean}</div>"
'''
    trusted = "from markupsafe import escape as sanitize\n" + template
    untrusted = "from custom import escape as sanitize\n" + template
    assert not any(f.vuln_type == VulnerabilityType.XSS for f in analyze_route("/", "app.py", trusted))
    assert any(f.vuln_type == VulnerabilityType.XSS for f in analyze_route("/", "app.py", untrusted))


def test_shadowed_builtin_int_does_not_clear_sql_taint():
    source = '''
def int(value):
    return value

def view():
    q = int(request.args.get("q"))
    cursor.execute(f"SELECT * FROM t WHERE id = {q}")
'''
    assert any(f.rule_id == "WV-SQL-EXECUTION" for f in analyze_route("/", "app.py", source))
