"""Regression controls for the second main-branch audit."""
from security_scanner.analyzers import analyze_route
from security_scanner.analyzers.a06_vulnerable_components import audit_dependencies
from security_scanner.core.source_scan import scan_source
from security_scanner.models.finding import VulnerabilityType
from security_scanner.models.scan_result import ScanResult
from webvenom import cli
import pytest


def test_remote_incomplete_exit(monkeypatch):
    original = cli._resolve
    monkeypatch.setattr(cli, "_resolve", lambda name: (lambda *a, **kw: ScanResult("incomplete", incomplete=True)) if name == "scan_remote_url" else original(name))
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan-url", "http://127.0.0.1:8080"])
    assert exc.value.code == 2


def test_url_path_tainted():
    code = 'def view():\n    return f"<p>{request.path}</p>"\n'
    assert any(f.vuln_type == VulnerabilityType.XSS for f in analyze_route("/", "app.py", code))


def test_exact_yaml_loader_identity():
    safe = "import yaml\nfrom yaml import SafeLoader as Loader\nyaml.load(request.data, Loader=Loader)"
    fake = "import yaml\nfrom custom import EvilSafeLoader\nyaml.load(request.data, Loader=EvilSafeLoader)"
    shadow = "import yaml\nyaml.SafeLoader = custom_loader\nyaml.load(request.data, Loader=yaml.SafeLoader)"
    def found(code):
        return any(f.vuln_type == VulnerabilityType.INSECURE_DESERIALIZATION for f in analyze_route("/", "app.py", code))
    assert not found(safe)
    assert found(fake) and found(shadow)


def test_manifest_error_is_not_silent(tmp_path):
    (tmp_path / "pyproject.toml").write_text("[broken", encoding="utf-8")
    (tmp_path / "uv.lock").write_text("[broken", encoding="utf-8")
    _, warnings = audit_dependencies(str(tmp_path))
    assert len(warnings) == 2
    (tmp_path / "app.py").write_text("x = 1", encoding="utf-8")
    assert scan_source(str(tmp_path), dependency_root=str(tmp_path)).incomplete


def test_unsupported_flow_disclosed(tmp_path):
    (tmp_path / "app.py").write_text("def view():\n    for x in request.args:\n        pass\n", encoding="utf-8")
    result = scan_source(str(tmp_path))
    assert result.incomplete
    assert any("Project flow analysis" in w for w in result.warnings)

def test_html_escape_only_clears_text_context():
    for template in ('<script>let q = "{q}"</script>', '<a href="{q}">link</a>', '<p data-x={q}>x</p>'):
        code = 'import html\ndef view():\n    q = html.escape(request.args.get("q"))\n    return f' + repr(template)
        assert any(f.vuln_type == VulnerabilityType.XSS for f in analyze_route("/", "app.py", code)), template
    code = 'import html\ndef view():\n    q = html.escape(request.args.get("q"))\n    return f"<p>{q}</p>"'
    assert not any(f.vuln_type == VulnerabilityType.XSS for f in analyze_route("/", "app.py", code))
