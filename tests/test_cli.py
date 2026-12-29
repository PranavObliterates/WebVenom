"""Tests for WebVenom CLI argument parsing, loading, filtering, and exit codes."""
import json
import subprocess
import sys
from unittest.mock import patch
import pytest
from webvenom.cli import main, load_app_from_path, load_cli_config


def test_cli_load_config_from_pyproject(tmp_path):
    """Test loading configuration from pyproject.toml [tool.pysecure] or [tool.webvenom]."""
    toml_content = b"""
[tool.webvenom]
severity = "HIGH"
fail_on = "CRITICAL"
ignore = ["DEBUG_MODE", "WEAK_CRYPTO"]
"""
    pyproj = tmp_path / "pyproject.toml"
    pyproj.write_bytes(toml_content)

    cfg = load_cli_config(str(tmp_path))
    assert cfg.get("severity") == "HIGH"
    assert cfg.get("fail_on") == "CRITICAL"
    assert "DEBUG_MODE" in cfg.get("ignore", [])


def test_cli_load_config_from_rc(tmp_path):
    """Test loading configuration from .webvenomrc / .pysecurerc JSON."""
    rc_content = {
        "severity": "MEDIUM",
        "fail_on": "HIGH",
        "ignore": ["CSRF_MISSING"]
    }
    rc_file = tmp_path / ".webvenomrc"
    rc_file.write_text(json.dumps(rc_content), encoding="utf-8")

    cfg = load_cli_config(str(tmp_path))
    assert cfg.get("severity") == "MEDIUM"
    assert cfg.get("fail_on") == "HIGH"
    assert "CSRF_MISSING" in cfg.get("ignore", [])


def test_cli_load_config_handles_target_attr_and_non_dict_rc(tmp_path):
    """load_cli_config resolves file:attr targets and ignores malformed non-dict RC files."""
    app_file = tmp_path / "my_app.py"
    app_file.write_text("from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8")
    (tmp_path / ".webvenomrc").write_text('["not", "a", "dict"]', encoding="utf-8")
    assert load_cli_config(f"{app_file}:app") == {}

    (tmp_path / ".webvenomrc").write_text('{"fail_on": "HIGH"}', encoding="utf-8")
    assert load_cli_config(f"{app_file}:app") == {"fail_on": "HIGH"}


def test_cli_help(capsys):
    """CLI should print WebVenom help (without stale PySecure label) and exit 0."""
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "WebVenom" in captured.out
    assert "PySecure" not in captured.out


def test_cli_help_subcommand(capsys):
    """`webvenom help` and `webvenom help scan` should print help and exit 0."""
    for argv, needle in (
        (["help"], "usage: webvenom"),
        (["help", "scan"], "usage: webvenom scan"),
        (["help", "scan-url"], "usage: webvenom scan-url"),
    ):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 0
        assert needle in capsys.readouterr().out


def test_scan_url_help_does_not_get_rewritten_as_local_scan(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan-url", "--help"])
    assert exc.value.code == 0
    assert "private IP address" in capsys.readouterr().out


def test_loaded_flask_app_resolves_templates_next_to_source():
    app = load_app_from_path("demos/vulnerable-flask/app.py")
    assert app.test_client().get("/login").status_code == 200


def test_load_app_from_path_supports_fastapi_django_wsgi_and_factory(tmp_path):
    """Callable ASGI/WSGI instances must not be invoked, while factory functions are."""
    fastapi_app = load_app_from_path("examples/vulnerable_fastapi_app.py")
    assert hasattr(fastapi_app, "routes")

    django_wsgi = load_app_from_path("demos/vulnerable-django/vuln_django/wsgi.py")
    assert callable(django_wsgi)

    factory_file = tmp_path / "factory_app.py"
    factory_file.write_text(
        "from flask import Flask\ndef app():\n    return Flask('from_factory')\n",
        encoding="utf-8",
    )
    created = load_app_from_path(str(factory_file))
    assert created.import_name == "from_factory"


def test_load_app_from_path_module_explicit_var_not_fallback():
    """Explicit :var_name on module imports should fail if that attribute is missing."""
    with pytest.raises(ImportError):
        load_app_from_path("examples.safe_flask_app:nonexistent_app")


def test_cli_scan_fail_on_critical():
    """CLI should exit 1 when critical findings are discovered."""
    with pytest.raises(SystemExit) as exc:
        main(["scan", "demos/vulnerable-flask/app.py", "--static-only", "--fail-on", "CRITICAL"])
    assert exc.value.code == 1


def test_cli_scan_safe_app_passes():
    """CLI should exit 0 when scanning safe app with fail-on CRITICAL."""
    with pytest.raises(SystemExit) as exc:
        main(["scan", "examples/safe_flask_app.py", "--static-only", "--fail-on", "CRITICAL"])
    assert exc.value.code == 0


def test_cli_scan_ignore_filters_vulnerabilities_and_rule_ids(capsys, tmp_path):
    """CLI --ignore flag should filter out ignored vulnerability types and rule IDs."""
    with pytest.raises(SystemExit) as exc:
        main([
            "scan", "demos/vulnerable-flask/app.py",
            "--static-only",
            "--ignore", "SQL_INJECTION,INSECURE_DESERIALIZATION,SSTI,XSS,HARDCODED_SECRET,CSRF_MISSING",
            "--fail-on", "CRITICAL"
        ])
    assert exc.value.code == 0
    assert "No security issues found!" in capsys.readouterr().out

    app_file = tmp_path / "app.py"
    app_file.write_text("from flask import Flask\napp = Flask(__name__)\napp.secret_key = 'x' * 32\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc2:
        main([
            "scan", str(app_file),
            "--static-only", "--dependencies",
            "--ignore", "CSRF_MISSING,PYSEC-DEP-001",
            "--fail-on", "LOW",
        ])
    assert exc2.value.code == 0


def test_scan_url_audits_dependency_manifests_once(tmp_path):
    from security_scanner.models.scan_result import ScanResult

    with patch("webvenom.cli.scan_remote_url", return_value=ScanResult("test")):
        with patch("security_scanner.analyzers.a06_vulnerable_components.audit_dependencies", return_value=([], [])) as audit:
            with pytest.raises(SystemExit) as exc:
                main([
                    "scan-url",
                    "http://127.0.0.1/",
                    "--dependencies",
                    str(tmp_path),
                ])
    assert exc.value.code == 0
    audit.assert_called_once_with(str(tmp_path), osv_lookup=False)


def test_debug_flag_enables_scanner_diagnostics(caplog):
    import logging
    from security_scanner.models.scan_result import ScanResult

    def scan_with_debug_log(*_args, **_kwargs):
        logging.getLogger("security_scanner.dynamic.remote").debug("debug scan marker")
        return ScanResult("debug-test")

    caplog.set_level(logging.DEBUG)
    with patch("webvenom.cli.scan_remote_url", side_effect=scan_with_debug_log):
        with pytest.raises(SystemExit) as exc:
            main(["scan-url", "http://127.0.0.1/", "--max-pages", "1", "--debug"])
    assert exc.value.code == 0
    assert "debug scan marker" in caplog.text


def test_cli_scan_single_file_django_root_urlconf_dunder_name():
    """Single-file Django apps using ROOT_URLCONF=__name__ stay resolvable after loading."""
    safe_proc = subprocess.run(
        [sys.executable, "-m", "webvenom", "scan", "examples/safe_django_app.py", "--static-only"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert safe_proc.returncode == 0, safe_proc.stderr + safe_proc.stdout
    assert "No security issues found!" in safe_proc.stdout

    vuln_proc = subprocess.run(
        [sys.executable, "-m", "webvenom", "scan", "examples/vulnerable_django_app.py", "--static-only"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert vuln_proc.returncode == 1, vuln_proc.stderr + vuln_proc.stdout
    assert "SQL_INJECTION" in vuln_proc.stdout


# Shared exit-policy checks use synthetic results, never remote network traffic.
@pytest.mark.parametrize("command", ["scan", "scan-url"])
@pytest.mark.parametrize("severity,threshold,incomplete,expected", [
    (None, None, False, 0),
    ("HIGH", None, False, 1),
    ("MEDIUM", None, False, 0),
    ("CRITICAL", None, False, 1),
    ("HIGH", "CRITICAL", False, 0),
    ("LOW", "low", False, 1),
    ("INFO", "INFO", False, 1),
    (None, None, True, 2),
    ("CRITICAL", "LOW", True, 2),
])
def test_shared_cli_exit_policy(command, severity, threshold, incomplete, expected, tmp_path, monkeypatch):
    from security_scanner.models.finding import Finding, Severity, VulnerabilityType
    from security_scanner.models.scan_result import ScanResult

    monkeypatch.chdir(tmp_path)
    result = ScanResult("synthetic", incomplete=incomplete)
    if severity:
        result.findings.append(Finding(
            VulnerabilityType.DEBUG_MODE, Severity[severity], "", "fixture.py", 1,
            "synthetic", "synthetic finding", "synthetic remediation",
        ))
    target = "security_scanner.core.source_scan.scan_source" if command == "scan" else "webvenom.cli.scan_remote_url"
    argv = ["scan", "fixture.py", "--static-only"] if command == "scan" else ["scan-url", "http://127.0.0.1/"]
    if threshold:
        argv += ["--fail-on", threshold]
    with patch(target, return_value=result), patch("webvenom.cli.print_report"):
        with pytest.raises(SystemExit) as exc:
            main(argv)
    assert exc.value.code == expected


@pytest.mark.parametrize("command", ["scan", "scan-url"])
@pytest.mark.parametrize("failure", ["scan", "report"])
def test_shared_cli_operational_errors(command, failure, tmp_path, monkeypatch):
    from security_scanner.models.scan_result import ScanResult

    monkeypatch.chdir(tmp_path)
    target = "security_scanner.core.source_scan.scan_source" if command == "scan" else "webvenom.cli.scan_remote_url"
    argv = ["scan", "fixture.py", "--static-only"] if command == "scan" else ["scan-url", "http://127.0.0.1/"]
    argv += ["--json", "report.json"]
    with patch(target, return_value=ScanResult("synthetic"),
               side_effect=OSError("synthetic failure") if failure == "scan" else None), \
            patch("webvenom.cli.print_report"), \
            patch("webvenom.cli.save_json_report", side_effect=OSError("synthetic report failure")):
        with pytest.raises(SystemExit) as exc:
            main(argv)
    assert exc.value.code == 2


@pytest.mark.parametrize("command", ["scan", "scan-url"])
def test_shared_cli_threshold_config_and_override(command, tmp_path, monkeypatch):
    from security_scanner.models.finding import Finding, Severity, VulnerabilityType
    from security_scanner.models.scan_result import ScanResult

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".webvenomrc").write_text('{"fail_on": "CRITICAL"}', encoding="utf-8")
    finding = Finding(VulnerabilityType.DEBUG_MODE, Severity.HIGH, "", "fixture.py", 1,
                      "synthetic", "synthetic finding", "synthetic remediation")
    target = "security_scanner.core.source_scan.scan_source" if command == "scan" else "webvenom.cli.scan_remote_url"
    argv = ["scan", "fixture.py", "--static-only"] if command == "scan" else ["scan-url", "http://127.0.0.1/"]
    with patch(target, side_effect=lambda *a, **kw: ScanResult("synthetic", findings=[finding])) as scan, \
            patch("webvenom.cli.print_report"):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 0
        with pytest.raises(SystemExit) as exc:
            main(argv + ["--fail-on", "HIGH"])
        assert exc.value.code == 1
        (tmp_path / ".webvenomrc").write_text('{"fail_on": "invalid"}', encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 2
        assert scan.call_count == 2


def test_local_display_filter_cannot_hide_exit_failure(tmp_path, monkeypatch):
    from security_scanner.models.finding import Finding, Severity, VulnerabilityType
    from security_scanner.models.scan_result import ScanResult

    monkeypatch.chdir(tmp_path)
    finding = Finding(VulnerabilityType.DEBUG_MODE, Severity.HIGH, "", "fixture.py", 1,
                      "synthetic", "synthetic finding", "synthetic remediation")
    result = ScanResult("synthetic", findings=[finding])
    with patch("security_scanner.core.source_scan.scan_source", return_value=result), patch("webvenom.cli.print_report"):
        with pytest.raises(SystemExit) as exc:
            main(["scan", "fixture.py", "--static-only", "--severity", "CRITICAL"])
    assert exc.value.code == 1
    assert result.findings == []
    assert result.warnings
