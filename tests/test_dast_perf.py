"""Tests for DAST, CLI lazy imports, safety bounds, and report performance."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
import sys
import threading
import time
from unittest.mock import patch

from flask import Flask, request
import pytest

from security_scanner.core.route_discovery import discover_flask_routes
from security_scanner.dynamic.payload_tester import _safe_path, run_dast_tests
from security_scanner.dynamic.remote import (
    MAX_BODY_BYTES,
    ScopeError,
    _safe_join,
    _validate_private_url,
    scan_remote_url,
)
from security_scanner.dynamic.response_analyzer import (
    check_cookie_security,
    check_response_hardening,
    check_security_headers,
)
from security_scanner.models.finding import Finding, Severity, VulnerabilityType
from security_scanner.models.scan_result import ScanResult
from security_scanner.reporting.console import print_report
from security_scanner.reporting.html_report import generate_html_report, save_html_report
from security_scanner.reporting.json_report import generate_json_report
from security_scanner.reporting.sarif_report import generate_sarif_report


def _make_findings(count: int) -> ScanResult:
    result = ScanResult(
        app_name="perf_app",
        routes_scanned=60,
        routes_tested=60,
        scan_duration_seconds=0.42,
    )
    sevs = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    vts = (
        VulnerabilityType.SQL_INJECTION,
        VulnerabilityType.XSS,
        VulnerabilityType.HARDCODED_SECRET,
        VulnerabilityType.MISSING_SECURITY_HEADER,
    )
    for i in range(count):
        result.findings.append(
            Finding(
                vuln_type=vts[i % 4],
                severity=sevs[i % 4],
                endpoint=f"/route_{i}",
                file="app.py",
                line=i + 1,
                code_snippet=f'return "<script>" + user_{i}',
                explanation="Potential security issue in route handler.",
                fix_recommendation="Apply contextual escaping or parameterization.",
                fix_before=f"raw_{i}",
                fix_after=f"safe_{i}",
                reference="https://owasp.org/Top10/",
                source="SAST" if i % 2 == 0 else "DAST",
                rule_id=f"RULE-{i % 10}",
                cwe="CWE-79",
            )
        )
    return result


class TestCLILazyImports:

    def test_help_does_not_import_reportlab_or_requests(self):
        """CLI --help must not eagerly import heavy PDF or HTTP client libraries."""
        code = (
            "import sys\n"
            "from webvenom.cli import main\n"
            "try:\n"
            "    main(['--help'])\n"
            "except SystemExit as exc:\n"
            "    assert exc.code == 0\n"
            "assert 'reportlab' not in sys.modules\n"
            "assert 'requests' not in sys.modules\n"
            "assert 'google.genai' not in sys.modules\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    def test_static_json_scan_does_not_import_reportlab_or_requests(self, tmp_path):
        """Non-PDF, non-remote CLI scans should keep reportlab and requests unloaded."""
        out_json = tmp_path / "out.json"
        code = (
            "import sys\n"
            "from webvenom.cli import main\n"
            "try:\n"
            f"    main(['scan', 'examples/safe_flask_app.py', '--static-only', '--json', {str(out_json)!r}])\n"
            "except SystemExit as exc:\n"
            "    assert exc.code == 0\n"
            "assert 'reportlab' not in sys.modules\n"
            "assert 'requests' not in sys.modules\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert out_json.exists()
        assert "summary" in json.loads(out_json.read_text(encoding="utf-8"))

    def test_lazy_cli_attributes_remain_patchable(self):
        from webvenom import cli

        with patch("webvenom.cli.scan_app", return_value=ScanResult("patched")) as mock_scan:
            assert cli._resolve("scan_app") is mock_scan


class TestDASTPerformanceAndCorrectness:

    def test_safe_path_replaces_flask_and_fastapi_placeholders(self):
        assert _safe_path("/users/<int:user_id>/posts/<slug>") == "/users/0/posts/0"
        assert _safe_path("/items/{item_id}") == "/items/0"
        assert _safe_path("/health") == "/health"

    def test_empty_routes_returns_fast(self):
        app = Flask(__name__)
        assert run_dast_tests(app, [], active=True) == []

    def test_60_route_flask_dast_speed_and_accuracy(self):
        app = Flask(__name__)
        for i in range(60):
            if i == 0:
                @app.route("/reflect")
                def reflect():
                    return f"hi {request.args.get('q', '')}"
            elif i % 3 == 0:
                def make_post(idx=i):
                    def post_view():
                        return f"posted {idx}"
                    post_view.__name__ = f"post_{idx}"
                    return post_view
                app.add_url_rule(f"/post_{i}", view_func=make_post(), methods=["POST"])
            else:
                def make_get(idx=i):
                    def get_view(item_id=0):
                        return f"ok {idx} {item_id}"
                    get_view.__name__ = f"get_{idx}"
                    return get_view
                app.add_url_rule(f"/route_{i}/<int:item_id>", view_func=make_get())

        routes = discover_flask_routes(app)
        t0 = time.perf_counter()
        passive = run_dast_tests(app, routes, active=False)
        active = run_dast_tests(app, routes, active=True)
        elapsed = time.perf_counter() - t0

        assert passive == []
        assert len(active) == 1
        assert active[0].vuln_type == VulnerabilityType.XSS
        assert active[0].endpoint == "/reflect"
        assert elapsed < 2.0

    def test_response_analyzer_handles_lowercase_headers(self):
        headers = {
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "strict-transport-security": "max-age=31536000",
            "set-cookie": "sid=abc; Path=/",
            "server": "Werkzeug/3.0",
            "access-control-allow-origin": "*",
        }
        assert check_security_headers(headers, "/") == []
        cookie_findings = check_cookie_security(headers, "/")
        assert len(cookie_findings) == 3
        hardening = check_response_hardening(headers, "/")
        assert len(hardening) == 2


class TestRemoteDASTSafetyAndStreaming:

    def test_scope_and_budget_constraints_preserved(self):
        for bad_url in (
            "http://8.8.8.8/",
            "http://user:pass@127.0.0.1/",
            "https://example.com/",
            "file:///etc/passwd",
        ):
            with pytest.raises(ScopeError):
                _validate_private_url(bad_url)

        for kwargs in (
            {"delay": 0.05},
            {"max_pages": 501},
            {"max_requests": 1001},
            {"timeout": 31.0},
        ):
            with pytest.raises(ValueError):
                scan_remote_url("http://127.0.0.1:9/", **kwargs)

    def test_safe_join_skips_non_http_and_cross_origin(self):
        assert _safe_join("http://127.0.0.1:8000/", "mailto:sec@example.com") is None
        assert _safe_join("http://127.0.0.1:8000/", "JavaScript:alert(1)") is None
        assert _safe_join("http://127.0.0.1:8000/", "http://127.0.0.1:9999/other") is None
        assert _safe_join("http://127.0.0.1:8000/a", "/b?x=1#frag") == "http://127.0.0.1:8000/b?x=1"

    def test_oversized_content_length_and_chunked_stream_cut_off_at_1mb(self):
        bytes_written = {"chunked": 0}

        class OversizedHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                if self.path == "/":
                    links = "".join(
                        ['<a href="/big-cl">BigCL</a>', '<a href="/big-cl">Dup</a>', '<a href="/big-stream">BigStream</a>']
                    )
                    body = f"<html><body>{links}</body></html>".encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/big-cl":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(MAX_BODY_BYTES + 2_000_000))
                    self.end_headers()
                    try:
                        self.wfile.write(b"A" * (MAX_BODY_BYTES + 2_000_000))
                    except OSError:
                        pass
                elif self.path == "/big-stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    chunk = b"B" * 65536
                    header = f"{len(chunk):x}\r\n".encode()
                    try:
                        for _ in range(80):  # up to 5 MB if unread
                            self.wfile.write(header + chunk + b"\r\n")
                            self.wfile.flush()
                            bytes_written["chunked"] += len(chunk)
                        self.wfile.write(b"0\r\n\r\n")
                    except OSError:
                        pass

            def log_message(self, *_args):
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), OversizedHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            res = scan_remote_url(
                f"http://127.0.0.1:{srv.server_port}/",
                max_pages=5,
                max_depth=1,
                max_requests=10,
                delay=0.1,
            )
        finally:
            srv.shutdown()
            thread.join(timeout=2)
            srv.server_close()

        assert res.routes_scanned == 3
        limit_warnings = [w for w in res.warnings if "1 MB inspection limit" in w]
        assert len(limit_warnings) == 2
        assert bytes_written["chunked"] < 5 * 1024 * 1024


class TestReportingPerformanceAndParity:

    def test_html_report_1500_findings_speed_and_escaping(self, tmp_path):
        result = _make_findings(1500)
        t0 = time.perf_counter()
        html_out = generate_html_report(result)
        elapsed = time.perf_counter() - t0

        assert elapsed < 0.5
        assert "&lt;script&gt;" in html_out
        assert "375 Critical" in html_out
        assert "375 High" in html_out

        out_path = tmp_path / "report.html"
        save_html_report(result, str(out_path))
        assert out_path.read_text(encoding="utf-8")

    def test_json_and_sarif_500_findings_speed_and_counts(self):
        result = _make_findings(500)
        t0 = time.perf_counter()
        json_str = generate_json_report(result)
        sarif_doc = generate_sarif_report(result)
        elapsed = time.perf_counter() - t0

        assert elapsed < 0.5
        data = json.loads(json_str)
        assert data["summary"]["total_issues"] == 500
        assert data["summary"]["critical"] == 125
        assert len(sarif_doc["runs"][0]["results"]) == 500

    def test_console_report_batches_output_cleanly(self):
        result = _make_findings(20)
        with patch("builtins.print") as mock_print:
            print_report(result)
        assert mock_print.call_count >= 1
        combined = "\n".join(str(call.args[0]) for call in mock_print.call_args_list)
        assert "CRITICAL (5)" in combined
        assert "TOTAL: 20 issues" in combined
