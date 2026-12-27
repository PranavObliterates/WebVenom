"""Integration tests — test scan_app() end-to-end."""
from flask import Flask, make_response, request
from flask.views import MethodView
from security_scanner import scan_app
from security_scanner.models.finding import Finding, Severity, VulnerabilityType
from security_scanner.models.scan_result import ScanResult


class TestScanApp:

    def test_scan_vulnerable_app(self, vulnerable_app):
        """scan_app should find multiple issues in vulnerable app."""
        result = scan_app(vulnerable_app, dynamic=False)
        assert len(result.findings) >= 3  # At least SQLi + XSS + config
        assert result.routes_scanned >= 3

    def test_scan_returns_scan_result(self, vulnerable_app):
        """scan_app should return a ScanResult object."""
        result = scan_app(vulnerable_app, dynamic=False)
        assert result.app_name != ""
        assert result.scan_duration_seconds >= 0

    def test_finds_sql_injection(self, vulnerable_app):
        """Should detect SQL injection."""
        result = scan_app(vulnerable_app, dynamic=False)
        sqli = [f for f in result.findings if f.vuln_type == VulnerabilityType.SQL_INJECTION]
        assert len(sqli) >= 1

    def test_finds_xss(self, vulnerable_app):
        """Should detect XSS."""
        result = scan_app(vulnerable_app, dynamic=False)
        xss = [f for f in result.findings if f.vuln_type == VulnerabilityType.XSS]
        assert len(xss) >= 1

    def test_finds_weak_secret(self, vulnerable_app):
        """Should detect weak secret key."""
        result = scan_app(vulnerable_app, dynamic=False)
        secrets = [
            f for f in result.findings
            if f.vuln_type == VulnerabilityType.HARDCODED_SECRET
        ]
        assert len(secrets) >= 1

    def test_finds_ssti(self, vulnerable_app):
        """Should detect SSTI in render_template_string with dynamic input."""
        result = scan_app(vulnerable_app, dynamic=False)
        ssti = [f for f in result.findings if f.vuln_type == VulnerabilityType.SSTI]
        assert len(ssti) >= 1

    def test_finds_deserialization(self, vulnerable_app):
        """Should detect insecure deserialization via pickle.loads."""
        result = scan_app(vulnerable_app, dynamic=False)
        deser = [
            f for f in result.findings
            if f.vuln_type == VulnerabilityType.INSECURE_DESERIALIZATION
        ]
        assert len(deser) >= 1

    def test_summary_string_and_info_count(self, vulnerable_app):
        """Summary should contain counts and ScanResult should track info_count."""
        result = scan_app(vulnerable_app, dynamic=False)
        summary = result.summary()
        assert "CRITICAL" in summary or "HIGH" in summary

        r2 = ScanResult(app_name="info_test")
        r2.findings.append(Finding(
            vuln_type=VulnerabilityType.UNPINNED_DEPENDENCY,
            severity=Severity.INFO,
            endpoint="(deps)",
            file="requirements.txt",
            line=1,
            code_snippet="flask",
            explanation="info",
            fix_recommendation="pin",
        ))
        assert r2.info_count == 1

    def test_safe_app_fewer_issues(self, safe_app):
        """Safe app should have significantly fewer code-level findings."""
        result = scan_app(safe_app, dynamic=False)
        code_findings = [
            f for f in result.findings
            if f.vuln_type in (VulnerabilityType.SQL_INJECTION, VulnerabilityType.XSS)
        ]
        assert len(code_findings) == 0

    def test_flask_method_view_and_third_party_decorator_are_scanned(self):
        """MethodView routes and third-party-decorated views must not be skipped."""
        from django.views.decorators.csrf import csrf_exempt

        app = Flask(__name__)
        app.secret_key = "a" * 32

        class ItemView(MethodView):
            def get(self):
                term = request.args.get("q", "")
                return f"<div>{term}</div>"

        @app.route("/decorated")
        @csrf_exempt
        def decorated_view():
            uid = request.args.get("id", "1")
            return f"SELECT * FROM items WHERE id = {uid}"

        app.add_url_rule("/items", view_func=ItemView.as_view("items"))
        result = scan_app(app, dynamic=False)
        vtypes = {f.vuln_type for f in result.findings}
        assert VulnerabilityType.XSS in vtypes
        assert VulnerabilityType.SQL_INJECTION in vtypes

    def test_flask_dast_inspects_all_set_cookie_headers_and_survives_route_error(self):
        """Multi-cookie responses preserve all 3 cookie checks and route errors emit warnings."""
        app = Flask(__name__)
        app.secret_key = "a" * 32
        app.config["TESTING"] = True

        @app.route("/boom")
        def boom():
            return str(1 / 0)

        @app.route("/cookies")
        def cookies():
            resp = make_response("ok")
            resp.set_cookie("good", "1", httponly=True, secure=True, samesite="Lax")
            resp.set_cookie("bad", "httponly_value")
            return resp

        result = scan_app(app, dynamic=True)
        cookie_findings = [f for f in result.findings if f.vuln_type == VulnerabilityType.INSECURE_COOKIE]
        assert len(cookie_findings) == 3
        assert any("DAST response check skipped for /boom" in w for w in result.warnings)
