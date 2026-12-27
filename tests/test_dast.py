"""Tests for passive Dynamic Application Security Testing (DAST)."""
from security_scanner.dynamic.payload_tester import run_dast_tests
from security_scanner.dynamic.response_analyzer import check_cookie_security, check_security_headers
from security_scanner.core.route_discovery import discover_flask_routes
from security_scanner.models.finding import VulnerabilityType


class TestResponseAnalyzer:

    def test_check_security_headers_missing(self):
        """Should flag missing security headers."""
        headers = {"Content-Type": "text/html"}
        findings = check_security_headers(headers, "/")
        assert len(findings) >= 3  # CSP, X-Frame-Options, HSTS at least

    def test_check_cookie_security_splits_multi_cookies_and_ignores_cookie_value(self):
        """Attribute checks inspect exact attributes across comma-joined Set-Cookie headers."""
        headers = {
            "Set-Cookie": (
                "safe=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly; Secure; SameSite=Lax, "
                "weak=httponly_in_value; Path=/"
            )
        }
        findings = check_cookie_security(headers, "/")
        assert len(findings) == 3
        snippets = {f.code_snippet for f in findings}
        assert any("missing HttpOnly" in s for s in snippets)
        assert any("missing Secure" in s for s in snippets)
        assert any("missing SameSite" in s for s in snippets)


class TestDASTIntegration:

    def test_dast_does_not_send_attack_input(self, vulnerable_app):
        """DAST should remain passive; SAST identifies source vulnerabilities."""
        routes = discover_flask_routes(vulnerable_app)
        findings = run_dast_tests(vulnerable_app, routes)
        assert all(f.vuln_type != VulnerabilityType.XSS for f in findings)
        assert all(f.vuln_type != VulnerabilityType.SQL_INJECTION for f in findings)

    def test_dast_findings_are_marked_dast(self, vulnerable_app):
        """All DAST findings should have source='DAST'."""
        routes = discover_flask_routes(vulnerable_app)
        findings = run_dast_tests(vulnerable_app, routes)
        for f in findings:
            assert f.source == "DAST"

    def test_active_dast_uses_harmless_reflection_canary(self, vulnerable_app):
        routes = discover_flask_routes(vulnerable_app)
        findings = run_dast_tests(vulnerable_app, routes, active=True)
        assert any(f.vuln_type == VulnerabilityType.XSS for f in findings)
        assert all("pysecure-canary" in f.code_snippet for f in findings if f.vuln_type == VulnerabilityType.XSS)

    def test_django_response_cookie_extraction_preserves_all_cookie_checks(self):
        """Django response.cookies SimpleCookie values should feed Set-Cookie checks."""
        from http.cookies import SimpleCookie
        from types import SimpleNamespace
        from security_scanner.core.scanner import _extract_response_headers, _deduplicate

        jar = SimpleCookie()
        jar["good"] = "1"
        jar["good"]["httponly"] = True
        jar["good"]["secure"] = True
        jar["good"]["samesite"] = "Lax"
        jar["session"] = "abc"
        resp = SimpleNamespace(items=lambda: [("Content-Type", "text/html")], cookies=jar)
        headers = _extract_response_headers(resp, is_django=True)
        findings = _deduplicate(check_cookie_security(headers, "/django"))
        assert len(findings) == 3
