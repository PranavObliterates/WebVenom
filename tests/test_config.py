"""Tests for configuration security checks."""
import os
from types import SimpleNamespace
from fastapi import FastAPI
from flask import Flask
from starlette.middleware.cors import CORSMiddleware
from security_scanner.analyzers.a05_security_misconfiguration import (
    check_django_config,
    check_fastapi_config,
    check_flask_config,
)
from security_scanner.models.finding import VulnerabilityType


class TestConfigChecks:

    def test_detects_debug_mode(self):
        """Should flag debug mode."""
        app = Flask(__name__)
        app.debug = True
        app.secret_key = "x" * 32  # Long enough to not trigger weak secret
        findings = check_flask_config(app)
        debug_findings = [f for f in findings if f.vuln_type == VulnerabilityType.DEBUG_MODE]
        assert len(debug_findings) >= 1

    def test_detects_weak_secret(self):
        """Should flag weak secret key (both str and bytes)."""
        for weak_val in ("password123", b"password123", b"short"):
            app = Flask(__name__)
            app.secret_key = weak_val
            findings = check_flask_config(app)
            secret_findings = [f for f in findings if f.vuln_type == VulnerabilityType.HARDCODED_SECRET]
            assert len(secret_findings) >= 1

    def test_detects_missing_csrf(self):
        """Should flag missing CSRF protection."""
        app = Flask(__name__)
        app.secret_key = "x" * 32
        findings = check_flask_config(app)
        csrf_findings = [f for f in findings if f.vuln_type == VulnerabilityType.CSRF_MISSING]
        assert len(csrf_findings) >= 1

    def test_strong_secret_not_flagged(self):
        """Should NOT flag a strong, long secret key (str or random bytes)."""
        for strong_val in ("a" * 32, os.urandom(24)):
            app = Flask(__name__)
            app.secret_key = strong_val
            findings = check_flask_config(app)
            secret_findings = [
                f for f in findings
                if f.vuln_type == VulnerabilityType.HARDCODED_SECRET
            ]
            assert len(secret_findings) == 0

    def test_no_debug_not_flagged(self):
        """Should NOT flag when debug mode is off."""
        app = Flask(__name__)
        app.debug = False
        app.secret_key = "x" * 32
        findings = check_flask_config(app)
        debug_findings = [f for f in findings if f.vuln_type == VulnerabilityType.DEBUG_MODE]
        assert len(debug_findings) == 0

    def test_django_config_handles_unconfigured_and_none_middleware(self):
        """Unconfigured LazySettings returns [] and MIDDLEWARE=None does not raise."""
        unconfigured = SimpleNamespace(configured=False)
        assert check_django_config(unconfigured) == []

        none_mw = SimpleNamespace(
            configured=True,
            DEBUG=False,
            SECRET_KEY="a" * 40,
            MIDDLEWARE=None,
            MIDDLEWARE_CLASSES=None,
        )
        findings = check_django_config(none_mw)
        types = {f.vuln_type for f in findings}
        assert VulnerabilityType.CSRF_MISSING in types
        assert VulnerabilityType.MISSING_SECURITY_HEADER in types

    def test_fastapi_config_handles_none_origins_and_wildcard_regex(self):
        """CORS check handles allow_origins=None and catches allow_origin_regex='.*'."""
        app = FastAPI()
        app.add_middleware(
            CORSMiddleware,
            allow_origins=[],
            allow_origin_regex=".*",
            allow_credentials=True,
        )
        # Simulate allow_origins=None in middleware kwargs
        app.user_middleware[0].kwargs["allow_origins"] = None
        findings = check_fastapi_config(app)
        assert any(f.vuln_type == VulnerabilityType.CORS_MISCONFIGURATION for f in findings)
