"""Passive dynamic checks for application health and response safety.

This module intentionally does not generate or send exploit payloads. Vulnerability
identification comes from the source analyzers; dynamic checks make only benign
baseline requests and report unexpected server errors for developer review.
"""
import logging
import re
from typing import List, Optional

from ..models.finding import Finding, Severity, VulnerabilityType

logger = logging.getLogger(__name__)

_FLASK_PARAM_RE = re.compile(r"<(?:\w+:)?(\w+)>")
_BRACKET_PARAM_RE = re.compile(r"\{(\w+)\}")
_CANARY = "pysecure-canary-9f31"
_CANARY_BYTES = b"pysecure-canary-9f31"


def _safe_path(path: str) -> str:
    """Replace route placeholders with benign values without adding query input."""
    if "<" in path:
        path = _FLASK_PARAM_RE.sub("0", path)
    if "{" in path:
        path = _BRACKET_PARAM_RE.sub("0", path)
    return path


def _raw_response_content(response):
    content = getattr(response, "data", None)
    if content is None:
        content = getattr(response, "content", b"")
    return content


def _response_body(response, max_bytes: int = 0) -> str:
    content = _raw_response_content(response)
    if isinstance(content, (bytes, bytearray)):
        if max_bytes > 0 and len(content) > max_bytes:
            content = content[:max_bytes]
        return content.decode("utf-8", errors="replace")
    return str(content)


def _baseline_error(path: str, status_code: int, body: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
        severity=Severity.LOW,
        endpoint=path,
        file="(passive dynamic check)",
        line=0,
        code_snippet=f"GET {path} -> HTTP {status_code}",
        explanation=(
            f"A benign baseline request returned HTTP {status_code}. "
            "Review the endpoint's exception handling and ensure production "
            "responses do not expose stack traces or implementation details."
        ),
        fix_recommendation=(
            "Handle expected errors explicitly, log diagnostic details server-side, "
            "and return a generic production error response."
        ),
        fix_before="Response body omitted to protect sensitive data.",
        fix_after="return a generic error response; log the exception securely",
        source="DAST",
        confidence="MEDIUM",
        rule_id="PYSEC-DAST-002",
        cwe="CWE-209",
    )


def _run_baseline(client, path: str, safe_path: Optional[str] = None) -> List[Finding]:
    target = safe_path if safe_path is not None else _safe_path(path)
    try:
        response = client.get(target)
    except Exception:
        logger.debug("Baseline request failed for %s", path, exc_info=True)
        return []
    if response.status_code >= 500:
        # _baseline_error only displays body[:240]; decode at most 960 UTF-8 bytes
        return [_baseline_error(path, response.status_code, _response_body(response, max_bytes=960))]
    return []


def _run_canary(client, path: str, safe_path: Optional[str] = None, warnings=None) -> List[Finding]:
    """Send a harmless unique marker to detect reflected response content."""
    target = safe_path if safe_path is not None else _safe_path(path)
    sep = "&" if "?" in target else "?"
    try:
        response = client.get(f"{target}{sep}q={_CANARY}")
    except Exception:
        logger.debug("Canary request failed for %s", path, exc_info=True)
        if warnings is not None:
            warnings.append(f"DAST canary failed for {path}")
        return []

    content_type = response.headers.get("Content-Type", "").lower()
    if "html" not in content_type:
        return []
    raw = _raw_response_content(response)
    if isinstance(raw, (bytes, bytearray)):
        if _CANARY_BYTES not in raw:
            return []
    elif _CANARY not in str(raw):
        return []

    return [Finding(
        vuln_type=VulnerabilityType.XSS,
        severity=Severity.MEDIUM,
        endpoint=path,
        file="HTTP response",
        line=0,
        code_snippet=f"GET {path}?q={_CANARY} reflected in response",
        explanation="A harmless canary value was reflected in the response. Review output encoding and content type.",
        fix_recommendation="Contextually escape untrusted output and return the correct content type.",
        source="DAST",
        status="potential",
        rule_id="PYSEC-DAST-001",
        cwe="CWE-79",
    )]


def _run_client_checks(client, routes, active: bool) -> List[Finding]:
    findings: List[Finding] = []
    for route in routes:
        methods = route.methods
        # Skip routes explicitly restricted to non-GET methods (e.g. POST-only)
        # since GET baseline probes only elicit router 405 responses.
        if methods and "GET" not in methods:
            continue
        path = route.path
        safe_path = _safe_path(path)
        findings.extend(_run_baseline(client, path, safe_path=safe_path))
        if active and "GET" in methods:
            findings.extend(_run_canary(client, path, safe_path=safe_path))
    return findings


def run_dast_tests(app, routes, active: bool = False) -> List[Finding]:
    """Run non-invasive baseline checks against a Flask application.

    No query-string, form, JSON, template, SQL, or serialized attack data is
    sent. Source-level analyzers are responsible for identifying vulnerabilities.
    """
    if not routes:
        return []
    client = app.test_client()
    return _run_client_checks(client, routes, active)


def run_django_dast_tests(routes, active: bool = False) -> List[Finding]:
    """Run non-invasive baseline checks against the configured Django app."""
    if not routes:
        return []
    try:
        from django.test import Client as DjangoClient
    except ImportError:
        return []

    client = DjangoClient()
    return _run_client_checks(client, routes, active)


def run_fastapi_dast_tests(app, routes, active: bool = False) -> List[Finding]:
    """Run non-invasive baseline checks against a FastAPI application."""
    if not routes:
        return []
    try:
        from fastapi.testclient import TestClient
    except ImportError:
        return []

    try:
        client = TestClient(app)
    except Exception:
        logger.debug("FastAPI test client setup failed", exc_info=True)
        return []

    try:
        return _run_client_checks(client, routes, active)
    finally:
        if hasattr(client, "close"):
            client.close()
