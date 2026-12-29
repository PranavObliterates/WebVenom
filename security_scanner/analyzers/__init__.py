"""OWASP Top 10 static analyzers for Python web applications.

Each module is prefixed with its OWASP 2021 category number for instant recognition:
  A01 - Broken Access Control       : a01_path_traversal, a01_open_redirect
  A02 - Cryptographic Failures      : a02_hardcoded_secrets, a02_weak_cryptography
  A03 - Injection                   : a03_sql_injection, a03_cross_site_scripting,
                                      a03_command_injection, a03_server_side_template_injection
  A05 - Security Misconfiguration   : a05_security_misconfiguration
  A06 - Vulnerable Components       : a06_vulnerable_components
  A07 - Auth Failures               : a07_broken_authentication (JWT)
  A08 - Software Integrity Failures : a08_insecure_deserialization
  A10 - SSRF                        : a10_server_side_request_forgery
"""
from typing import Dict, List, Optional
from ..models.finding import Finding
from .base import (
    _SINK_CMDI,
    _SINK_CRYPTO,
    _SINK_DESER,
    _SINK_JWT,
    _SINK_PATH,
    _SINK_REDIRECT,
    _SINK_SECRETS,
    _SINK_SQLI,
    _SINK_SSRF,
    _SINK_SSTI,
    _SINK_XSS,
    get_parsed_source,
)
from .a03_sql_injection import SQLInjectionAnalyzer, analyze_parsed as _analyze_sqli
from .a03_cross_site_scripting import XSSAnalyzer, analyze_parsed as _analyze_xss
from .a02_hardcoded_secrets import SecretsAnalyzer, analyze_parsed as _analyze_secrets
from .a03_server_side_template_injection import SSTIAnalyzer, analyze_parsed as _analyze_ssti
from .a08_insecure_deserialization import DeserializationAnalyzer, analyze_parsed as _analyze_deser
from .a03_command_injection import CommandInjectionAnalyzer, analyze_parsed as _analyze_cmdi
from .a01_path_traversal import PathTraversalAnalyzer, analyze_parsed as _analyze_path
from .a10_server_side_request_forgery import SSRFAnalyzer, analyze_parsed as _analyze_ssrf
from .a02_weak_cryptography import WeakCryptoAnalyzer, analyze_parsed as _analyze_crypto
from .a01_open_redirect import OpenRedirectAnalyzer, analyze_parsed as _analyze_redirect
from .a05_security_misconfiguration import check_flask_config, check_django_config, check_fastapi_config
from .a07_broken_authentication import JWTAnalyzer, analyze_parsed as _analyze_jwt
from .a06_vulnerable_components import scan_dependency_manifests, scan_osv_advisories
from .design_logging import analyze_design_logging
from .exceptional_conditions import analyze_exceptional_conditions
from .explicit_security_controls import analyze_explicit_controls
from .a01_access_control import analyze_access_control
from .a02_misconfiguration import analyze_misconfiguration_source

_SHARED_TAINT_MASK = _SINK_SQLI | _SINK_XSS | _SINK_CMDI | _SINK_PATH | _SINK_SSRF | _SINK_REDIRECT


def analyze_route(endpoint: str, file_path: str, source_code: str) -> List[Finding]:
    """Run all 11 static route analyzers in a single shared-AST pass."""
    parsed = get_parsed_source(source_code)
    mask = parsed.sink_mask
    findings: List[Finding] = analyze_design_logging(parsed.tree, endpoint, file_path)
    findings.extend(analyze_exceptional_conditions(parsed.tree, endpoint, file_path))
    findings.extend(analyze_explicit_controls(parsed, endpoint, file_path))
    findings.extend(analyze_access_control(parsed, endpoint, file_path))
    findings.extend(analyze_misconfiguration_source(parsed, endpoint, file_path))
    if not mask:
        return findings
    # Only allocate shared Assign taint memo when 2+ shared-taint rules are active.
    assign_taint: Optional[Dict[int, bool]] = None

    if mask & _SINK_SQLI:
        _analyze_sqli(parsed, endpoint, file_path, findings, assign_taint)
    if mask & _SINK_XSS:
        _analyze_xss(parsed, endpoint, file_path, findings, assign_taint)
    if mask & _SINK_SECRETS:
        _analyze_secrets(parsed, endpoint, file_path, findings)
    if mask & _SINK_SSTI:
        _analyze_ssti(parsed, endpoint, file_path, findings)
    if mask & _SINK_DESER:
        _analyze_deser(parsed, endpoint, file_path, findings)
    if mask & _SINK_CMDI:
        _analyze_cmdi(parsed, endpoint, file_path, findings, assign_taint)
    if mask & _SINK_PATH:
        _analyze_path(parsed, endpoint, file_path, findings, assign_taint)
    if mask & _SINK_SSRF:
        _analyze_ssrf(parsed, endpoint, file_path, findings, assign_taint)
    if mask & _SINK_CRYPTO:
        _analyze_crypto(parsed, endpoint, file_path, findings)
    if mask & _SINK_REDIRECT:
        _analyze_redirect(parsed, endpoint, file_path, findings, assign_taint)
    if mask & _SINK_JWT:
        _analyze_jwt(parsed, endpoint, file_path, findings)
    return findings


__all__ = [
    "SQLInjectionAnalyzer",
    "XSSAnalyzer",
    "SecretsAnalyzer",
    "SSTIAnalyzer",
    "DeserializationAnalyzer",
    "CommandInjectionAnalyzer",
    "PathTraversalAnalyzer",
    "SSRFAnalyzer",
    "WeakCryptoAnalyzer",
    "OpenRedirectAnalyzer",
    "JWTAnalyzer",
    "analyze_route",
    "check_flask_config",
    "check_django_config",
    "check_fastapi_config",
    "scan_dependency_manifests",
    "scan_osv_advisories",
]
