"""Main scanner orchestrator — ties everything together."""
import logging
import time
from typing import Any, Dict, List
from ..models.finding import Finding
from ..models.scan_result import ScanResult
from .route_discovery import (
    _is_third_party_path,
    discover_django_routes,
    discover_fastapi_routes,
    discover_flask_routes,
)
from ..analyzers import analyze_route
from ..analyzers.a05_security_misconfiguration import check_flask_config, check_django_config, check_fastapi_config
from ..dynamic.payload_tester import _safe_path, _baseline_error, _run_canary
from ..dynamic.response_analyzer import (
    check_security_headers,
    check_cookie_security,
    check_response_hardening,
)
from ..analyzers.a06_vulnerable_components import audit_dependencies

logger = logging.getLogger(__name__)


def _extract_response_headers(response, *, is_django: bool = False) -> Dict[str, Any]:
    """Build a header dict preserving all Set-Cookie values across Flask, Django, and FastAPI."""
    if is_django:
        headers: Dict[str, Any] = dict(response.items()) if hasattr(response, "items") else {}
        cookies = getattr(response, "cookies", None)
        if cookies:
            cookie_headers = [m.OutputString() for m in cookies.values()]
            if cookie_headers:
                headers["Set-Cookie"] = cookie_headers
        return headers

    raw_headers = getattr(response, "headers", None)
    if raw_headers is None:
        return {}
    headers = dict(raw_headers)
    if hasattr(raw_headers, "getlist"):
        cookie_list = raw_headers.getlist("Set-Cookie")
        if cookie_list:
            headers.pop("set-cookie", None)
            headers["Set-Cookie"] = cookie_list
    elif hasattr(raw_headers, "get_list"):
        try:
            cookie_list = raw_headers.get_list("set-cookie", split_commas=False)
        except TypeError:
            cookie_list = raw_headers.get_list("set-cookie")
        if cookie_list:
            headers.pop("set-cookie", None)
            headers["Set-Cookie"] = cookie_list
    return headers


def _run_passive_response_checks(
    client,
    routes,
    result: ScanResult,
    *,
    is_django: bool = False,
    debug_enabled: bool = False,
    active: bool = False,
) -> None:
    """Inspect each GET-capable route once, reusing the baseline response."""
    candidate_routes = [r for r in routes if not r.methods or "GET" in r.methods]
    for route in candidate_routes:
        try:
            clean_path = _safe_path(route.path)
            result.requests_attempted += 1
            response = client.get(clean_path)
            if response.status_code >= 500:
                result.findings.append(_baseline_error(route.path, response.status_code, ""))
            headers = _extract_response_headers(response, is_django=is_django)
            result.findings.extend(check_security_headers(headers, route.path))
            result.findings.extend(check_cookie_security(headers, route.path))
            result.findings.extend(check_response_hardening(headers, route.path))
            result.routes_tested += 1
            if active and "GET" in route.methods:
                result.requests_attempted += 1
                result.findings.extend(_run_canary(client, route.path, safe_path=clean_path, warnings=result.warnings))
        except Exception as exc:
            result.warnings.append(f"DAST response check skipped for {route.path}: {type(exc).__name__}")
            result.incomplete = True
            if debug_enabled:
                logger.debug("DAST response check skipped for %s", route.path, exc_info=True)
            continue


def scan_app(
    app,
    dynamic: bool = True,
    framework: str = "auto",
    active_dast: bool = False,
    dependency_root: str = "",
    osv_lookup: bool = False,
) -> ScanResult:
    """
    Main entry point: scan a web application for security vulnerabilities.

    This is the primary public API of the security_scanner library.

    Usage:
        from security_scanner import scan_app
        result = scan_app(app)

    Args:
        app: The Flask/Django application object.
             For Django, pass the result of django.core.wsgi.get_wsgi_application()
             or the Django settings module.
        dynamic: Whether to run passive dynamic checks (DAST). No exploit
            payloads are generated or sent.
        framework: "flask", "django", or "auto" (detect automatically).
        active_dast: Enable harmless canary probes in addition to passive checks.
        dependency_root: Optional project path to audit dependency manifests.
        osv_lookup: Query OSV.dev for pinned dependency advisories.

    Returns:
        ScanResult with all findings.
    """
    start_time = time.perf_counter()
    debug_enabled = logger.isEnabledFor(logging.DEBUG)

    # Detect framework
    detected_framework = _detect_framework(app) if framework == "auto" else framework.lower()
    result = ScanResult(app_name=_get_app_name(app), scan_modes=['sast', 'framework-config'])
    if dynamic:
        result.scan_modes.append('dast')
    if dynamic and active_dast:
        result.scan_modes.append('active')
    if dependency_root:
        result.scan_modes.append('dependencies')
    if osv_lookup:
        result.scan_modes.append('osv')

    # Step 1: Discover routes (skip reading source of third-party packages)
    if detected_framework == "flask":
        routes = discover_flask_routes(app, skip_third_party_source=True)
    elif detected_framework == "django":
        routes = discover_django_routes(skip_third_party_source=True)
    elif detected_framework == "fastapi":
        routes = discover_fastapi_routes(app, skip_third_party_source=True)
    else:
        raise NotImplementedError(f"Framework '{detected_framework}' not yet supported.")

    result.routes_scanned = len(routes)
    if debug_enabled:
        logger.debug("Discovered %d %s routes for %s", len(routes), detected_framework, result.app_name)

    if dependency_root:
        dep_findings, dep_warnings = audit_dependencies(dependency_root, osv_lookup=osv_lookup)
        result.findings.extend(dep_findings)
        result.warnings.extend(dep_warnings)
        result.incomplete |= bool(dep_warnings)

    # Step 2: Static Analysis (SAST) on each route using shared single-pass AST facts
    findings_extend = result.findings.extend
    for route in routes:
        src = route.source_code
        if not src:
            if not _is_third_party_path(route.file_path):
                result.warnings.append(f"Source unavailable for {route.path}")
                result.incomplete = True
            continue
        fp = route.file_path
        if _is_third_party_path(fp):
            continue

        route_started = time.perf_counter() if debug_enabled else 0.0
        try:
            route_findings = analyze_route(route.path, fp or "unknown", src)
        except (SyntaxError, ValueError, RecursionError) as exc:
            result.warnings.append(f"Source skipped for {route.path}: {type(exc).__name__}")
            result.incomplete = True
            continue
        for finding in route_findings:
            if finding.line > 0:
                finding.line = finding.line + route.source_start_line - 1 if route.source_start_line else 0
        findings_extend(route_findings)
        if debug_enabled:
            logger.debug(
                "Analyzed route %s with 11 rules in %.3fs",
                route.path,
                time.perf_counter() - route_started,
            )

    # Step 3: Global configuration checks
    if detected_framework == "flask":
        findings_extend(check_flask_config(app))
    elif detected_framework == "django":
        findings_extend(check_django_config())
    elif detected_framework == "fastapi":
        findings_extend(check_fastapi_config(app))

    # Step 4: Dynamic Analysis (DAST)
    if dynamic:
        dast_started = time.perf_counter() if debug_enabled else 0.0
        try:
            if detected_framework == "flask":

                _run_passive_response_checks(
                    app.test_client(), routes, result, is_django=False, debug_enabled=debug_enabled, active=active_dast
                )

            elif detected_framework == "django":

                from django.test import Client as DjangoClient
                _run_passive_response_checks(
                    DjangoClient(), routes, result, is_django=True, debug_enabled=debug_enabled, active=active_dast
                )

            elif detected_framework == "fastapi":

                try:
                    from fastapi.testclient import TestClient
                    with TestClient(app) as client:
                        _run_passive_response_checks(
                            client, routes, result, is_django=False, debug_enabled=debug_enabled, active=active_dast
                        )
                except (ImportError, RuntimeError, TypeError) as exc:
                    result.warnings.append(f"FastAPI DAST unavailable: {type(exc).__name__}")
                    result.incomplete = True

        except (ImportError, RuntimeError, TypeError, ValueError) as exc:
            result.warnings.append(f"DAST checks incomplete: {type(exc).__name__}")
            result.incomplete = True
            if debug_enabled:
                logger.debug("DAST checks incomplete", exc_info=True)
        if any(w.startswith("DAST canary") for w in result.warnings):
            result.incomplete = True
        if debug_enabled:
            logger.debug("Completed DAST checks in %.3fs", time.perf_counter() - dast_started)

    # Step 5: Deduplicate
    result.findings = _deduplicate(result.findings)

    result.scan_duration_seconds = time.perf_counter() - start_time
    if debug_enabled:
        logger.debug(
            "Scan completed: %d findings, %d/%d routes tested, %.3fs",
            len(result.findings),
            result.routes_tested,
            result.routes_scanned,
            result.scan_duration_seconds,
        )
    return result


def _detect_framework(app) -> str:
    """Auto-detect which web framework the app uses."""
    module = type(app).__module__.lower()
    class_name = type(app).__name__.lower()

    if "flask" in module:
        return "flask"
    elif "django" in module or "wsgihandler" in class_name:
        return "django"
    elif "fastapi" in module or "starlette" in module:
        return "fastapi"
    elif hasattr(app, "url_map") and hasattr(app, "view_functions"):
        return "flask"
    elif hasattr(app, "routes") and hasattr(app, "router"):
        return "fastapi"
    else:
        raise ValueError(
            f"Cannot detect framework from {type(app).__name__} ({module}). "
            f"Currently supported: Flask, Django, FastAPI."
        )


def _get_app_name(app) -> str:
    """Get a readable name for the application."""
    if hasattr(app, "title") and isinstance(app.title, str):
        return app.title
    if hasattr(app, "import_name"):
        return app.import_name
    if hasattr(app, "name"):
        return app.name
    module = type(app).__module__
    return module if module != "builtins" else "unknown_app"


def _deduplicate(findings: List[Finding]) -> List[Finding]:
    """Remove duplicate findings (same type + endpoint + line + snippet + source + rule_id)."""
    if len(findings) <= 1:
        return findings
    seen = set()
    seen_add = seen.add
    unique = []
    append = unique.append
    for f in findings:
        key = (f.vuln_type, f.endpoint, f.file, f.line, f.code_snippet, f.source, f.rule_id)
        if key not in seen:
            seen_add(key)
            append(f)
    return unique
