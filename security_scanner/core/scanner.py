"""Main scanner orchestrator — ties everything together."""
import logging
import re
import time
from typing import List
from ..models.finding import Finding
from ..models.scan_result import ScanResult
from .route_discovery import discover_flask_routes, discover_django_routes, discover_fastapi_routes
from ..analyzers import analyze_route
from ..analyzers.a05_security_misconfiguration import check_flask_config, check_django_config, check_fastapi_config
from ..dynamic.payload_tester import run_dast_tests, run_django_dast_tests, run_fastapi_dast_tests
from ..dynamic.response_analyzer import (
    check_security_headers,
    check_cookie_security,
    check_response_hardening,
)
from ..analyzers.a06_vulnerable_components import audit_dependencies

logger = logging.getLogger(__name__)
_FASTAPI_PATH_PARAM_RE = re.compile(r"\{(\w+)\}")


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
    detected_framework = _detect_framework(app) if framework == "auto" else framework
    result = ScanResult(app_name=_get_app_name(app))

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

    # Step 2: Static Analysis (SAST) on each route using shared single-pass AST facts
    findings_extend = result.findings.extend
    for route in routes:
        src = route.source_code
        if not src:
            continue
        fp = route.file_path
        if fp and ("site-packages" in fp or "dist-packages" in fp):
            continue

        if debug_enabled:
            route_started = time.perf_counter()
            route_findings = analyze_route(route.path, fp or "unknown", src)
            findings_extend(route_findings)
            logger.debug(
                "Analyzed route %s with 11 rules in %.3fs",
                route.path,
                time.perf_counter() - route_started,
            )
        else:
            findings_extend(analyze_route(route.path, fp or "unknown", src))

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
                findings_extend(run_dast_tests(app, routes, active=active_dast))

                client = app.test_client()
                for route in routes[:3]:
                    try:
                        clean_path = route.path.split("<")[0].rstrip("/") or "/"
                        response = client.get(clean_path)
                        headers = dict(response.headers)
                        findings_extend(check_security_headers(headers, route.path))
                        findings_extend(check_cookie_security(headers, route.path))
                        findings_extend(check_response_hardening(headers, route.path))
                        result.routes_tested += 1
                        break
                    except (KeyError, RuntimeError, TypeError, ValueError) as exc:
                        result.warnings.append(f"DAST response check skipped for {route.path}: {exc}")
                        continue

            elif detected_framework == "django":
                findings_extend(run_django_dast_tests(routes, active=active_dast))

                from django.test import Client as DjangoClient
                client = DjangoClient()
                for route in routes[:3]:
                    try:
                        clean_path = route.path.split("<")[0].rstrip("/") or "/"
                        response = client.get(clean_path)
                        headers = dict(response.items()) if hasattr(response, "items") else {}
                        findings_extend(check_security_headers(headers, route.path))
                        findings_extend(check_response_hardening(headers, route.path))
                        result.routes_tested += 1
                        break
                    except (KeyError, RuntimeError, TypeError, ValueError) as exc:
                        result.warnings.append(f"DAST response check skipped for {route.path}: {exc}")
                        continue

            elif detected_framework == "fastapi":
                findings_extend(run_fastapi_dast_tests(app, routes, active=active_dast))

                try:
                    from fastapi.testclient import TestClient
                    client = TestClient(app)
                    for route in routes[:3]:
                        try:
                            clean_path = _FASTAPI_PATH_PARAM_RE.sub("1", route.path)
                            response = client.get(clean_path)
                            headers = dict(response.headers)
                            findings_extend(check_security_headers(headers, route.path))
                            findings_extend(check_cookie_security(headers, route.path))
                            findings_extend(check_response_hardening(headers, route.path))
                            result.routes_tested += 1
                            break
                        except (KeyError, RuntimeError, TypeError, ValueError) as exc:
                            result.warnings.append(f"DAST response check skipped for {route.path}: {exc}")
                            continue
                except (ImportError, RuntimeError, TypeError) as exc:
                    result.warnings.append(f"FastAPI DAST unavailable: {exc}")

        except (ImportError, RuntimeError, TypeError, ValueError) as exc:
            result.warnings.append(f"DAST checks incomplete: {exc}")
            if debug_enabled:
                logger.debug("DAST checks incomplete", exc_info=True)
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
    """Remove duplicate findings (same type + endpoint + line + source)."""
    if len(findings) <= 1:
        return findings
    seen = set()
    seen_add = seen.add
    unique = []
    append = unique.append
    for f in findings:
        key = (f.vuln_type, f.endpoint, f.line, f.code_snippet, f.source)
        if key not in seen:
            seen_add(key)
            append(f)
    return unique
