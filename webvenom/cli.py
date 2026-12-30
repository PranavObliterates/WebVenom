"""Command Line Interface for WebVenom."""
import argparse
import importlib
import inspect
import logging
import os
import sys
from typing import Optional, Tuple

logger = logging.getLogger(__name__)


SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

DEFAULT_FAIL_ON = "HIGH"


# Lazy symbol table preserves unittest.mock.patch targets (e.g. webvenom.cli.scan_remote_url)
# while avoiding eager imports of heavy scan/reporting dependencies during --help or unused paths.
_LAZY_IMPORTS = {
    "requests": ("requests", None),
    "scan_app": ("security_scanner.core.scanner", "scan_app"),
    "Severity": ("security_scanner.models.finding", "Severity"),
    "print_report": ("security_scanner.reporting.console", "print_report"),
    "save_json_report": ("security_scanner.reporting.json_report", "save_json_report"),
    "save_html_report": ("security_scanner.reporting.html_report", "save_html_report"),
    "save_pdf_report": ("security_scanner.reporting.pdf_report", "save_pdf_report"),
    "save_sarif_report": ("security_scanner.reporting.sarif_report", "save_sarif_report"),
    "ScopeError": ("security_scanner.dynamic.remote", "ScopeError"),
    "scan_remote_url": ("security_scanner.dynamic.remote", "scan_remote_url"),
    "scan_dependency_manifests": ("security_scanner.analyzers.a06_vulnerable_components", "scan_dependency_manifests"),
    "scan_osv_advisories": ("security_scanner.analyzers.a06_vulnerable_components", "scan_osv_advisories"),
    "__version__": ("webvenom", "__version__"),
}


def _resolve(name: str):
    existing = globals().get(name)
    if existing is not None:
        return existing
    module_name, attr_name = _LAZY_IMPORTS[name]
    mod = importlib.import_module(module_name)
    value = mod if attr_name is None else getattr(mod, attr_name)
    globals()[name] = value
    return value


def __getattr__(name: str):
    if name in _LAZY_IMPORTS:
        return _resolve(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class _LazyVersionAction(argparse.Action):
    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help="show program's version number and exit"):
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        version = _resolve("__version__")
        parser._print_message(f"webvenom {version}\n", sys.stdout)
        parser.exit()


def _split_target_spec(target: str) -> Tuple[str, Optional[str]]:
    """Split optional ':attr_name' suffix while preserving Windows drive prefixes."""
    if ":" in target and not os.path.exists(target):
        parts = target.rsplit(":", 1)
        is_win_drive = os.name == "nt" and len(parts[0]) == 1 and parts[0].isalpha()
        if len(parts) == 2 and not is_win_drive and parts[1].isidentifier():
            return parts[0], parts[1]
    return target, None


def _unwrap_factory(app_obj):
    """Invoke zero-argument factory functions without calling WSGI/ASGI app instances."""
    if (inspect.isfunction(app_obj) or inspect.ismethod(app_obj)) and not hasattr(app_obj, "wsgi_app"):
        return app_obj()
    return app_obj


def load_cli_config(target: str = "") -> dict:
    """Load configuration from .webvenomrc, .pysecurerc, or pyproject.toml."""
    file_part, _ = _split_target_spec(target) if target else ("", None)
    if file_part and os.path.isdir(file_part):
        target_dir = os.path.abspath(file_part)
    elif file_part and os.path.isfile(file_part):
        target_dir = os.path.dirname(os.path.abspath(file_part))
    else:
        target_dir = os.getcwd()

    cwd_abs = os.path.abspath(os.getcwd())
    search_dirs = [cwd_abs]
    if target_dir and os.path.normcase(target_dir) != os.path.normcase(cwd_abs):
        search_dirs.append(target_dir)

    for d in search_dirs:
        for rc_name in (".webvenomrc", ".pysecurerc"):
            rc_path = os.path.join(d, rc_name)
            if os.path.isfile(rc_path):
                try:
                    import json
                    with open(rc_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, dict):
                        return data
                except Exception:
                    logger.debug("Could not read config at %s", rc_path, exc_info=True)

        pyproj_path = os.path.join(d, "pyproject.toml")
        if os.path.isfile(pyproj_path):
            try:
                try:
                    import tomllib
                except ImportError:
                    import tomli as tomllib
                with open(pyproj_path, "rb") as f:
                    data = tomllib.load(f)
                    cfg = data.get("tool", {}).get("webvenom") or data.get("tool", {}).get("pysecure")
                    if cfg and isinstance(cfg, dict):
                        return cfg
            except Exception:
                logger.debug("Could not read settings from %s", pyproj_path, exc_info=True)
    return {}


def load_app_from_path(app_target: str):
    """Load Flask, Django, or FastAPI app object from file path, directory, or module string.

    Supports:
        - "path/to/project_dir" (finds app.py, wsgi.py, manage.py)
        - "path/to/app.py" (looks for 'app' or 'application')
        - "path/to/app.py:app"
        - "C:\\path\\to\\app.py:app"
        - "path/to/manage.py" (initializes Django and gets WSGI application)
        - "my_module.wsgi:application"
    """
    import importlib.util
    import re

    cwd = os.getcwd()
    if cwd not in sys.path:
        sys.path.insert(0, cwd)

    file_part, var_name = _split_target_spec(app_target)
    abs_path = os.path.abspath(file_part)

    # If target is a directory, resolve to an entry point file
    if os.path.isdir(abs_path):
        candidates = ["app.py", "wsgi.py", "manage.py", "main.py", "application.py"]
        found_target = None
        for cand in candidates:
            cand_path = os.path.join(abs_path, cand)
            if os.path.isfile(cand_path):
                found_target = cand_path
                break
        if not found_target:
            for root, dirs, files in os.walk(abs_path):
                dirs[:] = [d for d in dirs if d not in (".git", ".venv", "venv", "__pycache__", "node_modules")]
                for cand in candidates:
                    if cand in files:
                        found_target = os.path.join(root, cand)
                        break
                if found_target:
                    break
        if found_target:
            abs_path = found_target
            file_part = found_target
        else:
            raise FileNotFoundError(
                f"Directory '{app_target}' contains no recognizable entry point (app.py, wsgi.py, manage.py)."
            )

    if os.path.isfile(abs_path):
        app_dir = os.path.dirname(abs_path)
        parent_dir = os.path.dirname(app_dir)
        grandparent_dir = os.path.dirname(parent_dir)
        for p in (app_dir, parent_dir, grandparent_dir):
            if p and os.path.isdir(p) and p not in sys.path:
                sys.path.insert(0, p)

        spec = importlib.util.spec_from_file_location("webvenom_target_app", abs_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not load module specification from '{file_part}'")
        mod = importlib.util.module_from_spec(spec)
        previous_module = sys.modules.get(spec.name)
        sys.modules[spec.name] = mod
        keep_module = False
        try:
            try:
                logger.debug("Loading application module from %s", abs_path)
                spec.loader.exec_module(mod)
                django_conf = sys.modules.get("django.conf")
                if django_conf is not None:
                    dj_settings = getattr(django_conf, "settings", None)
                    if (
                        dj_settings is not None
                        and getattr(dj_settings, "configured", False)
                        and getattr(dj_settings, "ROOT_URLCONF", None) == spec.name
                    ):
                        keep_module = True
            except Exception as e:
                # Check if this is a Django file requiring settings
                if "DJANGO_SETTINGS_MODULE" in str(e) or not os.environ.get("DJANGO_SETTINGS_MODULE"):
                    try:
                        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        m = re.search(r"['\"]DJANGO_SETTINGS_MODULE['\"]\s*,\s*['\"]([^'\"]+)['\"]", content)
                        if m:
                            os.environ.setdefault("DJANGO_SETTINGS_MODULE", m.group(1))
                            import django
                            django.setup()
                            from django.core.wsgi import get_wsgi_application
                            return get_wsgi_application()
                    except Exception:
                        logger.debug("Django application fallback failed for %s", abs_path, exc_info=True)
                raise
        finally:
            if not keep_module:
                if previous_module is None:
                    sys.modules.pop(spec.name, None)
                else:
                    sys.modules[spec.name] = previous_module

        if var_name:
            app_obj = getattr(mod, var_name, None)
        else:
            app_obj = getattr(mod, "app", None)
            if app_obj is None:
                app_obj = getattr(mod, "application", None)

        if app_obj is None and not var_name:
            # Check if this is a Django manage.py or contains DJANGO_SETTINGS_MODULE
            try:
                with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                m = re.search(r"['\"]DJANGO_SETTINGS_MODULE['\"]\s*,\s*['\"]([^'\"]+)['\"]", content)
                if m:
                    settings_mod = m.group(1)
                    os.environ.setdefault("DJANGO_SETTINGS_MODULE", settings_mod)
                    import django
                    django.setup()
                    from django.core.wsgi import get_wsgi_application
                    return get_wsgi_application()
            except Exception:
                logger.debug("Django manage.py fallback failed for %s", abs_path, exc_info=True)

        if app_obj is None:
            attr_desc = f"'{var_name}'" if var_name else "'app' or 'application'"
            raise AttributeError(f"Could not find {attr_desc} object in '{file_part}'.")
        return _unwrap_factory(app_obj)

    # If not a file/dir and input contains path separators or file extension, fail fast
    if not os.path.exists(abs_path) and ("/" in file_part or "\\" in file_part or file_part.endswith(".py")):
        raise FileNotFoundError(f"Target path does not exist: '{app_target}'")

    # Try standard Python module import
    try:
        mod = importlib.import_module(file_part)
        if var_name:
            app_obj = getattr(mod, var_name, None)
        else:
            app_obj = getattr(mod, "app", None)
            if app_obj is None:
                app_obj = getattr(mod, "application", None)
        if app_obj is None:
            attr_desc = f"'{var_name}'" if var_name else "'app' or 'application'"
            raise AttributeError(f"Could not find {attr_desc} object in module '{file_part}'.")
        return _unwrap_factory(app_obj)
    except Exception as e:
        raise ImportError(f"Cannot load target '{app_target}': {e}") from e


def _emit_optional_reports(result, args, *, print_sarif_msg: bool, prompt_for_pdf_key: bool) -> None:
    if args.json:
        _resolve("save_json_report")(result, args.json)
    if args.html:
        _resolve("save_html_report")(result, args.html)
    if args.sarif:
        _resolve("save_sarif_report")(result, args.sarif)
        if print_sarif_msg:
            print(f"   [*] GitHub Code Scanning report saved to: {args.sarif}")
    if args.pdf:
        pdf_kwargs = {"prompt_for_key": prompt_for_pdf_key}
        if getattr(args, "pdf_offline", False):
            pdf_kwargs = {"offline": True}
        elif hasattr(args, "api_key"):
            pdf_kwargs["api_key"] = args.api_key
        _resolve("save_pdf_report")(result, args.pdf, **pdf_kwargs)
        if print_sarif_msg:
            print(f"   [*] PDF report saved to: {args.pdf}")


def _fail_threshold(parser, value) -> int:
    threshold = SEVERITY_ORDER.get(str(value).upper())
    if threshold is None:
        parser.error("Invalid fail_on configuration")
    return threshold


def _scan_exit_code(result, threshold: int) -> int:
    """Incomplete scans take precedence over severity-policy failures."""
    if result.incomplete:
        return 2
    return int(any(SEVERITY_ORDER[f.severity.value] >= threshold for f in result.findings))


def _finish_scan(result, args, exit_code: int, *, print_sarif_msg: bool) -> None:
    try:
        _resolve("print_report")(result)
        _emit_optional_reports(result, args, print_sarif_msg=print_sarif_msg, prompt_for_pdf_key=False)
    except Exception as exc:
        if args.debug:
            logger.exception("Report generation failed")
        print(f"[!] Report generation failed: {exc}", file=sys.stderr)
        sys.exit(2)
    sys.exit(exit_code)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    else:
        argv = list(argv)

    parser = argparse.ArgumentParser(
        prog="webvenom",
        description="WebVenom: Embedded SAST + DAST Security Scanner for Python Web Applications.",
    )
    parser.add_argument("--version", action=_LazyVersionAction)

    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # scan subcommand
    scan_parser = subparsers.add_parser("scan", help="Scan a Flask, Django, or FastAPI application")
    scan_parser.add_argument(
        "target",
        help="Path to Python file or module (e.g. app.py, app.py:app, or wsgi:application)"
    )
    scan_parser.add_argument(
        "--static-only",
        action="store_true",
        help="Parse Python files without importing or executing target code."
    )
    scan_parser.add_argument(
        "--active-dast",
        action="store_true",
        help="Send harmless canary probes through the local framework test client (opt-in).",
    )
    scan_parser.add_argument(
        "--dependencies",
        action="store_true",
        help="Audit dependency manifests for unpinned requirements.",
    )
    scan_parser.add_argument(
        "--installed-dependencies", metavar="DIR",
        help="Read an explicit target environment site-packages metadata directory without importing packages.",
    )
    scan_parser.add_argument(
        "--osv",
        action="store_true",
        help="Query OSV.dev for known advisories affecting pinned dependencies (network required).",
    )
    scan_parser.add_argument(
        "--json",
        metavar="FILE",
        help="Save report to JSON file."
    )
    scan_parser.add_argument(
        "--html",
        metavar="FILE",
        help="Save report to HTML file."
    )
    scan_parser.add_argument(
        "--pdf",
        metavar="FILE",
        help="Save a PDF report with optional Gemini advice."
    )
    scan_parser.add_argument(
        "--github-report",
        "--sarif",
        dest="sarif",
        metavar="FILE",
        help="Export GitHub Code Scanning alert report (OASIS SARIF format)."
    )
    scan_parser.add_argument(
        "--api-key",
        metavar="KEY",
        help="Gemini key for optional PDF advice. Prefer GEMINI_API_KEY to avoid shell history."
    )
    scan_parser.add_argument(
        "--no-ai-prompt",
        action="store_true",
        help="Do not prompt for Gemini API key interactively in the terminal."
    )
    scan_parser.add_argument(
        "--severity",
        type=lambda s: s.upper(),
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Minimum severity level to include in findings and reports."
    )
    scan_parser.add_argument(
        "--ignore",
        metavar="RULES",
        help="Comma-separated list of vulnerability types or rule IDs to ignore (e.g. DEBUG_MODE,WEAK_CRYPTO)."
    )
    scan_parser.add_argument(
        "--debug",
        action="store_true",
        help="Log detailed scan stages and show tracebacks for failures.",
    )

    url_parser = subparsers.add_parser(
        "scan-url",
        help="Crawl and passively scan a localhost/private-network web application.",
    )
    url_parser.add_argument("url", help="HTTP(S) URL on localhost or a private IP address.")
    for scan_command in (scan_parser, url_parser):
        scan_command.add_argument(
            "--pdf-offline", action="store_true",
            help="Generate the PDF locally without Gemini, ignoring all API keys. Applies only to reporting.",
        )
        scan_command.add_argument(
            "--fail-on",
            type=lambda s: s.upper(),
            choices=list(SEVERITY_ORDER),
            help="Exit with code 1 for findings at or above this severity (default: HIGH).",
        )
        scan_command.add_argument("--owasp-edition", choices=("2021", "2025"), default="2025", help="Report taxonomy edition (default: 2025).")
    url_parser.add_argument("--max-pages", type=int, default=50, help="Maximum HTML pages to crawl (default: 50).")
    url_parser.add_argument("--max-depth", type=int, default=3, help="Maximum link depth (default: 3).")
    url_parser.add_argument("--max-requests", type=int, default=150, help="Hard request budget (default: 150).")
    url_parser.add_argument("--delay", type=float, default=0.25, help="Minimum seconds between requests (default: 0.25).")
    url_parser.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds (default: 5).")
    url_parser.add_argument("--active", action="store_true", help="Send harmless reflection canaries to HTML pages.")
    url_parser.add_argument("--auth-config", help="JSON login and explicit authorization rules; secrets must use environment references.")
    url_parser.add_argument("--browser", action="store_true", help="Use optional Playwright to crawl rendered JavaScript pages.")
    url_parser.add_argument("--dependencies", metavar="DIR", help="Also audit dependency manifests under a directory.")
    url_parser.add_argument("--osv", action="store_true", help="Query OSV.dev for pinned dependency advisories.")
    url_parser.add_argument("--json", metavar="FILE", help="Save JSON report.")
    url_parser.add_argument("--html", metavar="FILE", help="Save HTML report.")
    url_parser.add_argument("--pdf", metavar="FILE", help="Save PDF report.")
    url_parser.add_argument(
        "--github-report",
        "--sarif",
        dest="sarif",
        metavar="FILE",
        help="Export GitHub Code Scanning alert report (OASIS SARIF format)."
    )
    url_parser.add_argument(
        "--debug",
        action="store_true",
        help="Log detailed crawl requests and show tracebacks for failures.",
    )

    if argv and argv[0] == "help":
        if len(argv) == 1:
            parser.print_help()
            sys.exit(0)
        if argv[1] == "scan":
            scan_parser.print_help()
            sys.exit(0)
        if argv[1] == "scan-url":
            url_parser.print_help()
            sys.exit(0)
        parser.error(f"Unknown command: {argv[1]}")

    # Convenience: if user runs `webvenom app.py` instead of `webvenom scan app.py`
    if argv and not argv[0].startswith("-") and argv[0] not in ("scan", "scan-url", "help"):
        argv = ["scan"] + argv

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        sys.exit(0 if len(argv) == 0 else 1)

    logging.basicConfig(
        level=logging.WARNING,
        format="[%(levelname)s] %(name)s: %(message)s",
    )
    if args.debug:
        logger.setLevel(logging.DEBUG)
        logging.getLogger("security_scanner").setLevel(logging.DEBUG)

    if args.command == "scan":
        if args.osv and not (args.dependencies or args.installed_dependencies):
            parser.error("--osv requires --dependencies or --installed-dependencies.")
        if args.active_dast and args.static_only:
            parser.error("--active-dast cannot be used with --static-only.")
        cfg = load_cli_config(args.target)
        threshold_val = _fail_threshold(parser, args.fail_on or cfg.get("fail_on", DEFAULT_FAIL_ON))
        dep_file_part, _ = _split_target_spec(args.target)
        dep_root = ""
        if args.dependencies:
            dep_root = (
                os.path.abspath(dep_file_part)
                if os.path.isdir(dep_file_part)
                else os.path.dirname(os.path.abspath(dep_file_part))
            )

        mode = "DAST + active canaries" if args.active_dast else ("DAST" if not args.static_only else "Static Only")
        print(f"[*] Starting WebVenom scan (SAST + {mode})...")
        try:
            if args.static_only:
                from security_scanner.core.source_scan import scan_source
                result = scan_source(dep_file_part, dependency_root=dep_root, osv_lookup=args.osv)
            else:
                app = load_app_from_path(args.target)
                result = _resolve("scan_app")(
                    app, dynamic=True, active_dast=args.active_dast,
                    dependency_root=dep_root, osv_lookup=args.osv,
                )
            if args.installed_dependencies:
                from security_scanner.analyzers.installed_inventory import audit_installed_inventory
                inventory, findings, warnings = audit_installed_inventory(args.installed_dependencies, osv_lookup=args.osv)
                result.dependency_inventory = inventory
                result.scan_modes.append('inventory')
                if args.osv and 'osv' not in result.scan_modes:
                    result.scan_modes.append('osv')
                result.findings.extend(findings)
                result.warnings.extend(warnings)
                result.incomplete |= bool(warnings)
        except Exception as e:
            if args.debug:
                logger.exception("Scan failed")
            print(f"[!] Scan failed: {e}", file=sys.stderr)
            sys.exit(2)

        result.owasp_edition = args.owasp_edition

        severity_filter = args.severity or cfg.get("severity")
        ignore_rules = args.ignore or cfg.get("ignore", [])
        if isinstance(ignore_rules, list):
            ignore_rules = ",".join(ignore_rules)

        pre_filter_count = len(result.findings)
        if ignore_rules:
            ignore_set = {x.strip().upper() for x in ignore_rules.split(",") if x.strip()}
            result.findings = [
                f for f in result.findings
                if f.vuln_type.value.upper() not in ignore_set
                and (not f.rule_id or f.rule_id.upper() not in ignore_set)
            ]

        exit_code = _scan_exit_code(result, threshold_val)
        if severity_filter:
            min_sev = SEVERITY_ORDER.get(str(severity_filter).upper(), 0)
            result.findings = [f for f in result.findings if SEVERITY_ORDER.get(f.severity.value, 0) >= min_sev]

        if len(result.findings) != pre_filter_count:
            result.warnings.append(f"Report filters excluded {pre_filter_count - len(result.findings)} finding(s); displayed counts are not the unfiltered scan total.")
        _finish_scan(result, args, exit_code, print_sarif_msg=True)

    if args.command == "scan-url":
        if args.max_pages < 1 or args.max_depth < 0 or args.max_requests < 1:
            parser.error("max-pages and max-requests must be positive; max-depth cannot be negative.")
        if args.delay < 0.1 or args.timeout <= 0 or args.timeout > 30:
            parser.error("delay must be at least 0.1 seconds and timeout must be between 0 and 30 seconds.")
        if args.osv and not args.dependencies:
            parser.error("--osv requires --dependencies DIR.")

        cfg = load_cli_config()
        threshold_val = _fail_threshold(parser, args.fail_on or cfg.get("fail_on", DEFAULT_FAIL_ON))
        scope_error_cls = _resolve("ScopeError")
        requests_mod = _resolve("requests")
        try:
            result = _resolve("scan_remote_url")(
                args.url,
                max_pages=args.max_pages,
                max_depth=args.max_depth,
                max_requests=args.max_requests,
                delay=args.delay,
                timeout=args.timeout,
                active=args.active,
                auth_config_path=args.auth_config,
                browser=args.browser,
            )
            if args.dependencies:
                from security_scanner.analyzers.a06_vulnerable_components import audit_dependencies
                dep_findings, dep_warnings = audit_dependencies(args.dependencies, osv_lookup=args.osv)
                result.scan_modes.append('dependencies')
                if args.osv:
                    result.scan_modes.append('osv')
                result.findings.extend(dep_findings)
                result.warnings.extend(dep_warnings)
                result.incomplete |= bool(dep_warnings)
        except (scope_error_cls, OSError, ValueError, requests_mod.RequestException) as exc:
            if args.debug:
                logger.exception("Remote scan failed")
            print(f"[!] Remote scan failed: {exc}", file=sys.stderr)
            sys.exit(2)
        except Exception as exc:
            if args.debug:
                logger.exception("Remote scan failed unexpectedly")
            print(f"[!] Remote scan failed: {exc}", file=sys.stderr)
            sys.exit(2)

        result.owasp_edition = args.owasp_edition
        _finish_scan(result, args, _scan_exit_code(result, threshold_val), print_sarif_msg=False)


if __name__ == "__main__":
    main()
