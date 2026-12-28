"""Discovers all routes registered in a web application."""
from dataclasses import dataclass
from functools import lru_cache
import inspect
import os
import tokenize
from typing import Callable, Dict, List, Optional, Tuple


@dataclass
class RouteInfo:
    """Information about a single route/endpoint."""
    path: str
    methods: List[str]
    view_function: Callable
    view_function_name: str
    file_path: Optional[str] = None
    source_code: Optional[str] = None
    source_start_line: int = 1


_IGNORED_HTTP_METHODS = frozenset(("HEAD", "OPTIONS"))


@lru_cache(maxsize=16)
def _read_file_lines(file_path: str, mtime_ns: int, file_size: int) -> Optional[Tuple[str, ...]]:
    """Read and cache source lines of a Python file keyed by stat metadata."""
    try:
        with tokenize.open(file_path) as handle:
            return tuple(handle.readlines())
    except (OSError, UnicodeDecodeError):
        return None


@lru_cache(maxsize=256)
def _extract_func_source_cached(
    file_path: str, mtime_ns: int, file_size: int, firstlineno: int
) -> Optional[str]:
    """Extract a single function block using cached file lines without whole-file AST parsing."""
    lines = _read_file_lines(file_path, mtime_ns, file_size)
    if lines is None:
        return None
    lnum = firstlineno - 1
    if not (0 <= lnum < len(lines)):
        return None
    head = lines[lnum].lstrip()
    if not head.startswith(("@", "def ", "async def ", "async\tdef ")):
        return None
    try:
        return "".join(inspect.getblock(lines[lnum:]))
    except (IndentationError, tokenize.TokenError, SyntaxError):
        return None


def _is_third_party_path(path: Optional[str]) -> bool:
    if not path:
        return False
    parts = path.replace("\\", "/").split("/")
    return "site-packages" in parts or "dist-packages" in parts


def _get_file_stat(
    file_path: str, file_stat_cache: Dict[str, Optional[Tuple[int, int]]]
) -> Optional[Tuple[int, int]]:
    if file_path in file_stat_cache:
        return file_stat_cache[file_path]
    try:
        st = os.stat(file_path)
        meta: Optional[Tuple[int, int]] = (st.st_mtime_ns, st.st_size)
    except OSError:
        meta = None
    file_stat_cache[file_path] = meta
    return meta


def _extract_source_and_file(
    target_obj,
    func_cache: Dict[int, Tuple[Optional[str], Optional[str]]],
    file_stat_cache: Dict[str, Optional[Tuple[int, int]]],
    skip_third_party_source: bool = False,
) -> Tuple[Optional[str], Optional[str]]:
    """Extract source code and file path with stat/block caching and optional 3rd-party skip."""
    obj_id = id(target_obj)
    cached = func_cache.get(obj_id)
    if cached is not None:
        return cached

    unwrapped = inspect.unwrap(target_obj) if hasattr(target_obj, "__wrapped__") else target_obj

    file_path: Optional[str] = None
    if unwrapped is not target_obj:
        try:
            file_path = inspect.getfile(unwrapped)
        except (OSError, TypeError):
            file_path = None
    if file_path is None:
        try:
            file_path = inspect.getfile(target_obj)
        except (OSError, TypeError):
            file_path = None

    if skip_third_party_source and _is_third_party_path(file_path):
        res = (None, file_path)
        func_cache[obj_id] = res
        return res

    # Fast path: extract block from cached file lines using __code__ line offset
    code = getattr(unwrapped, "__code__", None)
    if code is not None and inspect.isfunction(unwrapped):
        target_file = code.co_filename
        if skip_third_party_source and _is_third_party_path(target_file):
            res = (None, target_file or file_path)
            func_cache[obj_id] = res
            return res
        meta = _get_file_stat(target_file, file_stat_cache)
        if meta is not None:
            src = _extract_func_source_cached(target_file, meta[0], meta[1], code.co_firstlineno)
            if src is not None:
                res = (src, target_file or file_path)
                func_cache[obj_id] = res
                return res

    # Standard inspect fallback (class-based views, dynamic/exec functions, etc.)
    source: Optional[str] = None
    resolved_file = file_path
    candidates = (unwrapped, target_obj) if unwrapped is not target_obj else (target_obj,)
    for cand in candidates:
        try:
            source = inspect.getsource(cand)
            try:
                resolved_file = inspect.getfile(cand)
            except (OSError, TypeError):
                pass
            break
        except (OSError, TypeError):
            continue

    res = (source, resolved_file)
    func_cache[obj_id] = res
    return res


def _source_start_line(target, source, file_path, file_stat_cache) -> int:
    if not source or not file_path:
        return 1
    unwrapped = inspect.unwrap(target)
    code = getattr(unwrapped, "__code__", None)
    if code is not None:
        meta = _get_file_stat(file_path, file_stat_cache)
        if meta and _extract_func_source_cached(file_path, *meta, code.co_firstlineno) == source:
            return code.co_firstlineno
    for candidate in (unwrapped, target):
        try:
            lines, start = inspect.getsourcelines(candidate)
            if "".join(lines) == source:
                return start
        except (OSError, TypeError):
            continue
    return 0


def discover_flask_routes(app, *, skip_third_party_source: bool = False) -> List[RouteInfo]:
    """Extract all routes from a Flask application.

    Uses Flask's url_map to iterate over all registered rules,
    retrieves the view function for each, and extracts its source code.
    """
    routes: List[RouteInfo] = []
    func_cache: Dict[int, Tuple[Optional[str], Optional[str]]] = {}
    file_stat_cache: Dict[str, Optional[Tuple[int, int]]] = {}

    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue

        view_func = app.view_functions.get(rule.endpoint)
        if view_func is None:
            continue

        view_class = getattr(view_func, "view_class", None)
        actual_func = view_class if view_class is not None else view_func

        source, file_path = _extract_source_and_file(
            actual_func, func_cache, file_stat_cache, skip_third_party_source=skip_third_party_source
        )

        func_name = getattr(actual_func, "__name__", type(actual_func).__name__)
        methods = sorted((rule.methods or set()) - _IGNORED_HTTP_METHODS)

        routes.append(RouteInfo(
            path=rule.rule,
            methods=methods,
            view_function=view_func,
            view_function_name=func_name,
            file_path=file_path,
            source_code=source,
            source_start_line=_source_start_line(actual_func, source, file_path, file_stat_cache),
        ))

    return routes


def discover_django_routes(urlconf=None, *, skip_third_party_source: bool = False) -> List[RouteInfo]:
    """Extract all routes from a Django application.

    Walks Django's URL resolver tree to find all URL patterns,
    retrieves the view function for each, and extracts its source code.

    Args:
        urlconf: Optional Django URL configuration module. If None,
                 uses the ROOT_URLCONF from Django settings.
        skip_third_party_source: When True, avoid extracting source code for views
                 located in site-packages/dist-packages.
    """
    from django.urls import URLPattern, URLResolver, get_resolver

    routes: List[RouteInfo] = []
    resolver = get_resolver(urlconf)
    func_cache: Dict[int, Tuple[Optional[str], Optional[str]]] = {}
    file_stat_cache: Dict[str, Optional[Tuple[int, int]]] = {}

    def _walk_patterns(patterns, prefix=""):
        for pattern in patterns:
            if isinstance(pattern, URLResolver):
                new_prefix = prefix + str(pattern.pattern)
                _walk_patterns(pattern.url_patterns, new_prefix)
            elif isinstance(pattern, URLPattern):
                path = "/" + prefix + str(pattern.pattern)
                path = path.replace("//", "/").rstrip("$")
                if not path:
                    path = "/"

                view_func = pattern.callback
                view_class = getattr(view_func, "view_class", None)
                actual_func = view_class if view_class is not None else view_func

                source, file_path = _extract_source_and_file(
                    actual_func, func_cache, file_stat_cache, skip_third_party_source=skip_third_party_source
                )

                if view_class is not None:
                    methods = sorted({
                        m.upper() for m in view_class.http_method_names
                        if hasattr(view_class, m) and m.upper() not in _IGNORED_HTTP_METHODS
                    })
                else:
                    methods = ["GET", "POST"]

                func_name = getattr(actual_func, "__name__", type(actual_func).__name__)

                routes.append(RouteInfo(
                    path=path,
                    methods=methods,
                    view_function=view_func,
                    view_function_name=func_name,
                    file_path=file_path,
                    source_code=source,
                    source_start_line=_source_start_line(actual_func, source, file_path, file_stat_cache),
                ))

    _walk_patterns(resolver.url_patterns)
    return routes


def discover_fastapi_routes(app, *, skip_third_party_source: bool = False) -> List[RouteInfo]:
    """Extract all routes from a FastAPI or Starlette application.

    Iterates over app.routes to find all registered endpoints,
    retrieves the view function for each, and extracts its source code.
    """
    routes: List[RouteInfo] = []
    func_cache: Dict[int, Tuple[Optional[str], Optional[str]]] = {}
    file_stat_cache: Dict[str, Optional[Tuple[int, int]]] = {}

    def _walk_routes(route_list, prefix: str = "") -> None:
        for route in route_list:
            sub_routes = getattr(route, "routes", None)
            raw_path = getattr(route, "path", None) or ""
            inc_prefix = ""
            if sub_routes is None:
                orig_router = getattr(route, "original_router", None)
                if orig_router is not None:
                    sub_routes = getattr(orig_router, "routes", None)
                    inc_prefix = getattr(getattr(route, "include_context", None), "prefix", "") or ""

            combined_prefix = f"{prefix.rstrip('/')}{inc_prefix}" if inc_prefix else prefix
            full_path = f"{combined_prefix.rstrip('/')}{raw_path}" if combined_prefix else raw_path
            if full_path and not full_path.startswith("/"):
                full_path = "/" + full_path

            endpoint = getattr(route, "endpoint", None)
            if sub_routes is not None and endpoint is None:
                _walk_routes(sub_routes, full_path or combined_prefix)
                continue

            if not endpoint or not full_path:
                continue
            if full_path in ("/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"):
                continue

            source, file_path = _extract_source_and_file(
                endpoint, func_cache, file_stat_cache, skip_third_party_source=skip_third_party_source
            )

            methods = getattr(route, "methods", None)
            if methods:
                clean_methods = sorted(set(methods) - _IGNORED_HTTP_METHODS)
            else:
                clean_methods = ["GET"]

            routes.append(RouteInfo(
                path=full_path,
                methods=clean_methods,
                view_function=endpoint,
                view_function_name=getattr(endpoint, "__name__", type(endpoint).__name__),
                file_path=file_path,
                source_code=source,
                source_start_line=_source_start_line(endpoint, source, file_path, file_stat_cache),
            ))

    _walk_routes(getattr(app, "routes", ()))
    return routes
