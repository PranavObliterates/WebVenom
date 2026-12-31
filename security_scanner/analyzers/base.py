"""Base class and shared AST/taint primitives for all static security analyzers."""
import ast
import re
import textwrap
from abc import ABC, abstractmethod
from functools import lru_cache
from typing import AbstractSet, Dict, List, Optional, Set, Tuple
from ..models.finding import Finding


@lru_cache(maxsize=128)
def _parse_source(source_code: str) -> ast.Module:
    return ast.parse(source_code)


# Common patterns that indicate user input in Flask and Django
USER_INPUT_SOURCES = [
    # Flask patterns
    "request.args", "request.form", "request.json",
    "request.values", "request.data", "request.get_json",
    "request.cookies", "request.headers", "request.query_string",
    "request.files", "request.view_args",
    # Django patterns
    "request.POST", "request.GET", "request.FILES",
    "request.body", "request.META", "request.COOKIES",
    "request.query_params", "request.path_params",
]

# Safe internal request attributes that do NOT represent untrusted user input
SAFE_REQUEST_ATTRIBUTES = {
    "method", "endpoint", "is_secure", "scheme", "blueprint", "resolver_match",
}

# Sanitizers and safe type converters/URL generators
SAFE_CALL_FUNCS = {
    "secure_filename", "escape", "html_escape", "int", "float",
    "url_for", "reverse", "reverse_lazy", "resolve_url", "quote",
}

_DEFAULT_USER_INPUT_SOURCES = list(USER_INPUT_SOURCES)
_DEFAULT_SAFE_REQUEST_ATTRIBUTES = set(SAFE_REQUEST_ATTRIBUTES)
_USER_INPUT_SOURCES_TUPLE = tuple(USER_INPUT_SOURCES)
_EMPTY_SET: AbstractSet[str] = frozenset()
_DIRECT_USER_INPUT_METHODS = frozenset(("get", "getlist", "get_json"))

# Precompiled patterns for source-level fallback assignment detection.
_SAFE_CALL_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?::\s*[^=\n]+)?\s*=\s*"
    r"(?:[A-Za-z_]\w*\.)*(?:int|float|escape|html_escape|secure_filename|url_for|reverse|reverse_lazy|resolve_url|quote)\("
)
_SAFE_REQ_ATTRS_ALT = "|".join(re.escape(a) for a in sorted(SAFE_REQUEST_ATTRIBUTES))
_SAFE_REQ_ASSIGN_RE = re.compile(
    rf"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?::\s*[^=\n]+)?(?=\s*=\s*[^\n]*request\.(?:{_SAFE_REQ_ATTRS_ALT})\b)"
)
_REQ_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?::\s*[^=\n]+)?(?=\s*\+?=\s*[^\n]*request\.)"
)
_IDENT_OR_DOTTED_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")

# AST event tags collected in a single DFS pre-order pass.
_TAG_IMPORT = 1
_TAG_IMPORTFROM = 2
_TAG_ASSIGN = 3
_TAG_CALL = 4
_TAG_JOINEDSTR = 5
_TAG_BINOP = 6
_TAG_ANNASSIGN = 7
_TAG_AUGASSIGN = 8
_TAG_FUNC_ENTER = 9
_TAG_FUNC_EXIT = 10

# Sink candidate bitmasks (used for O(1) rule skipping per route).
_SINK_SQLI = 1 << 0
_SINK_XSS = 1 << 1
_SINK_SECRETS = 1 << 2
_SINK_SSTI = 1 << 3
_SINK_DESER = 1 << 4
_SINK_CMDI = 1 << 5
_SINK_PATH = 1 << 6
_SINK_SSRF = 1 << 7
_SINK_CRYPTO = 1 << 8
_SINK_REDIRECT = 1 << 9
_SINK_JWT = 1 << 10

_SQL_KEYWORDS_QUICK_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE|EXEC)\b",
    re.IGNORECASE,
)
_HTML_TAG_QUICK_RE = re.compile(r"<[a-zA-Z][^>]*>")

_CMDI_DANGEROUS_CALLS = frozenset({
    ("os", "system"),
    ("os", "popen"),
    ("subprocess", "run"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "check_output"),
    ("subprocess", "check_call"),
})
_CMDI_OS_METHODS = frozenset(("system", "popen"))
_CMDI_SUBPROCESS_METHODS = frozenset(("run", "Popen", "call", "check_output", "check_call"))
_CMDI_BARE_NAMES = frozenset(("system", "popen", "eval", "exec"))

_PATH_FUNCS = frozenset(("open", "send_file", "send_from_directory"))
_PATH_MODULES = frozenset(("os", "io", "flask", "django", "pathlib", "tarfile", "zipfile", "shutil"))
_PATH_ATTRS = frozenset({
    ("os", "remove"), ("os", "unlink"), ("shutil", "rmtree"),
    ("os", "open"), ("io", "open"),
    ("flask", "send_file"), ("flask", "send_from_directory"),
})

_SSRF_CLIENT_MODULES = frozenset(("requests", "httpx", "urllib", "urllib3", "http", "aiohttp", "session", "client"))
_SSRF_METHODS = frozenset(("get", "post", "put", "delete", "request", "patch", "head"))
_SSRF_CALLS = frozenset({
    ("requests", "get"), ("requests", "post"), ("requests", "put"),
    ("requests", "delete"), ("requests", "request"), ("requests", "patch"), ("requests", "head"),
    ("httpx", "get"), ("httpx", "post"), ("httpx", "put"),
    ("httpx", "delete"), ("httpx", "request"),
    ("urllib", "request"), ("urllib.request", "urlopen"),
})

_CRYPTO_ALGOS = frozenset(("md5", "sha1", "sha", "md4"))
_REDIRECT_NAMES = frozenset(("redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect"))
_JWT_NAMES = frozenset(("decode", "encode"))
_DESER_ATTR_NAMES = frozenset(("load", "loads", "unsafe_load"))
_DESER_BARE_NAMES = frozenset(("pickle_loads", "pickle_load"))

# AST node types that cannot contain Import, ImportFrom, Assign, Call, JoinedStr, or BinOp.
_LEAF_AST_TYPES = frozenset({
    ast.Constant, ast.Name, ast.Load, ast.Store, ast.Del, ast.arg, ast.alias,
    ast.Add, ast.Sub, ast.Mult, ast.MatMult, ast.Div, ast.Mod, ast.Pow,
    ast.LShift, ast.RShift, ast.BitOr, ast.BitXor, ast.BitAnd, ast.FloorDiv,
    ast.Invert, ast.Not, ast.UAdd, ast.USub,
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Is, ast.IsNot, ast.In, ast.NotIn,
    ast.And, ast.Or, ast.Pass, ast.Break, ast.Continue,
})

_IGNORED_FUNC_ARGS = frozenset(("self", "cls", "request"))


def extract_var_name(node: ast.AST) -> str:
    """Extract variable name or dotted attribute chain from an AST node."""
    t = type(node)
    if t is ast.Name:
        return node.id
    if t is ast.Attribute:
        val = node.value
        vt = type(val)
        if vt is ast.Name:
            return f"{val.id}.{node.attr}"
        if vt is ast.Attribute and type(val.value) is ast.Name:
            return f"{val.value.id}.{val.attr}.{node.attr}"
        parts = [node.attr]
        current = val
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        parts.reverse()
        return ".".join(parts)
    if t is ast.Call:
        return extract_var_name(node.func)
    if t is ast.Subscript:
        return extract_var_name(node.value)
    return ""


def _expand_dotted_names(matches: List[str]) -> AbstractSet[str]:
    """Expand dotted match names so suffix lookups match `\\b<name>\\s*=` semantics."""
    if not matches:
        return _EMPTY_SET
    out: Set[str] = set()
    for m in matches:
        out.add(m)
        if "." in m:
            parts = m.split(".")
            for i in range(1, len(parts)):
                out.add(".".join(parts[i:]))
    return frozenset(out)


def _extract_func_param_names(args: ast.arguments) -> AbstractSet[str]:
    """Extract non-framework parameter names from a function signature."""
    names: Set[str] = set()
    for arg_list in (
        getattr(args, "posonlyargs", ()),
        args.args,
        args.kwonlyargs,
    ):
        for a in arg_list:
            if a.arg not in _IGNORED_FUNC_ARGS:
                names.add(a.arg)
    if args.vararg and args.vararg.arg not in _IGNORED_FUNC_ARGS:
        names.add(args.vararg.arg)
    if args.kwarg and args.kwarg.arg not in _IGNORED_FUNC_ARGS:
        names.add(args.kwarg.arg)
    return frozenset(names) if names else _EMPTY_SET


def extract_const_str(node: ast.AST, sep: str = "") -> Optional[str]:
    """Extract a constant string from a Constant or Add-concatenation of Constants."""
    t = type(node)
    if t is ast.Constant and isinstance(node.value, str):
        return node.value
    if t is ast.BinOp and type(node.op) is ast.Add:
        left = extract_const_str(node.left, sep)
        right = extract_const_str(node.right, sep)
        if left is not None and right is not None:
            return f"{left}{sep}{right}"
    return None


def _binop_has_const_match(node: ast.BinOp, sep: str, pattern: re.Pattern) -> bool:
    """Quickly test reconstructed string constants in an Add BinOp tree."""
    parts: List[str] = []
    stack: List[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        ct = type(cur)
        if ct is ast.Constant:
            parts.append(str(cur.value))
        elif ct is ast.BinOp:
            stack.append(cur.right)
            stack.append(cur.left)
    return bool(pattern.search(sep.join(parts)))


def _collect_ast_facts(
    tree: ast.Module,
) -> Tuple[Tuple[Tuple[int, ast.AST, int, object], ...], int, AbstractSet[str], int]:
    """Collect tracked AST events in exact DFS pre-order plus sink bitmask and func args."""
    events: List[Optional[Tuple[int, ast.AST, int, object]]] = []
    sink_mask = 0
    has_deser_import_from = False
    has_cmdi_import_from = False
    cmdi_aliases: Set[str] = {"os", "subprocess"}
    ssrf_aliases: Set[str] = set(_SSRF_CLIENT_MODULES)
    all_func_args: Set[str] = set()
    func_count = 0
    branch_depth = 0
    sql_const_vars: Set[str] = set()
    html_const_vars: Set[str] = set()

    leaf_types = _LEAF_AST_TYPES

    def _check_const_sink(target_name: str, val: ast.AST) -> None:
        nonlocal sink_mask
        if type(val) is ast.Constant and isinstance(val.value, str):
            if len(val.value) >= 3:
                sink_mask |= _SINK_SECRETS
            if target_name:
                if _SQL_KEYWORDS_QUICK_RE.search(val.value):
                    sql_const_vars.add(target_name)
                if _HTML_TAG_QUICK_RE.search(val.value):
                    html_const_vars.add(target_name)

    def walk(node: ast.AST) -> None:
        nonlocal sink_mask, has_deser_import_from, has_cmdi_import_from, func_count, branch_depth
        t = type(node)
        if t in leaf_types:
            return

        if t is ast.Module:
            for stmt in node.body:
                walk(stmt)
            return

        if t is ast.Expr:
            walk(node.value)
            return

        if t is ast.Return:
            if node.value is not None:
                walk(node.value)
            return

        if t is ast.Attribute:
            walk(node.value)
            return

        if t is ast.Subscript:
            walk(node.value)
            walk(node.slice)
            return

        if t is ast.FormattedValue:
            walk(node.value)
            if node.format_spec is not None:
                walk(node.format_spec)
            return

        if t is ast.Assign:
            idx = len(events)
            events.append(None)
            val = node.value
            for target in node.targets:
                _check_const_sink(extract_var_name(target), val)
                walk(target)
            walk(val)
            events[idx] = (_TAG_ASSIGN, node, len(events), branch_depth > 0)
            return

        if t is ast.AnnAssign:
            if node.value is not None:
                idx = len(events)
                events.append(None)
                _check_const_sink(extract_var_name(node.target), node.value)
                walk(node.target)
                walk(node.value)
                events[idx] = (_TAG_ANNASSIGN, node, len(events), branch_depth > 0)
            return

        if t is ast.AugAssign:
            idx = len(events)
            events.append(None)
            target_name = extract_var_name(node.target)
            if type(node.op) is ast.Add:
                if target_name in sql_const_vars:
                    sink_mask |= _SINK_SQLI
                if target_name in html_const_vars:
                    sink_mask |= _SINK_XSS
            walk(node.target)
            walk(node.value)
            events[idx] = (_TAG_AUGASSIGN, node, len(events), branch_depth > 0)
            return

        if t is ast.Call:
            idx = len(events)
            events.append(None)
            fn = node.func
            ft = type(fn)
            if ft is ast.Name:
                fid = fn.id
                if has_deser_import_from:
                    sink_mask |= _SINK_DESER
                if has_cmdi_import_from and (fid in _CMDI_OS_METHODS or fid in _CMDI_SUBPROCESS_METHODS):
                    sink_mask |= _SINK_CMDI
                if fid == "render_template_string":
                    sink_mask |= _SINK_XSS | _SINK_SSTI
                elif fid == "Template":
                    sink_mask |= _SINK_SSTI
                elif fid in _PATH_FUNCS:
                    sink_mask |= _SINK_PATH
                elif fid in _CMDI_BARE_NAMES:
                    sink_mask |= _SINK_CMDI
                elif fid in _REDIRECT_NAMES:
                    sink_mask |= _SINK_REDIRECT
                elif fid == "urlopen":
                    sink_mask |= _SINK_SSRF
                elif fid in _JWT_NAMES:
                    sink_mask |= _SINK_JWT
                elif fid in _DESER_BARE_NAMES:
                    sink_mask |= _SINK_DESER
                elif fid.lower() in _CRYPTO_ALGOS:
                    sink_mask |= _SINK_CRYPTO
            elif ft is ast.Attribute:
                attr = fn.attr
                attr_l = attr.lower()
                if attr in ("execute", "executemany", "executescript", "raw"):
                    sink_mask |= _SINK_SQLI
                if attr == "format":
                    fmt_str = extract_const_str(fn.value, " ")
                    if fmt_str is not None:
                        if _SQL_KEYWORDS_QUICK_RE.search(fmt_str):
                            sink_mask |= _SINK_SQLI
                        if _HTML_TAG_QUICK_RE.search(fmt_str):
                            sink_mask |= _SINK_XSS
                elif attr == "render_template_string":
                    sink_mask |= _SINK_XSS | _SINK_SSTI
                elif attr == "Template":
                    sink_mask |= _SINK_SSTI
                elif attr in _DESER_ATTR_NAMES:
                    sink_mask |= _SINK_DESER
                elif attr in _JWT_NAMES:
                    sink_mask |= _SINK_JWT
                elif attr in _REDIRECT_NAMES:
                    sink_mask |= _SINK_REDIRECT

                if attr_l in _CRYPTO_ALGOS or attr_l == "new":
                    sink_mask |= _SINK_CRYPTO
                elif attr_l == "urlopen":
                    sink_mask |= _SINK_SSRF

                fv = fn.value
                fvt = type(fv)
                if fvt is ast.Name:
                    vid = fv.id
                    if (vid, attr) in _CMDI_DANGEROUS_CALLS or (
                        vid in cmdi_aliases and (attr in _CMDI_OS_METHODS or attr in _CMDI_SUBPROCESS_METHODS)
                    ):
                        sink_mask |= _SINK_CMDI
                    if (vid, attr) in _PATH_ATTRS or (vid in _PATH_MODULES and attr in _PATH_FUNCS):
                        sink_mask |= _SINK_PATH
                    if (vid, attr) in _SSRF_CALLS or (vid.lower() in ssrf_aliases and attr_l in _SSRF_METHODS):
                        sink_mask |= _SINK_SSRF
                elif fvt is ast.Attribute:
                    full_fn = extract_var_name(fn)
                    if attr == "urlopen" or "urllib" in full_fn or any(
                        full_fn.startswith(f"{a}.") for a in ssrf_aliases
                    ):
                        sink_mask |= _SINK_SSRF

            walk(fn)
            for arg in node.args:
                walk(arg)
            for kw in node.keywords:
                walk(kw.value)
            events[idx] = (_TAG_CALL, node, len(events), None)
            return

        if t is ast.JoinedStr:
            idx = len(events)
            events.append(None)
            const_parts: List[str] = []
            for v in node.values:
                if type(v) is ast.Constant and isinstance(v.value, str):
                    const_parts.append(v.value)
            if const_parts:
                joined = const_parts[0] if len(const_parts) == 1 else "".join(const_parts)
                if _SQL_KEYWORDS_QUICK_RE.search(joined):
                    sink_mask |= _SINK_SQLI
                if _HTML_TAG_QUICK_RE.search(joined):
                    sink_mask |= _SINK_XSS
            for v in node.values:
                walk(v)
            events[idx] = (_TAG_JOINEDSTR, node, len(events), None)
            return

        if t is ast.BinOp:
            idx = len(events)
            events.append(None)
            op_t = type(node.op)
            if op_t is ast.Add:
                if not (sink_mask & _SINK_SQLI) and _binop_has_const_match(node, " ", _SQL_KEYWORDS_QUICK_RE):
                    sink_mask |= _SINK_SQLI
                if not (sink_mask & _SINK_XSS) and _binop_has_const_match(node, "", _HTML_TAG_QUICK_RE):
                    sink_mask |= _SINK_XSS
            elif op_t is ast.Mod:
                left_str = extract_const_str(node.left, " ")
                if left_str is not None:
                    if not (sink_mask & _SINK_SQLI) and _SQL_KEYWORDS_QUICK_RE.search(left_str):
                        sink_mask |= _SINK_SQLI
                    if not (sink_mask & _SINK_XSS) and _HTML_TAG_QUICK_RE.search(left_str):
                        sink_mask |= _SINK_XSS
            walk(node.left)
            walk(node.right)
            events[idx] = (_TAG_BINOP, node, len(events), None)
            return

        if t is ast.Import:
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                if alias.name in ("os", "subprocess"):
                    cmdi_aliases.add(bound)
                elif alias.name in ("requests", "httpx", "urllib", "urllib.request", "urllib3", "aiohttp"):
                    ssrf_aliases.add(bound.lower())
            events.append((_TAG_IMPORT, node, len(events) + 1, None))
            return

        if t is ast.ImportFrom:
            if node.module in ("pickle", "_pickle", "cPickle", "yaml"):
                has_deser_import_from = True
            elif node.module in ("os", "subprocess"):
                has_cmdi_import_from = True
            elif node.module in ("urllib.request", "requests", "httpx"):
                for alias in node.names:
                    ssrf_aliases.add((alias.asname or alias.name).lower())
            events.append((_TAG_IMPORTFROM, node, len(events) + 1, None))
            return

        if t is ast.FunctionDef or t is ast.AsyncFunctionDef:
            func_count += 1
            param_names = _extract_func_param_names(node.args)
            if param_names:
                all_func_args.update(param_names)
            args = node.args
            if args.defaults:
                for d in args.defaults:
                    walk(d)
            if args.kw_defaults:
                for d in args.kw_defaults:
                    if d is not None:
                        walk(d)
            for dec in node.decorator_list:
                walk(dec)
            if node.returns is not None:
                walk(node.returns)
            enter_idx = len(events)
            events.append(None)
            saved_branch = branch_depth
            branch_depth = 0
            for stmt in node.body:
                walk(stmt)
            branch_depth = saved_branch
            events[enter_idx] = (_TAG_FUNC_ENTER, node, len(events) + 1, param_names)
            events.append((_TAG_FUNC_EXIT, node, len(events) + 1, None))
            return

        if t is ast.ClassDef:
            for dec in node.decorator_list:
                walk(dec)
            for base in node.bases:
                walk(base)
            for kw in node.keywords:
                walk(kw.value)
            for stmt in node.body:
                walk(stmt)
            return

        if t is ast.If:
            walk(node.test)
            branch_depth += 1
            try:
                for stmt in node.body:
                    walk(stmt)
                for stmt in node.orelse:
                    walk(stmt)
            finally:
                branch_depth -= 1
            return

        if t is ast.Try or (hasattr(ast, "TryStar") and t is getattr(ast, "TryStar")):
            branch_depth += 1
            try:
                for stmt in node.body:
                    walk(stmt)
                for handler in node.handlers:
                    if handler.type is not None:
                        walk(handler.type)
                    for stmt in handler.body:
                        walk(stmt)
                for stmt in node.orelse:
                    walk(stmt)
                for stmt in node.finalbody:
                    walk(stmt)
            finally:
                branch_depth -= 1
            return

        if t is ast.For or t is ast.AsyncFor or t is ast.While:
            if t is ast.While:
                walk(node.test)
            else:
                walk(node.target)
                walk(node.iter)
            branch_depth += 1
            try:
                for stmt in node.body:
                    walk(stmt)
                for stmt in node.orelse:
                    walk(stmt)
            finally:
                branch_depth -= 1
            return

        if t is ast.Compare:
            walk(node.left)
            for comp in node.comparators:
                walk(comp)
            return

        if t is ast.UnaryOp:
            walk(node.operand)
            return

        if t is ast.BoolOp:
            for v in node.values:
                walk(v)
            return

        if t is ast.List or t is ast.Tuple or t is ast.Set:
            for elt in node.elts:
                walk(elt)
            return

        if t is ast.Dict:
            for k in node.keys:
                if k is not None:
                    walk(k)
            for v in node.values:
                walk(v)
            return

        # General fallback for With, AsyncWith, IfExp, Comprehensions, Match, etc.
        is_match = hasattr(ast, "Match") and t is getattr(ast, "Match")
        if is_match:
            branch_depth += 1
        try:
            for field in node._fields:
                val = getattr(node, field)
                if isinstance(val, ast.AST):
                    walk(val)
                elif isinstance(val, list):
                    for item in val:
                        if isinstance(item, ast.AST):
                            walk(item)
        finally:
            if is_match:
                branch_depth -= 1

    walk(tree)
    return tuple(events), sink_mask, frozenset(all_func_args), func_count  # type: ignore[arg-type]


def _sanitizer_bindings(tree: ast.AST):
    """Conservatively reject conflicting or shadowed bindings across the inspected source.

    Route snippets can omit imports. Unbound legacy names remain heuristic;
    explicit imports and rebindings take precedence over those assumptions.
    """
    aliases: Dict[str, str] = {}
    shadowed: Set[str] = set()

    def bind(local, qualified):
        if local in aliases and aliases[local] != qualified:
            shadowed.add(local)
        aliases[local] = qualified

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bind(alias.asname or alias.name.split(".")[0],
                     alias.name if alias.asname else alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    shadowed.add("*")
                else:
                    bind(alias.asname or alias.name, "." * node.level + (node.module or "") + "." + alias.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadowed.add(node.name)
        elif isinstance(node, ast.arg):
            shadowed.add(node.arg)
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadowed.add(extract_var_name(node))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            shadowed.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            shadowed.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            shadowed.add(node.rest)
    return aliases, shadowed


_TRUSTED_SANITIZER_NAMES = {
    "builtins.int": "int", "builtins.float": "float",
    "markupsafe.escape": "escape", "html.escape": "escape",
    "django.utils.html.escape": "escape",
    "werkzeug.utils.secure_filename": "secure_filename",
    "flask.url_for": "url_for", "django.urls.reverse": "reverse",
    "django.urls.reverse_lazy": "reverse_lazy",
}


class _ParsedSource:
    """Shared parsed AST, extracted events, sink bitmask, and taint pre-scan for a source string."""

    __slots__ = (
        "source_code",
        "tree",
        "events",
        "sink_mask",
        "func_args",
        "func_count",
        "has_request_token",
        "has_request_dot",
        "can_have_taint",
        "_safe_call_vars",
        "_safe_req_vars",
        "_req_vars",
        "_user_input_cache",
        "_lines",
        "sanitizer_aliases",
        "shadowed_sanitizers",
    )

    def __init__(self, source_code: str):
        self.source_code = source_code
        self.tree = _parse_source(source_code)
        self.sanitizer_aliases, self.shadowed_sanitizers = _sanitizer_bindings(self.tree)
        self.events, self.sink_mask, self.func_args, self.func_count = _collect_ast_facts(self.tree)
        self.has_request_token = "request" in source_code
        self.has_request_dot = "request." in source_code
        self.can_have_taint = self.has_request_token or bool(self.func_args)
        self._lines: Optional[List[str]] = None
        self._user_input_cache: Dict[str, bool] = {}

        if "=" in source_code:
            self._safe_call_vars = _expand_dotted_names(_SAFE_CALL_ASSIGN_RE.findall(source_code))
            if self.has_request_dot:
                self._safe_req_vars = _expand_dotted_names(_SAFE_REQ_ASSIGN_RE.findall(source_code))
                self._req_vars = _expand_dotted_names(_REQ_ASSIGN_RE.findall(source_code))
            else:
                self._safe_req_vars = _EMPTY_SET
                self._req_vars = _EMPTY_SET
        else:
            self._safe_call_vars = _EMPTY_SET
            self._safe_req_vars = _EMPTY_SET
            self._req_vars = _EMPTY_SET

    def sanitizer_allowed(self, call_name: str, allowed: AbstractSet[str]) -> bool:
        root, _, suffix = call_name.partition(".")
        if "*" in self.shadowed_sanitizers or any(
            call_name == name or call_name.startswith(name + ".") for name in self.shadowed_sanitizers
        ):
            return False
        if root in self.sanitizer_aliases:
            resolved = self.sanitizer_aliases[root] + ("." + suffix if suffix else "")
            canonical = _TRUSTED_SANITIZER_NAMES.get(resolved)
            return resolved in allowed or (canonical is not None and canonical in allowed)
        return call_name in allowed

    def get_lines(self) -> List[str]:
        if self._lines is None:
            self._lines = self.source_code.splitlines()
        return self._lines

    def get_line_text(self, lineno: int) -> str:
        lines = self.get_lines()
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()
        return ""


@lru_cache(maxsize=128)
def _get_parsed_from_dedented(dedented_source: str) -> _ParsedSource:
    return _ParsedSource(dedented_source)


@lru_cache(maxsize=128)
def get_parsed_source(source_code: str) -> _ParsedSource:
    """Return a cached _ParsedSource for raw route/snippet source code."""
    return _get_parsed_from_dedented(textwrap.dedent(source_code))


def is_user_input_name(
    parsed: _ParsedSource,
    name: str,
    safe_vars: AbstractSet[str] = _EMPTY_SET,
    active_func_args: Optional[AbstractSet[str]] = None,
) -> bool:
    """Check if a variable name likely comes from user input using cached pre-scans."""
    if not name:
        return False
    if name.startswith("request."):
        parts = name.split(".", 2)
        if len(parts) > 1 and parts[1] in SAFE_REQUEST_ATTRIBUTES:
            return False
        return True
    if name in safe_vars:
        return False

    func_args = parsed.func_args if active_func_args is None else active_func_args

    # Fast path when module defaults are unchanged (standard execution)
    if SAFE_REQUEST_ATTRIBUTES == _DEFAULT_SAFE_REQUEST_ATTRIBUTES and USER_INPUT_SOURCES == _DEFAULT_USER_INPUT_SOURCES:
        if active_func_args is None:
            cached = parsed._user_input_cache.get(name)
            if cached is not None:
                return cached
        if _IDENT_OR_DOTTED_RE.match(name):
            if name in parsed._safe_call_vars or name in parsed._safe_req_vars:
                res = False
            elif name in func_args or (parsed.func_count <= 1 and name in parsed._req_vars):
                res = True
            else:
                res = False
            if active_func_args is None:
                parsed._user_input_cache[name] = res
            return res

    # Fallback when module globals were customized or non-identifier name was passed
    escaped = re.escape(name)
    src = parsed.source_code
    for safe in ("int(", "float(", "escape(", "html_escape(", "secure_filename(", "url_for(", "reverse(", "reverse_lazy(", "resolve_url(", "quote("):
        if re.search(rf"\b{escaped}(?::\s*[^=\n]+)?\s*=\s*(?:[A-Za-z_]\w*\.)*{re.escape(safe)}", src):
            return False

    for safe_attr in SAFE_REQUEST_ATTRIBUTES:
        if re.search(rf"\b{escaped}(?::\s*[^=\n]+)?\s*=\s*.*request\.{re.escape(safe_attr)}\b", src):
            return False

    if parsed.func_count <= 1 and re.search(rf"\b{escaped}(?::\s*[^=\n]+)?\s*\+?=\s*.*request\.", src):
        return True

    if name in func_args:
        return True

    if parsed.func_count <= 1:
        for pattern in USER_INPUT_SOURCES:
            if re.search(rf"\b{escaped}(?::\s*[^=\n]+)?\s*\+?=\s*.*{re.escape(pattern)}", src):
                return True
    return False


def is_direct_user_input(parsed: _ParsedSource, node: ast.AST) -> bool:
    """Check if an AST node directly represents user input."""
    t = type(node)
    if t is ast.Attribute:
        if type(node.value) is ast.Name and node.value.id == "request":
            return node.attr not in SAFE_REQUEST_ATTRIBUTES
        full_name = extract_var_name(node)
        if full_name.startswith(_USER_INPUT_SOURCES_TUPLE):
            return True
        if USER_INPUT_SOURCES != _DEFAULT_USER_INPUT_SOURCES:
            return any(full_name.startswith(src) for src in USER_INPUT_SOURCES)
        return False

    if t is ast.Call:
        call_func = extract_var_name(node.func)
        func_base = call_func.rpartition(".")[2]
        if func_base in SAFE_REQUEST_ATTRIBUTES:
            return False
        if type(node.func) is ast.Attribute:
            fn = node.func
            if fn.attr in _DIRECT_USER_INPUT_METHODS and is_direct_user_input(parsed, fn.value):
                return True
            if call_func.startswith("request.") or call_func.startswith(_USER_INPUT_SOURCES_TUPLE):
                return fn.attr not in SAFE_REQUEST_ATTRIBUTES
            if USER_INPUT_SOURCES != _DEFAULT_USER_INPUT_SOURCES and any(call_func.startswith(src) for src in USER_INPUT_SOURCES):
                return fn.attr not in SAFE_REQUEST_ATTRIBUTES
            if type(fn.value) is ast.Name and fn.value.id == "request":
                return fn.attr not in SAFE_REQUEST_ATTRIBUTES
        return False

    if t is ast.Subscript:
        return is_direct_user_input(parsed, node.value)

    if t is ast.Name:
        return node.id == "request" or is_user_input_name(parsed, node.id)

    return False


def is_node_tainted(
    parsed: _ParsedSource,
    node: ast.AST,
    tainted: AbstractSet[str] = _EMPTY_SET,
    safe_vars: AbstractSet[str] = _EMPTY_SET,
    active_func_args: Optional[AbstractSet[str]] = None,
    safe_calls: Optional[AbstractSet[str]] = None,
) -> bool:
    """Check if an AST expression derives from untrusted user input."""
    if node is None:
        return False
    # Fast reject when route has no request references, no function args, and no tainted vars
    if not tainted and not parsed.can_have_taint:
        return False

    t = type(node)
    if t is ast.Constant:
        return False

    if t is ast.Name:
        if node.id in tainted:
            return True
        if node.id in safe_vars:
            return False
        if safe_calls is not None:
            return node.id == "request" or node.id in (active_func_args or _EMPTY_SET)
        return node.id == "request" or is_user_input_name(
            parsed, node.id, safe_vars=safe_vars, active_func_args=active_func_args
        )

    if t is ast.Attribute:
        if type(node.value) is ast.Name and node.value.id == "request":
            return node.attr not in SAFE_REQUEST_ATTRIBUTES
        full_name = extract_var_name(node)
        if full_name and full_name in safe_vars and full_name not in tainted:
            return False
        return (
            is_direct_user_input(parsed, node)
            or (full_name in tainted)
            or is_node_tainted(parsed, node.value, tainted, safe_vars, active_func_args, safe_calls)
        )

    if t is ast.Subscript:
        return (is_direct_user_input(parsed, node) or is_node_tainted(
            parsed, node.value, tainted, safe_vars, active_func_args, safe_calls
        ) or is_node_tainted(parsed, node.slice, tainted, safe_vars, active_func_args, safe_calls))

    if t is ast.Call:
        if is_direct_user_input(parsed, node):
            return True
        call_name = extract_var_name(node.func)
        func_base = call_name.rpartition(".")[2]
        allowed = SAFE_CALL_FUNCS if safe_calls is None else safe_calls
        if (parsed.sanitizer_allowed(call_name, allowed) if safe_calls is not None
                else (call_name in allowed or func_base in allowed)):
            return False
        if type(node.func) is ast.Attribute:
            fv = node.func.value
            if type(fv) is ast.Name and fv.id == "request":
                if node.func.attr in SAFE_REQUEST_ATTRIBUTES:
                    return False
                return is_direct_user_input(parsed, node)
            if is_node_tainted(parsed, fv, tainted, safe_vars, active_func_args, safe_calls):
                return True
        for arg in node.args:
            if is_node_tainted(parsed, arg, tainted, safe_vars, active_func_args, safe_calls):
                return True
        for kw in node.keywords:
            if is_node_tainted(parsed, kw.value, tainted, safe_vars, active_func_args, safe_calls):
                return True
        return False

    if t is ast.JoinedStr:
        for v in node.values:
            if type(v) is ast.FormattedValue and is_node_tainted(
                parsed, v.value, tainted, safe_vars, active_func_args, safe_calls
            ):
                return True
        return False

    if t is ast.BinOp:
        return is_node_tainted(parsed, node.left, tainted, safe_vars, active_func_args, safe_calls) or is_node_tainted(
            parsed, node.right, tainted, safe_vars, active_func_args, safe_calls
        )

    if t is ast.BoolOp:
        return any(is_node_tainted(parsed, v, tainted, safe_vars, active_func_args, safe_calls) for v in node.values)

    if t is ast.IfExp:
        return is_node_tainted(parsed, node.body, tainted, safe_vars, active_func_args, safe_calls) or is_node_tainted(
            parsed, node.orelse, tainted, safe_vars, active_func_args, safe_calls
        )

    if t is ast.Await or t is ast.UnaryOp:
        target_expr = node.value if t is ast.Await else node.operand
        return is_node_tainted(parsed, target_expr, tainted, safe_vars, active_func_args, safe_calls)

    if t is ast.NamedExpr or t is ast.Starred:
        return is_node_tainted(parsed, node.value, tainted, safe_vars, active_func_args, safe_calls)

    if t is ast.Dict:
        for v in node.values:
            if v is not None and is_node_tainted(parsed, v, tainted, safe_vars, active_func_args, safe_calls):
                return True
        return False

    if t is ast.List or t is ast.Tuple or t is ast.Set:
        for elt in node.elts:
            if is_node_tainted(parsed, elt, tainted, safe_vars, active_func_args, safe_calls):
                return True
        return False

    return False


class TaintTracker:
    """Tracks function-scoped variable taint and sanitization across pre-ordered AST events."""

    __slots__ = ("parsed", "tainted_vars", "safe_vars", "active_func_args", "assign_taint", "_scope_stack", "safe_calls")

    def __init__(self, parsed: _ParsedSource, assign_taint: Optional[Dict[int, bool]] = None, *, safe_calls: AbstractSet[str] = frozenset(("int", "float"))):
        self.parsed = parsed
        self.tainted_vars: Set[str] = set()
        self.safe_vars: Set[str] = set()
        self.active_func_args: AbstractSet[str] = _EMPTY_SET
        # Sanitization is rule-specific; never share assignment decisions across rules.
        self.assign_taint = None
        self.safe_calls = safe_calls
        self._scope_stack: List[Tuple[Set[str], Set[str], AbstractSet[str]]] = []

    def enter_function(self, param_names: AbstractSet[str]) -> None:
        self._scope_stack.append((set(self.tainted_vars), set(self.safe_vars), self.active_func_args))
        # Nested functions inherit outer tainted variables, but sibling functions stay isolated.
        if param_names:
            self.active_func_args = self.active_func_args | param_names
            self.tainted_vars.update(param_names)
            self.safe_vars.difference_update(param_names)

    def exit_function(self) -> None:
        if self._scope_stack:
            self.tainted_vars, self.safe_vars, self.active_func_args = self._scope_stack.pop()

    def is_tainted(self, node: ast.AST) -> bool:
        return is_node_tainted(
            self.parsed,
            node,
            self.tainted_vars,
            safe_vars=self.safe_vars,
            active_func_args=self.active_func_args,
            safe_calls=self.safe_calls,
        )

    def is_name_tainted(self, name: str) -> bool:
        if not name:
            return False
        if name in self.tainted_vars:
            return True
        if name in self.safe_vars:
            return False
        return name in self.active_func_args or name == "request" or (name.startswith("request.") and name.split(".", 2)[1] not in SAFE_REQUEST_ATTRIBUTES)

    def handle_event(self, event_idx: int, tag: int, node: ast.AST, extra: object) -> bool:
        """Process scope/assignment tags; returns True if the event was handled."""
        if tag == _TAG_FUNC_ENTER:
            self.enter_function(extra)  # type: ignore[arg-type]
            return True
        if tag == _TAG_FUNC_EXIT:
            self.exit_function()
            return True
        if tag == _TAG_ASSIGN:
            self._handle_assign(event_idx, node.targets, node.value, bool(extra))  # type: ignore[attr-defined]
            return True
        if tag == _TAG_ANNASSIGN:
            self._handle_assign(event_idx, (node.target,), node.value, bool(extra))  # type: ignore[attr-defined]
            return True
        if tag == _TAG_AUGASSIGN:
            self._handle_augassign(event_idx, node, bool(extra))  # type: ignore[arg-type]
            return True
        return False

    def _eval_rhs_taint(self, event_idx: int, value: ast.AST) -> bool:
        if self.assign_taint is not None:
            is_t = self.assign_taint.get(event_idx)
            if is_t is None:
                is_t = self.is_tainted(value)
                self.assign_taint[event_idx] = is_t
            return is_t
        return self.is_tainted(value)

    def _handle_assign(self, event_idx: int, targets, value: ast.AST, in_branch: bool) -> None:
        if not self.parsed.can_have_taint and not self.tainted_vars and not self.safe_vars:
            return
        is_t = self._eval_rhs_taint(event_idx, value)
        for target in targets:
            var_name = extract_var_name(target)
            if not var_name:
                continue
            if is_t:
                self.tainted_vars.add(var_name)
                self.safe_vars.discard(var_name)
            elif not in_branch:
                self.tainted_vars.discard(var_name)
                self.safe_vars.add(var_name)

    def _handle_augassign(self, event_idx: int, node: ast.AugAssign, in_branch: bool) -> None:
        if not self.parsed.can_have_taint and not self.tainted_vars:
            return
        if self._eval_rhs_taint(event_idx, node.value):
            var_name = extract_var_name(node.target)
            if var_name:
                self.tainted_vars.add(var_name)
                self.safe_vars.discard(var_name)


def track_tainted_assign(
    parsed: _ParsedSource,
    event_idx: int,
    node: ast.Assign,
    tainted_vars: Set[str],
    assign_taint: Optional[Dict[int, bool]] = None,
) -> None:
    """Propagate taint across an Assign node, reusing cached verdicts if available."""
    if not parsed.can_have_taint and not tainted_vars:
        return
    if assign_taint is not None:
        is_t = assign_taint.get(event_idx)
        if is_t is None:
            is_t = is_node_tainted(parsed, node.value, tainted_vars)
            assign_taint[event_idx] = is_t
    else:
        is_t = is_node_tainted(parsed, node.value, tainted_vars)
    if is_t:
        for target in node.targets:
            var_name = extract_var_name(target)
            if var_name:
                tainted_vars.add(var_name)


def extract_call_arg(
    node: ast.Call,
    kw_names: AbstractSet[str],
    allow_none_kw: bool = False,
) -> Optional[ast.AST]:
    """Return the primary positional or named keyword argument from a Call node."""
    if node.args:
        return node.args[0]
    if node.keywords:
        for kw in node.keywords:
            if kw.arg in kw_names or (allow_none_kw and kw.arg is None):
                return kw.value
    return None


def reconstruct_binop_string(node: ast.BinOp, sep: str) -> str:
    """Reconstruct constant string fragments inside a BinOp expression tree."""
    parts: List[str] = []
    if isinstance(node.left, ast.Constant):
        parts.append(str(node.left.value))
    elif isinstance(node.left, ast.BinOp):
        parts.append(reconstruct_binop_string(node.left, sep))
    if isinstance(node.right, ast.Constant):
        parts.append(str(node.right.value))
    elif isinstance(node.right, ast.BinOp):
        parts.append(reconstruct_binop_string(node.right, sep))
    return sep.join(parts)


def find_tainted_binop_child(
    parsed: _ParsedSource,
    node: ast.AST,
    tainted_vars: AbstractSet[str],
    safe_vars: AbstractSet[str] = _EMPTY_SET,
    active_func_args: Optional[AbstractSet[str]] = None,
    safe_calls: Optional[AbstractSet[str]] = None,
) -> Optional[ast.AST]:
    """Find the first tainted leaf expression inside a BinOp tree."""
    if isinstance(node, ast.BinOp):
        return find_tainted_binop_child(
            parsed, node.left, tainted_vars, safe_vars, active_func_args, safe_calls
        ) or find_tainted_binop_child(
            parsed, node.right, tainted_vars, safe_vars, active_func_args, safe_calls
        )
    if is_node_tainted(parsed, node, tainted_vars, safe_vars=safe_vars, active_func_args=active_func_args, safe_calls=safe_calls):
        return node
    return None


class BaseAnalyzer(ABC):
    """Base class that all rule analyzers inherit from."""

    def __init__(self, endpoint: str, file_path: str, source_code: str):
        self.endpoint = endpoint
        self.file_path = file_path
        self._parsed = get_parsed_source(source_code)
        self.source_code = self._parsed.source_code
        self.findings: List[Finding] = []
        self._tree = self._parsed.tree
        self._func_args = set(self._parsed.func_args)

    @property
    def _source_lines(self) -> List[str]:
        return self._parsed.get_lines()

    @abstractmethod
    def analyze(self) -> List[Finding]:
        """Run analysis and return findings."""
        ...

    def _get_line_text(self, lineno: int) -> str:
        """Get the source code text at a given line number."""
        return self._parsed.get_line_text(lineno)

    def _is_user_input_name(self, name: str) -> bool:
        """Check if a variable name likely comes from user input."""
        return is_user_input_name(self._parsed, name)

    def _extract_var_name(self, node: ast.AST) -> str:
        """Extract variable name or dotted attribute chain from an AST node."""
        return extract_var_name(node)

    def _is_direct_user_input(self, node: ast.AST) -> bool:
        """Check if an AST node directly represents user input."""
        return is_direct_user_input(self._parsed, node)

    def _is_node_tainted(self, node: ast.AST, tainted_vars: Optional[Set[str]] = None) -> bool:
        """Check if an AST expression derives from untrusted user input."""
        tainted = tainted_vars if tainted_vars is not None else _EMPTY_SET
        return is_node_tainted(self._parsed, node, tainted)
