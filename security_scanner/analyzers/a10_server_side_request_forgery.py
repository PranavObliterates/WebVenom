"""Server-Side Request Forgery (SSRF) detection via AST analysis."""
import ast
from typing import Dict, List, Optional, Set
from .base import (
    BaseAnalyzer,
    TaintTracker,
    _ParsedSource,
    _SINK_SSRF,
    _TAG_CALL,
    _TAG_IMPORT,
    _TAG_IMPORTFROM,
    extract_call_arg,
    extract_var_name,
)
from ..models.finding import Finding, Severity, VulnerabilityType

HTTP_CLIENT_MODULES = {"requests", "httpx", "urllib", "urllib3", "http", "aiohttp", "session", "client"}
HTTP_METHODS = {"get", "post", "put", "delete", "request", "patch", "head"}

HTTP_CALLS = {
    ("requests", "get"),
    ("requests", "post"),
    ("requests", "put"),
    ("requests", "delete"),
    ("requests", "request"),
    ("requests", "patch"),
    ("requests", "head"),
    ("httpx", "get"),
    ("httpx", "post"),
    ("httpx", "put"),
    ("httpx", "delete"),
    ("httpx", "request"),
    ("urllib", "request"),
    ("urllib.request", "urlopen"),
}
_SSRF_KW_ARGS = frozenset(("url", "req", "target", "uri"))


def _make_finding(endpoint: str, file_path: str, line: int, code: str, func_name: str, variable: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.SSRF,
        severity=Severity.HIGH,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"HTTP request via '{func_name}' appears to fetch a URL controlled by "
            f"user input ('{variable}'). An attacker can trigger requests to internal "
            f"services, cloud metadata endpoints (e.g. 169.254.169.254), or loopback "
            f"addresses to bypass network firewalls and access private infrastructure."
        ),
        fix_recommendation=(
            "Validate URLs against a strict whitelist of allowed domains and protocols. "
            "Disallow private IP ranges (RFC 1918) and link-local cloud metadata IPs."
        ),
        fix_before=f"{func_name}({variable})",
        fix_after=(
            f"from urllib.parse import urlparse\n"
            f'allowed_hosts = {{"api.example.com"}}\n'
            f"if urlparse({variable}).hostname in allowed_hosts:\n"
            f"    {func_name}({variable})"
        ),
        reference="https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
        source="SAST",
        cwe="CWE-918",
    )


def _extract_ssrf_url_arg(node: ast.Call, method_name: str) -> Optional[ast.AST]:
    """Extract target URL AST node, accounting for client.request(method, url, ...)."""
    if method_name == "request":
        for kw in node.keywords:
            if kw.arg in _SSRF_KW_ARGS:
                return kw.value
        if len(node.args) >= 2:
            return node.args[1]
    return extract_call_arg(node, _SSRF_KW_ARGS, allow_none_kw=True)


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
    assign_taint: Optional[Dict[int, bool]] = None,
) -> None:
    """Run SSRF analysis against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_SSRF):
        return

    tracker = TaintTracker(parsed, assign_taint)
    client_modules: Set[str] = set(HTTP_CLIENT_MODULES)
    urlopen_funcs: Set[str] = {"urlopen"}

    for i, (tag, node, _end_idx, extra) in enumerate(parsed.events):
        if tracker.handle_event(i, tag, node, extra):
            continue
        if tag == _TAG_IMPORT:
            for alias in node.names:
                if alias.name in ("requests", "httpx", "urllib", "urllib.request", "urllib3", "aiohttp"):
                    client_modules.add((alias.asname or alias.name).lower())
        elif tag == _TAG_IMPORTFROM:
            if node.module == "urllib.request":
                for alias in node.names:
                    if alias.name == "urlopen":
                        urlopen_funcs.add(alias.asname or alias.name)
            elif node.module == "urllib":
                for alias in node.names:
                    if alias.name == "request":
                        client_modules.add((alias.asname or alias.name).lower())
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            func_name = ""
            method_name = ""
            is_http_call = False

            if ft is ast.Attribute:
                fvt = type(fn.value)
                attr = fn.attr.lower()
                if fvt is ast.Name:
                    pair = (fn.value.id, fn.attr)
                    caller = fn.value.id.lower()
                    if pair in HTTP_CALLS or (caller in client_modules and attr in HTTP_METHODS):
                        func_name = f"{fn.value.id}.{fn.attr}"
                        method_name = attr
                        is_http_call = True
                    elif attr == "urlopen":
                        func_name = f"{fn.value.id}.{fn.attr}"
                        method_name = attr
                        is_http_call = True
                elif fvt is ast.Attribute:
                    full_attr = extract_var_name(fn)
                    if fn.attr == "urlopen" or "urllib" in full_attr or (
                        full_attr.split(".", 1)[0].lower() in client_modules and attr in HTTP_METHODS
                    ):
                        func_name = full_attr or fn.attr
                        method_name = attr
                        is_http_call = True
            elif ft is ast.Name and fn.id in urlopen_funcs:
                func_name = fn.id
                method_name = "urlopen"
                is_http_call = True

            if is_http_call:
                url_arg = _extract_ssrf_url_arg(node, method_name)
                if url_arg is not None and tracker.is_tainted(url_arg):
                    var_name = extract_var_name(url_arg) or "url"
                    findings.append(_make_finding(
                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), func_name, var_name
                    ))


class SSRFAnalyzer(BaseAnalyzer):
    """Detects Server-Side Request Forgery risks (OWASP A10:2021)."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag(self, line: int, code: str, func_name: str, variable: str) -> None:
        self.findings.append(_make_finding(self.endpoint, self.file_path, line, code, func_name, variable))
