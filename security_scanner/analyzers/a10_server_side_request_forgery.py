"""Server-Side Request Forgery (SSRF) detection via AST analysis."""
import ast
from typing import Dict, List, Optional, Set
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_SSRF,
    _TAG_ASSIGN,
    _TAG_CALL,
    extract_call_arg,
    extract_var_name,
    is_node_tainted,
    track_tainted_assign,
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
_SSRF_KW_ARGS = frozenset(("url", "req", "target"))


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
    )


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

    tainted_urls: Set[str] = set()
    for i, (tag, node, _end_idx) in enumerate(parsed.events):
        if tag == _TAG_ASSIGN:
            track_tainted_assign(parsed, i, node, tainted_urls, assign_taint)
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            func_name = ""
            is_http_call = False

            if ft is ast.Attribute:
                fvt = type(fn.value)
                if fvt is ast.Name:
                    pair = (fn.value.id, fn.attr)
                    caller = fn.value.id.lower()
                    attr = fn.attr.lower()
                    if pair in HTTP_CALLS or (caller in HTTP_CLIENT_MODULES and attr in HTTP_METHODS):
                        func_name = f"{fn.value.id}.{fn.attr}"
                        is_http_call = True
                    elif attr == "urlopen":
                        func_name = f"{fn.value.id}.{fn.attr}"
                        is_http_call = True
                elif fvt is ast.Attribute:
                    full_attr = extract_var_name(fn)
                    if fn.attr == "urlopen" or "urllib" in full_attr:
                        func_name = full_attr or fn.attr
                        is_http_call = True
            elif ft is ast.Name and fn.id == "urlopen":
                func_name = "urlopen"
                is_http_call = True

            if is_http_call:
                url_arg = extract_call_arg(node, _SSRF_KW_ARGS, allow_none_kw=True)
                if url_arg is not None and is_node_tainted(parsed, url_arg, tainted_urls):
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
