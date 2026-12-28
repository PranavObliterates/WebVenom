"""Open Redirect detection via AST analysis — finds unvalidated user-controlled redirects."""
import ast
from typing import Dict, List, Optional
from .base import (
    BaseAnalyzer,
    TaintTracker,
    _ParsedSource,
    _SINK_REDIRECT,
    _TAG_CALL,
    extract_call_arg,
    extract_var_name,
)
from ..models.finding import Finding, Severity, VulnerabilityType

_REDIRECT_FUNCS = frozenset(("redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect"))
_REDIRECT_KW_ARGS = frozenset(("to", "location", "redirect_to", "url"))


def _make_finding(endpoint: str, file_path: str, line: int, code: str, variable: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.OPEN_REDIRECT,
        severity=Severity.MEDIUM,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"Application redirects users to a target specified by user input '{variable}' "
            f"without validation. An attacker can construct links redirecting users to malicious "
            f"phishing domains while appearing legitimate."
        ),
        fix_recommendation=(
            "Validate redirect targets against an allowed whitelist or verify that "
            "the URL is relative (e.g., using urllib.parse.urlparse and checking netloc and scheme are empty)."
        ),
        fix_before=f"redirect({variable})",
        fix_after=(
            f"from urllib.parse import urlparse\n"
            f"parsed_url = urlparse({variable})\n"
            f"if not parsed_url.netloc and not parsed_url.scheme:\n"
            f"    return redirect({variable})\n"
            f'return redirect("/")'
        ),
        reference="https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        source="SAST",
        cwe="CWE-601",
    )


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
    assign_taint: Optional[Dict[int, bool]] = None,
) -> None:
    """Run Open Redirect analysis against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_REDIRECT):
        return

    tracker = TaintTracker(parsed, assign_taint, safe_calls=frozenset(('int', 'float', 'url_for', 'flask.url_for', 'reverse', 'reverse_lazy', 'django.urls.reverse', 'django.urls.reverse_lazy')))
    for i, (tag, node, _end_idx, extra) in enumerate(parsed.events):
        if tracker.handle_event(i, tag, node, extra):
            continue
        if tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            if ft is ast.Name:
                func_name = fn.id
            elif ft is ast.Attribute:
                func_name = fn.attr
            else:
                continue

            if func_name in _REDIRECT_FUNCS:
                target_arg = extract_call_arg(node, _REDIRECT_KW_ARGS)
                if target_arg is not None and tracker.is_tainted(target_arg):
                    var_name = extract_var_name(target_arg) or "url"
                    findings.append(_make_finding(
                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                    ))


class OpenRedirectAnalyzer(BaseAnalyzer):
    """Detects Unvalidated Redirects and Forwards (OWASP A01:2021)."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag(self, line: int, code: str, variable: str) -> None:
        self.findings.append(_make_finding(self.endpoint, self.file_path, line, code, variable))
