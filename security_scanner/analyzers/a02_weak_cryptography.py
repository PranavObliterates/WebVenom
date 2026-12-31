"""Weak Cryptography & Broken Hashing detection via AST analysis."""
import ast
from typing import List
from .base import BaseAnalyzer, _ParsedSource, _SINK_CRYPTO, _TAG_CALL, extract_var_name
from ..models.finding import Finding, Severity, VulnerabilityType

_WEAK_ALGOS = frozenset(("md5", "sha1", "sha", "md4"))
_HASHLIB_CALLERS = frozenset(("hashlib", "Crypto.Hash", "Cryptodome.Hash"))


def _make_finding(endpoint: str, file_path: str, line: int, code: str, algo: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.WEAK_CRYPTO,
        severity=Severity.MEDIUM,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"The source references '{algo}'. Review the actual purpose and library "
            "binding before treating this as a security issue. This observation alone "
            "does not establish password storage, authentication or exposure."
        ),
        fix_recommendation=(
            "For passwords use a maintained password hashing API with an approved "
            "password storage profile. For authenticity use a verified signature or "
            "a library message authentication API. A digest comparison needs an "
            "independently trusted reference. Review compatibility before migration."
        ),
        reference="https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
        source="SAST",
        cwe="CWE-327",
    )


def _is_non_security_usage(node: ast.Call) -> bool:
    """Return True if hashlib was explicitly invoked with usedforsecurity=False."""
    for kw in node.keywords:
        if kw.arg == "usedforsecurity" and type(kw.value) is ast.Constant and kw.value.value is False:
            return True
    return False


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
) -> None:
    """Run Weak Cryptography checks against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_CRYPTO):
        return

    for tag, node, _end_idx, _extra in parsed.events:
        if tag != _TAG_CALL:
            continue
        fn = node.func
        ft = type(fn)
        if ft is ast.Attribute:
            attr_lower = fn.attr.lower()
            caller_name = extract_var_name(fn.value)

            if caller_name in _HASHLIB_CALLERS or (type(fn.value) is ast.Name and fn.value.id == "hashlib"):
                if attr_lower in _WEAK_ALGOS and not _is_non_security_usage(node):
                    findings.append(_make_finding(endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), attr_lower))
                elif attr_lower == "new" and not _is_non_security_usage(node):
                    algo = ""
                    if node.args and type(node.args[0]) is ast.Constant:
                        algo = str(node.args[0].value).lower()
                    for kw in node.keywords:
                        if kw.arg in ("name", "digestmod") and type(kw.value) is ast.Constant:
                            algo = str(kw.value.value).lower()
                    if algo in _WEAK_ALGOS:
                        findings.append(_make_finding(endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), algo))
            elif attr_lower == "new" and caller_name.rsplit(".", 1)[-1].lower() in _WEAK_ALGOS:
                findings.append(_make_finding(
                    endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), caller_name.rsplit(".", 1)[-1].lower()
                ))
            elif caller_name == "hmac" and attr_lower == "new":
                algo = ""
                if len(node.args) >= 3:
                    arg = node.args[2]
                    at = type(arg)
                    if at is ast.Constant:
                        algo = str(arg.value).lower()
                    elif at is ast.Attribute and arg.attr.lower() in _WEAK_ALGOS:
                        algo = arg.attr.lower()
                    elif at is ast.Name and arg.id.lower() in _WEAK_ALGOS:
                        algo = arg.id.lower()
                for kw in node.keywords:
                    if kw.arg in ("digestmod", "name"):
                        kvt = type(kw.value)
                        if kvt is ast.Constant:
                            algo = str(kw.value.value).lower()
                        elif kvt is ast.Attribute and kw.value.attr.lower() in _WEAK_ALGOS:
                            algo = kw.value.attr.lower()
                        elif kvt is ast.Name and kw.value.id.lower() in _WEAK_ALGOS:
                            algo = kw.value.id.lower()
                if algo in _WEAK_ALGOS:
                    findings.append(_make_finding(endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), f"hmac.{algo}"))

        elif ft is ast.Name and fn.id.lower() in _WEAK_ALGOS and not _is_non_security_usage(node):
            findings.append(_make_finding(endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), fn.id.lower()))


class WeakCryptoAnalyzer(BaseAnalyzer):
    """Detects usage of broken hash algorithms (MD5, SHA-1) and weak crypto functions."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag(self, line: int, code: str, algo: str) -> None:
        self.findings.append(_make_finding(self.endpoint, self.file_path, line, code, algo))
