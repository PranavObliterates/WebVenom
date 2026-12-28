"""JWT (JSON Web Token) Security Analyzer — OWASP A07:2021 Identification & Authentication Failures.

Detects:
1. Disabling JWT signature verification (verify=False or verify_signature=False).
2. Allowing the 'none' algorithm (insecure unverified tokens).
3. Hardcoded secret keys in jwt.encode / jwt.decode.
"""
import ast
from typing import List, Set
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_JWT,
    _TAG_CALL,
    _TAG_IMPORT,
    _TAG_IMPORTFROM,
    extract_var_name,
)
from ..models.finding import Finding, Severity, VulnerabilityType

_JWT_MODULE_DEFAULTS = ("jwt", "jose.jwt", "pyjwt")
_JWT_KWARG_HINTS = frozenset(("verify", "verify_signature", "options", "algorithms", "algorithm"))


def _make_signature_disabled_finding(endpoint: str, file_path: str, line: int, code: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.JWT_VULNERABILITY,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet="JWT operation (source arguments omitted)",
        explanation=(
            "JWT signature verification is explicitly disabled (verify=False or "
            "options={'verify_signature': False}). Any attacker can forge arbitrary "
            "tokens with custom user claims or admin privileges without possessing the secret key."
        ),
        fix_recommendation="Always verify JWT signatures using a secure secret key or public certificate.",
        fix_before="jwt.decode(token, key, options={'verify_signature': False})",
        fix_after="jwt.decode(token, key, algorithms=['HS256'])",
        reference="https://owasp.org/www-project-top-ten/2021/A07_2021-Identification_and_Authentication_Failures/",
        source="SAST",
        cwe="CWE-347",
    )


def _make_none_algorithm_finding(endpoint: str, file_path: str, line: int, code: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.JWT_VULNERABILITY,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet="JWT operation (source arguments omitted)",
        explanation=(
            "JWT decoding explicitly permits the 'none' algorithm. An attacker can construct "
            "an unsigned token with algorithm 'none' that the server will accept as authentic."
        ),
        fix_recommendation="Disallow the 'none' algorithm. Explicitly specify strong algorithms like ['HS256', 'RS256'].",
        fix_before="jwt.decode(token, key, algorithms=['none'])",
        fix_after="jwt.decode(token, key, algorithms=['HS256'])",
        reference="https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/",
        source="SAST",
        cwe="CWE-347",
    )


def _make_hardcoded_secret_finding(
    endpoint: str, file_path: str, line: int, code: str, secret_val: str
) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.HARDCODED_SECRET,
        severity=Severity.HIGH,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet="JWT call with hardcoded key [REDACTED]",
        explanation=(
            "Hardcoded secret string ([REDACTED]) is used for JWT signing or verification. "
            "An attacker with access to the source code can forge valid JWT authentication tokens."
        ),
        fix_recommendation="Retrieve JWT secret keys from environment variables.",
        fix_before='jwt.encode(payload, "[REDACTED]", algorithm="HS256")',
        fix_after='import os\nsecret_key = os.environ.get("JWT_SECRET_KEY")\njwt.encode(payload, secret_key, algorithm="HS256")',
        reference="https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
        source="SAST",
        cwe="CWE-798",
    )


def _check_hardcoded_jwt_key(
    node: ast.Call,
    endpoint: str,
    file_path: str,
    line_text: str,
    findings: List[Finding],
) -> None:
    if len(node.args) >= 2 and type(node.args[1]) is ast.Constant and isinstance(node.args[1].value, str):
        val = node.args[1].value
        if len(val) > 3:
            findings.append(_make_hardcoded_secret_finding(
                endpoint, file_path, node.lineno, line_text, val
            ))
            return
    for kw in node.keywords:
        if kw.arg in ("key", "secret") and type(kw.value) is ast.Constant and isinstance(kw.value.value, str):
            val = kw.value.value
            if len(val) > 3:
                findings.append(_make_hardcoded_secret_finding(
                    endpoint, file_path, node.lineno, line_text, val
                ))
                return


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
) -> None:
    """Run JWT checks against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_JWT):
        return

    jwt_modules: Set[str] = set(_JWT_MODULE_DEFAULTS)
    jwt_decode_funcs: Set[str] = set()
    jwt_encode_funcs: Set[str] = set()

    for tag, node, _end_idx, _extra in parsed.events:
        if tag == _TAG_IMPORT:
            for alias in node.names:
                if alias.name in ("jwt", "jose.jwt", "pyjwt"):
                    jwt_modules.add(alias.asname or alias.name)
        elif tag == _TAG_IMPORTFROM:
            if node.module in ("jwt", "jose.jwt", "pyjwt"):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name == "decode":
                        jwt_decode_funcs.add(bound)
                    elif alias.name == "encode":
                        jwt_encode_funcs.add(bound)
            elif node.module == "jose":
                for alias in node.names:
                    if alias.name == "jwt":
                        jwt_modules.add(alias.asname or alias.name)
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            is_decode = False
            is_encode = False

            if ft is ast.Attribute:
                mod_name = extract_var_name(fn.value)
                if mod_name in jwt_modules:
                    if fn.attr == "decode":
                        is_decode = True
                    elif fn.attr == "encode":
                        is_encode = True
            elif ft is ast.Name:
                has_jwt_kw = any(kw.arg in _JWT_KWARG_HINTS for kw in node.keywords)
                if fn.id in jwt_decode_funcs or (fn.id == "decode" and has_jwt_kw):
                    is_decode = True
                elif fn.id in jwt_encode_funcs or (fn.id == "encode" and has_jwt_kw):
                    is_encode = True

            if not (is_decode or is_encode):
                continue

            line_text = parsed.get_line_text(node.lineno)
            if is_decode:
                sig_disabled_reported = False
                none_algo_reported = False
                for kw in node.keywords:
                    if (
                        not sig_disabled_reported
                        and kw.arg in ("verify", "verify_signature")
                        and type(kw.value) is ast.Constant
                        and kw.value.value is False
                    ):
                        findings.append(_make_signature_disabled_finding(
                            endpoint, file_path, node.lineno, line_text
                        ))
                        sig_disabled_reported = True
                    elif not sig_disabled_reported and kw.arg == "options" and type(kw.value) is ast.Dict:
                        for k, v in zip(kw.value.keys, kw.value.values):
                            if type(k) is ast.Constant and k.value in ("verify_signature", "verify_signature_status"):
                                if type(v) is ast.Constant and v.value is False:
                                    findings.append(_make_signature_disabled_finding(
                                        endpoint, file_path, node.lineno, line_text
                                    ))
                                    sig_disabled_reported = True
                                    break
                    elif not none_algo_reported and kw.arg in ("algorithms", "algorithm"):
                        if type(kw.value) is ast.Constant and str(kw.value.value).lower() == "none":
                            findings.append(_make_none_algorithm_finding(
                                endpoint, file_path, node.lineno, line_text
                            ))
                            none_algo_reported = True
                        elif isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                            for elt in kw.value.elts:
                                if type(elt) is ast.Constant and str(elt.value).lower() == "none":
                                    findings.append(_make_none_algorithm_finding(
                                        endpoint, file_path, node.lineno, line_text
                                    ))
                                    none_algo_reported = True
                                    break

            _check_hardcoded_jwt_key(node, endpoint, file_path, line_text, findings)


class JWTAnalyzer(BaseAnalyzer):
    """Detects insecure JWT usage in endpoint handlers and view functions."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag_signature_disabled(self, line: int, code: str) -> None:
        self.findings.append(_make_signature_disabled_finding(self.endpoint, self.file_path, line, code))

    def _flag_none_algorithm(self, line: int, code: str) -> None:
        self.findings.append(_make_none_algorithm_finding(self.endpoint, self.file_path, line, code))

    def _flag_hardcoded_jwt_secret(self, line: int, code: str, secret_val: str) -> None:
        self.findings.append(_make_hardcoded_secret_finding(self.endpoint, self.file_path, line, code, secret_val))
