"""JWT (JSON Web Token) Security Analyzer — OWASP A07:2021 Identification & Authentication Failures.

Detects:
1. Disabling JWT signature verification (verify=False or verify_signature=False).
2. Allowing the 'none' algorithm (insecure unverified tokens).
3. Hardcoded secret keys in jwt.encode / jwt.decode.
"""
import ast
from typing import List
from .base import BaseAnalyzer, _ParsedSource, _SINK_JWT, _TAG_CALL, extract_var_name
from ..models.finding import Finding, Severity, VulnerabilityType

_JWT_DECODE_NAMES = frozenset(("jwt.decode", "jose.jwt.decode", "decode"))
_JWT_ENCODE_NAMES = frozenset(("jwt.encode", "jose.jwt.encode", "encode"))


def _make_signature_disabled_finding(endpoint: str, file_path: str, line: int, code: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.JWT_VULNERABILITY,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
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
    )


def _make_none_algorithm_finding(endpoint: str, file_path: str, line: int, code: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.JWT_VULNERABILITY,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            "JWT decoding explicitly permits the 'none' algorithm. An attacker can construct "
            "an unsigned token with algorithm 'none' that the server will accept as authentic."
        ),
        fix_recommendation="Disallow the 'none' algorithm. Explicitly specify strong algorithms like ['HS256', 'RS256'].",
        fix_before="jwt.decode(token, key, algorithms=['none'])",
        fix_after="jwt.decode(token, key, algorithms=['HS256'])",
        reference="https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/",
        source="SAST",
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
        code_snippet=code,
        explanation=(
            f"Hardcoded secret string ('{secret_val[:12]}...') is used for JWT signing or verification. "
            f"An attacker with access to the source code can forge valid JWT authentication tokens."
        ),
        fix_recommendation="Retrieve JWT secret keys from environment variables.",
        fix_before=f'jwt.encode(payload, "{secret_val[:10]}...", algorithm="HS256")',
        fix_after='import os\nsecret_key = os.environ.get("JWT_SECRET_KEY")\njwt.encode(payload, secret_key, algorithm="HS256")',
        reference="https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
        source="SAST",
    )


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
) -> None:
    """Run JWT checks against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_JWT):
        return

    events = parsed.events
    n = len(events)
    i = 0
    while i < n:
        tag, node, end_idx = events[i]
        if tag == _TAG_CALL:
            func_name = extract_var_name(node.func)
            if func_name in _JWT_DECODE_NAMES:
                skipped = False
                for kw in node.keywords:
                    if (
                        kw.arg in ("verify", "verify_signature")
                        and type(kw.value) is ast.Constant
                        and kw.value.value is False
                    ):
                        findings.append(_make_signature_disabled_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno)
                        ))
                        skipped = True
                        break

                    if kw.arg == "options" and type(kw.value) is ast.Dict:
                        for k, v in zip(kw.value.keys, kw.value.values):
                            if type(k) is ast.Constant and k.value in ("verify_signature", "verify_signature_status"):
                                if type(v) is ast.Constant and v.value is False:
                                    findings.append(_make_signature_disabled_finding(
                                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno)
                                    ))
                                    skipped = True
                                    break
                        if skipped:
                            break

                    if kw.arg in ("algorithms", "algorithm"):
                        if type(kw.value) is ast.Constant and str(kw.value.value).lower() == "none":
                            findings.append(_make_none_algorithm_finding(
                                endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno)
                            ))
                            skipped = True
                            break
                        elif isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                            for elt in kw.value.elts:
                                if type(elt) is ast.Constant and str(elt.value).lower() == "none":
                                    findings.append(_make_none_algorithm_finding(
                                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno)
                                    ))
                                    skipped = True
                                    break
                            if skipped:
                                break
                if skipped:
                    i = end_idx
                    continue

                if len(node.args) >= 2 and type(node.args[1]) is ast.Constant and isinstance(node.args[1].value, str):
                    val = node.args[1].value
                    if len(val) > 3:
                        findings.append(_make_hardcoded_secret_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), val
                        ))

            elif func_name in _JWT_ENCODE_NAMES:
                if len(node.args) >= 2 and type(node.args[1]) is ast.Constant and isinstance(node.args[1].value, str):
                    val = node.args[1].value
                    if len(val) > 3:
                        findings.append(_make_hardcoded_secret_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), val
                        ))
                for kw in node.keywords:
                    if kw.arg in ("key", "secret") and type(kw.value) is ast.Constant and isinstance(kw.value.value, str):
                        val = kw.value.value
                        if len(val) > 3:
                            findings.append(_make_hardcoded_secret_finding(
                                endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), val
                            ))
        i += 1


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
