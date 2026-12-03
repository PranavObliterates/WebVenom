"""Response analyzer — examines HTTP responses for signs of vulnerabilities."""
from typing import List, Mapping
from ..models.finding import Finding, Severity, VulnerabilityType


# Security headers to check
RECOMMENDED_HEADERS = {
    "Content-Security-Policy": (
        Severity.MEDIUM,
        "Content-Security-Policy (CSP) header is missing. CSP helps prevent "
        "XSS attacks by restricting which resources can be loaded."
    ),
    "X-Content-Type-Options": (
        Severity.LOW,
        "X-Content-Type-Options header is missing. This header prevents MIME "
        "type sniffing, which can lead to security vulnerabilities."
    ),
    "X-Frame-Options": (
        Severity.MEDIUM,
        "X-Frame-Options header is missing. Without it, your site can be "
        "loaded in an iframe, enabling clickjacking attacks."
    ),
    "Strict-Transport-Security": (
        Severity.MEDIUM,
        "Strict-Transport-Security (HSTS) header is missing. HSTS ensures "
        "all communication uses HTTPS, preventing downgrade attacks."
    ),
}

# Precomputed static metadata avoids formatting 3 strings per missing header per response.
_RECOMMENDED_HEADER_SPECS = tuple(
    (
        header_name,
        header_name.lower(),
        severity,
        explanation,
        f"Missing header: {header_name}",
        f"Add the {header_name} header to your responses.",
        f'response.headers["{header_name}"] = "..appropriate value.."',
    )
    for header_name, (severity, explanation) in RECOMMENDED_HEADERS.items()
)


def check_security_headers(response_headers: Mapping, endpoint: str) -> List[Finding]:
    """Check response headers for missing security headers.

    Returns a list of findings for each missing recommended header.
    """
    findings: List[Finding] = []
    lower_keys = None

    for header_name, header_lower, severity, explanation, snippet, fix_rec, fix_after in _RECOMMENDED_HEADER_SPECS:
        # Fast path: exact Title-Case key lookup before lowercasing any keys
        if header_name in response_headers:
            continue
        if lower_keys is None:
            lower_keys = {k.lower() if isinstance(k, str) else str(k).lower() for k in response_headers}
        if header_lower in lower_keys:
            continue

        findings.append(Finding(
            vuln_type=VulnerabilityType.MISSING_SECURITY_HEADER,
            severity=severity,
            endpoint=endpoint,
            file="HTTP response",
            line=0,
            code_snippet=snippet,
            explanation=explanation,
            fix_recommendation=fix_rec,
            fix_before="# No security headers set",
            fix_after=fix_after,
            source="DAST",
        ))
    return findings


def check_cookie_security(response_headers: Mapping, endpoint: str) -> List[Finding]:
    """Check Set-Cookie headers for missing security flags.

    Checks for: HttpOnly, Secure, SameSite flags.
    """
    set_cookie = response_headers.get("Set-Cookie", "")
    if not set_cookie:
        for k, v in response_headers.items():
            if (k.lower() if isinstance(k, str) else str(k).lower()) == "set-cookie":
                set_cookie = v
                break
    if not set_cookie:
        return []

    findings: List[Finding] = []
    cookie_lower = set_cookie.lower()
    snippet = f"Set-Cookie: {set_cookie[:80]}..."

    if "httponly" not in cookie_lower:
        findings.append(Finding(
            vuln_type=VulnerabilityType.INSECURE_COOKIE,
            severity=Severity.MEDIUM,
            endpoint=endpoint,
            file="HTTP response",
            line=0,
            code_snippet=snippet,
            explanation=(
                "Cookie is missing the HttpOnly flag. Without it, JavaScript "
                "can access the cookie via document.cookie, making it easy for "
                "XSS attacks to steal session tokens."
            ),
            fix_recommendation="Add HttpOnly flag to sensitive cookies.",
            fix_before='response.set_cookie("session", value)',
            fix_after='response.set_cookie("session", value, httponly=True)',
            source="DAST",
        ))

    if "secure" not in cookie_lower:
        findings.append(Finding(
            vuln_type=VulnerabilityType.INSECURE_COOKIE,
            severity=Severity.LOW,
            endpoint=endpoint,
            file="HTTP response",
            line=0,
            code_snippet=snippet,
            explanation=(
                "Cookie is missing the Secure flag. Without it, the cookie "
                "can be sent over unencrypted HTTP, allowing interception."
            ),
            fix_recommendation="Add Secure flag to cookies.",
            fix_before='response.set_cookie("session", value)',
            fix_after='response.set_cookie("session", value, secure=True)',
            source="DAST",
        ))

    if "samesite" not in cookie_lower:
        findings.append(Finding(
            vuln_type=VulnerabilityType.INSECURE_COOKIE,
            severity=Severity.MEDIUM,
            endpoint=endpoint,
            file="HTTP response",
            line=0,
            code_snippet=snippet,
            explanation="Cookie is missing SameSite, allowing cross-site requests to carry the cookie.",
            fix_recommendation="Set SameSite=Lax or SameSite=Strict for session cookies.",
            fix_before='response.set_cookie("session", value)',
            fix_after='response.set_cookie("session", value, samesite="Lax")',
            source="DAST",
        ))

    return findings


def check_response_hardening(response_headers: Mapping, endpoint: str) -> List[Finding]:
    """Check common passive response-hardening and disclosure controls."""
    server = ""
    acao = ""
    for k, v in response_headers.items():
        kl = k.lower() if isinstance(k, str) else str(k).lower()
        if kl == "server":
            server = v if isinstance(v, str) else str(v)
        elif kl == "access-control-allow-origin":
            acao = v if isinstance(v, str) else str(v)

    if not server and acao != "*":
        return []

    findings: List[Finding] = []
    if server:
        findings.append(Finding(
            vuln_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
            severity=Severity.LOW,
            endpoint=endpoint,
            file="HTTP response",
            line=0,
            code_snippet=f"Server: {server}",
            explanation="The response discloses a server product or version in the Server header.",
            fix_recommendation="Remove or minimize Server and framework version headers at the edge.",
            source="DAST",
            status="confirmed",
            rule_id="PYSEC-DAST-004",
            cwe="CWE-200",
        ))
    if acao == "*":
        findings.append(Finding(
            vuln_type=VulnerabilityType.CORS_MISCONFIGURATION,
            severity=Severity.MEDIUM,
            endpoint=endpoint,
            file="HTTP response",
            line=0,
            code_snippet="Access-Control-Allow-Origin: *",
            explanation="The response permits requests from every origin.",
            fix_recommendation="Allow only the documented trusted origins and never combine wildcard CORS with credentials.",
            source="DAST",
            status="confirmed",
            rule_id="PYSEC-DAST-005",
            cwe="CWE-942",
        ))
    return findings
