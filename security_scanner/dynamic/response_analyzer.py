"""Response analyzer — examines HTTP responses for signs of vulnerabilities."""
import re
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

_COOKIE_SPLIT_RE = re.compile(r",\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)")


def _extract_set_cookie_values(response_headers: Mapping) -> List[str]:
    """Extract individual Set-Cookie header strings without breaking Expires commas."""
    if hasattr(response_headers, "getlist"):
        values = response_headers.getlist("Set-Cookie")  # type: ignore[attr-defined]
        if values:
            return [str(v) for v in values if v]
    if hasattr(response_headers, "get_list"):
        try:
            values = response_headers.get_list("set-cookie", split_commas=False)  # type: ignore[attr-defined]
        except TypeError:
            values = response_headers.get_list("set-cookie")  # type: ignore[attr-defined]
        if values:
            return [str(v) for v in values if v]

    raw_val = response_headers.get("Set-Cookie", "")
    if not raw_val:
        for k, v in response_headers.items():
            if (k.lower() if isinstance(k, str) else str(k).lower()) == "set-cookie":
                raw_val = v
                break
    if not raw_val:
        return []
    if isinstance(raw_val, (list, tuple)):
        return [str(v) for v in raw_val if v]
    raw_str = str(raw_val)
    return [part.strip() for part in _COOKIE_SPLIT_RE.split(raw_str) if part.strip()]


def check_security_headers(response_headers: Mapping, endpoint: str) -> List[Finding]:
    """Check response headers for missing security headers.

    Returns a list of findings for each missing recommended header.
    """
    findings: List[Finding] = []
    normalized = {str(k).lower(): str(v).strip() for k, v in response_headers.items()}
    for header_name, header_lower, severity, explanation, snippet, fix_rec, fix_after in _RECOMMENDED_HEADER_SPECS:
        value = normalized.get(header_lower, "")
        if header_lower == "x-frame-options":
            directive = re.search(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", normalized.get("content-security-policy", ""), re.I)
            if directive and directive.group(1).strip().lower() in ("'none'", "'self'"):
                continue
        effective = bool(value)
        if header_lower == "x-content-type-options":
            effective = value.lower() == "nosniff"
        elif header_lower == "x-frame-options":
            effective = value.upper() in ("DENY", "SAMEORIGIN")
        elif header_lower == "strict-transport-security":
            age = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)", value, re.I)
            effective = bool(age and age.group(1).strip("0"))
        if effective:
            continue
        if value:
            snippet = f"Ineffective header: {header_name}"
            explanation = f"{header_name} is present but does not contain a recognized protective value."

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
            cwe="CWE-693",
            rule_id="WV-HEADER-" + header_name.upper(),
            subtype="response-header-hardening",
        ))
    return findings


def check_cookie_security(response_headers: Mapping, endpoint: str) -> List[Finding]:
    """Check Set-Cookie headers for missing security flags.

    Checks for: HttpOnly, Secure, SameSite flags.
    """
    cookies = _extract_set_cookie_values(response_headers)
    if not cookies:
        return []

    findings: List[Finding] = []
    for set_cookie in cookies:
        parts = set_cookie.split(";")
        attrs = {part.strip().partition("=")[0].lower(): part.strip().partition("=")[2].strip().lower()
                 for part in parts[1:] if part.strip()}
        cookie_name = parts[0].split("=", 1)[0].strip()
        cookie_preview = f"{cookie_name}=[REDACTED]"

        if "httponly" not in attrs:
            findings.append(Finding(
                vuln_type=VulnerabilityType.INSECURE_COOKIE,
                severity=Severity.MEDIUM,
                endpoint=endpoint,
                file="HTTP response",
                line=0,
                code_snippet=f"Set-Cookie (missing HttpOnly): {cookie_preview}",
                explanation=(
                    "Cookie is missing the HttpOnly flag. Without it, JavaScript "
                    "can access the cookie via document.cookie, making it easy for "
                    "XSS attacks to steal session tokens."
                ),
                fix_recommendation="Add HttpOnly flag to sensitive cookies.",
                fix_before='response.set_cookie("session", value)',
                fix_after='response.set_cookie("session", value, httponly=True)',
                source="DAST",
                cwe="CWE-1004",
                rule_id="WV-COOKIE-HTTPONLY", subtype="cookie-httponly",
            ))

        if "secure" not in attrs:
            findings.append(Finding(
                vuln_type=VulnerabilityType.INSECURE_COOKIE,
                severity=Severity.LOW,
                endpoint=endpoint,
                file="HTTP response",
                line=0,
                code_snippet=f"Set-Cookie (missing Secure): {cookie_preview}",
                explanation=(
                    "Cookie is missing the Secure flag. Without it, the cookie "
                    "can be sent over unencrypted HTTP, allowing interception."
                ),
                fix_recommendation="Add Secure flag to cookies.",
                fix_before='response.set_cookie("session", value)',
                fix_after='response.set_cookie("session", value, secure=True)',
                source="DAST",
                cwe="CWE-614",
                rule_id="WV-COOKIE-SECURE", subtype="cookie-secure",
            ))

        if attrs.get("samesite") not in ("strict", "lax", "none") or (attrs.get("samesite") == "none" and "secure" not in attrs):
            same_site_reason = "missing SameSite" if "samesite" not in attrs else "ineffective SameSite"
            findings.append(Finding(
                vuln_type=VulnerabilityType.INSECURE_COOKIE,
                severity=Severity.MEDIUM,
                endpoint=endpoint,
                file="HTTP response",
                line=0,
                code_snippet=f"Set-Cookie ({same_site_reason}): {cookie_preview}",
                explanation="Cookie SameSite is absent, invalid, or None without Secure. Review browser handling and intended cross-site behavior.",
                fix_recommendation="Set SameSite=Lax or SameSite=Strict for session cookies.",
                fix_before='response.set_cookie("session", value)',
                fix_after='response.set_cookie("session", value, samesite="Lax")',
                source="DAST",
                cwe="CWE-1275",
                rule_id="WV-COOKIE-SAMESITE", subtype="cookie-samesite",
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
            acao = (v if isinstance(v, str) else str(v)).strip()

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
            status="potential",
            rule_id="PYSEC-DAST-005",
            cwe="CWE-942",
        ))
    return findings
