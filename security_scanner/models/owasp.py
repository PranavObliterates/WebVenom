"""Version-aware OWASP Web Top 10 taxonomy and conservative capability manifest.

Category mappings are WebVenom primary risk classifications, not certification
or exhaustive official CWE coverage. A category is never marked secure.
Sources: https://owasp.org/Top10/2021/ and https://top10.owasp.org/2025/
"""
from .owasp2025_cwes import CWE_CATEGORY, CWE_GROUPS, CWE_MODES

EDITIONS = {
    "2021": ("Broken Access Control", "Cryptographic Failures", "Injection",
             "Insecure Design", "Security Misconfiguration", "Vulnerable and Outdated Components",
             "Identification and Authentication Failures", "Software and Data Integrity Failures",
             "Security Logging and Monitoring Failures", "Server-Side Request Forgery"),
    "2025": ("Broken Access Control", "Security Misconfiguration", "Software Supply Chain Failures",
             "Cryptographic Failures", "Injection", "Insecure Design", "Authentication Failures",
             "Software or Data Integrity Failures", "Security Logging and Alerting Failures",
             "Mishandling of Exceptional Conditions"),
}
DEFAULT_EDITION = "2025"
# 2025 is not a simple renumbering: SSRF -> A01; credentials -> A07;
# error details -> A10. Prefer specific evidence where available.
_CATEGORY_2025 = {
    "SECURITY_MISCONFIGURATION": 2,
    "BROKEN_ACCESS_CONTROL": 1, "PATH_TRAVERSAL": 1, "OPEN_REDIRECT": 1, "CSRF_MISSING": 1, "SSRF": 1,
    "DEBUG_MODE": 2, "INSECURE_COOKIE": 2, "MISSING_SECURITY_HEADER": 2, "CORS_MISCONFIGURATION": 2,
    "DEPENDENCY_VULNERABILITY": 3, "UNPINNED_DEPENDENCY": 3, "SUPPLY_CHAIN_FAILURE": 3,
    "WEAK_CRYPTO": 4, "HARDCODED_SECRET": 7, "SENSITIVE_DATA_EXPOSURE": 1,
    "INPUT_VALIDATION": 5, "SQL_INJECTION": 5, "COMMAND_INJECTION": 5, "XSS": 5, "SSTI": 5, "XML_INJECTION": 2,
    "INSECURE_DESIGN": 6, "JWT_VULNERABILITY": 7, "AUTHENTICATION_FAILURE": 7,
    "INSECURE_DESERIALIZATION": 8, "DATA_INTEGRITY_FAILURE": 8,
    "SECURITY_LOGGING_FAILURE": 9, "EXCEPTIONAL_CONDITION": 10,
}
_SUBTYPES = {
    "WV-SQL-CONSTRUCTION": "sql-construction", "WV-SQL-EXECUTION": "sql-execution",
    "WV-FLOW-SQL-001": "cross-file-sql",
    "PYSEC-DAST-002": "http-error-observation", "PYSEC-DAST-004": "server-header-disclosure",
    "PYSEC-DAST-005": "wildcard-cors", "PYSEC-DAST-001": "reflected-canary",
    "PYSEC-DAST-003": "dom-html-sink-canary", "PYSEC-AUTHZ-001": "anonymous-content-access",
    "WV-XSS-HTML-CONSTRUCTION": "server-html-construction", "WV-A04-001": "rate-limit-disabled",
    "WV-A09-001": "logging-disabled", "WV-EXC-001": "fail-open-authorization",
}
# Each row is an explicit bounded capability or a gap, not a claim of test
# completion. Mode is the actual selected scanner path. Unknown modes do not
# get automatic coverage credit.
_CAPABILITIES = (
    ("BROKEN_ACCESS_CONTROL", "path-traversal", "sast"),
    ("PATH_TRAVERSAL", "relative-path-weak-guard", "sast"),
    ("PATH_TRAVERSAL", "absolute-path-weak-guard", "sast"),
    ("BROKEN_ACCESS_CONTROL", "open-redirect", "sast"),
    ("BROKEN_ACCESS_CONTROL", "anonymous-content-access", "authorization"),
    ("BROKEN_ACCESS_CONTROL", "critical-file-other-permissions", "sast"),
    ("BROKEN_ACCESS_CONTROL", "sensitive-file-public-directory", "sast"),
    ("BROKEN_ACCESS_CONTROL", "standard-directory-listing-handler", "sast"),
    ("BROKEN_ACCESS_CONTROL", "non-atomic-tempfile-name", "sast"),
    ("BROKEN_ACCESS_CONTROL", "explicit-insecure-temp-directory", "sast"),
    ("BROKEN_ACCESS_CONTROL", "permissive-sensitive-file-default", "sast"),
    ("BROKEN_ACCESS_CONTROL", "sensitive-file-response", "sast"),
    ("BROKEN_ACCESS_CONTROL", "environment-secret-json-response", "sast"),
    ("BROKEN_ACCESS_CONTROL", "environment-secret-public-file", "sast"),
    ("BROKEN_ACCESS_CONTROL", "dangerous-rpc-registration", "sast"),
    ("BROKEN_ACCESS_CONTROL", "secret-file-other-permissions", "sast"),
    ("BROKEN_ACCESS_CONTROL", "system-information-json-response", "sast"),
    ("BROKEN_ACCESS_CONTROL", "unrestricted-tar-link-resolution", "sast"),
    ("BROKEN_ACCESS_CONTROL", "credential-shaped-source-comment", "sast"),
    ("BROKEN_ACCESS_CONTROL", "multi-role-object-authorization", None),
    ("SSRF", "python-http-url-taint", "sast"),
    ("SSRF", "blind-and-second-order-ssrf", None),
    ("DEBUG_MODE", "framework-debug-and-config", "framework-config"),
    ("SENSITIVE_DATA_EXPOSURE", "j2ee-explicit-none-transport", "config-files"),
    ("DEBUG_MODE", "aspnet-debug-compilation", "config-files"),
    ("HARDCODED_SECRET", "aspnet-literal-connection-password", "config-files"),
    ("DEBUG_MODE", "request-controlled-debug-setting", "sast"),
    ("HARDCODED_SECRET", "literal-database-ini-password", "config-files"),
    ("INSECURE_COOKIE", "raw-sensitive-cookie-value", "sast"),
    ("SENSITIVE_DATA_EXPOSURE", "explicit-cleartext-environment-storage", "sast"),
    ("INSECURE_COOKIE", "cookie-httponly", "dast"),
    ("INSECURE_COOKIE", "cookie-secure", "dast"),
    ("INSECURE_COOKIE", "cookie-samesite", "dast"),
    ("MISSING_SECURITY_HEADER", "response-header-hardening", "dast"),
    ("UNPINNED_DEPENDENCY", "unpinned-dependency", "dependencies"),
    ("DEPENDENCY_VULNERABILITY", "known-version-advisory", "osv"),
    ("DEPENDENCY_VULNERABILITY", "installed-metadata-graph", "inventory"),
    ("SUPPLY_CHAIN_FAILURE", "insecure-package-index", "dependencies"),
    ("DEPENDENCY_VULNERABILITY", "build-and-artifact-integrity", None),
    ("WEAK_CRYPTO", "weak-hash-patterns", "sast"),
    ("WEAK_CRYPTO", "predictable-security-token", "sast"),
    ("WEAK_CRYPTO", "explicit-ecb-mode", "sast"),
    ("XML_INJECTION", "explicit-xml-entity-resolution", "sast"),
    ("WEAK_CRYPTO", "key-lifecycle-and-nonce-reuse", None),
    ("SQL_INJECTION", "sql-construction", "sast"),
    ("SQL_INJECTION", "sql-execution", "sast"),
    ("SQL_INJECTION", "cross-file-sql", "project-flow"),
    ("SQL_INJECTION", "blind-and-second-order-sql", None),
    ("XSS", "server-html-construction", "sast"),
    ("XSS", "reflected-canary", "active"),
    ("XSS", "discovered-query-parameter-reflection", "remote-query"),
    ("XSS", "dom-html-sink-canary", "browser"),
    ("XSS", "stored-xss", None),
    ("XSS", "blind-xss", None),
    ("XSS", "mutation-xss", None),
    ("XSS", "self-xss", None),
    ("XSS", "stored-dom-xss", None),
    ("XSS", "explicit-template-escape-bypass", "templates"),
    ("XSS", "javascript-source-data-flow", None),
    ("COMMAND_INJECTION", "command-execution-patterns", "sast"),
    ("SSTI", "python-template-construction", "sast"),
    ("SQL_INJECTION", "nosql-ldap-xpath-injection", None),
    ("INSECURE_DESIGN", "rate-limit-disabled", "sast"),
    ("INSECURE_DESIGN", "business-logic-and-threat-model-review", None),
    ("JWT_VULNERABILITY", "jwt-verification-patterns", "sast"),
    ("HARDCODED_SECRET", "hardcoded-credentials", "sast"),
    ("CSRF_MISSING", "framework-csrf-configuration", "framework-config"),
    ("CORS_MISCONFIGURATION", "framework-cors-configuration", "framework-config"),
    ("CORS_MISCONFIGURATION", "wildcard-cors", "dast"),
    ("SENSITIVE_DATA_EXPOSURE", "server-header-disclosure", "dast"),
    ("SENSITIVE_DATA_EXPOSURE", "http-error-observation", "dast"),
    ("AUTHENTICATION_FAILURE", "certificate-validation-disabled", "sast"),
    ("JWT_VULNERABILITY", "jwt-expiration-disabled", "sast"),
    ("JWT_VULNERABILITY", "session-identity-marker", "authorization"),
    ("JWT_VULNERABILITY", "password-recovery-and-mfa", None),
    ("INSECURE_DESERIALIZATION", "pickle-and-yaml-patterns", "sast"),
    ("INSECURE_DESERIALIZATION", "additional-unsafe-deserialization", "sast"),
    ("INSECURE_DESERIALIZATION", "signature-and-update-integrity", None),
    ("SECURITY_LOGGING_FAILURE", "logging-disabled", "sast"),
    ("SECURITY_LOGGING_FAILURE", "sensitive-request-logging", "sast"),
    ("SECURITY_LOGGING_FAILURE", "alert-delivery-and-monitoring-effectiveness", None),
    ("EXCEPTIONAL_CONDITION", "fail-open-authorization", "sast"),
    ("EXCEPTIONAL_CONDITION", "swallowed-security-exception", "sast"),
    ("EXCEPTIONAL_CONDITION", "resource-exhaustion-and-state-recovery", None),
)


# Align capability labels with the precise CWE emitted by the detector,
# not merely with the broad finding family.
_CAPABILITY_CWE = {
    "j2ee-explicit-none-transport": "CWE-5",
    "aspnet-debug-compilation": "CWE-11",
    "aspnet-literal-connection-password": "CWE-13",
    "request-controlled-debug-setting": "CWE-15",
    "literal-database-ini-password": "CWE-260",
    "raw-sensitive-cookie-value": "CWE-315",
    "explicit-cleartext-environment-storage": "CWE-526",
    "path-traversal": "CWE-22", "open-redirect": "CWE-601",
    "relative-path-weak-guard": "CWE-23", "absolute-path-weak-guard": "CWE-36",
    "critical-file-other-permissions": "CWE-732",
    "sensitive-file-public-directory": "CWE-219",
    "standard-directory-listing-handler": "CWE-548",
    "non-atomic-tempfile-name": "CWE-377",
    "explicit-insecure-temp-directory": "CWE-379",
    "permissive-sensitive-file-default": "CWE-276",
    "sensitive-file-response": "CWE-552",
    "environment-secret-json-response": "CWE-201",
    "environment-secret-public-file": "CWE-538",
    "dangerous-rpc-registration": "CWE-749",
    "secret-file-other-permissions": "CWE-922",
    "system-information-json-response": "CWE-497",
    "unrestricted-tar-link-resolution": "CWE-59",
    "credential-shaped-source-comment": "CWE-615",
    "anonymous-content-access": "CWE-862", "python-http-url-taint": "CWE-918",
    "framework-debug-and-config": "CWE-489", "cookie-httponly": "CWE-1004",
    "cookie-secure": "CWE-614", "cookie-samesite": "CWE-1275",
    "response-header-hardening": "CWE-693", "known-version-advisory": "CWE-1395",
    "insecure-package-index": "CWE-1357", "weak-hash-patterns": "CWE-327",
    "predictable-security-token": "CWE-338", "explicit-ecb-mode": "CWE-327",
    "explicit-xml-entity-resolution": "CWE-611", "sql-construction": "CWE-89", "sql-execution": "CWE-89",
    "cross-file-sql": "CWE-89", "server-html-construction": "CWE-79",
    "reflected-canary": "CWE-79", "discovered-query-parameter-reflection": "CWE-79",
    "stored-xss": "CWE-79", "blind-xss": "CWE-79", "mutation-xss": "CWE-79",
    "self-xss": "CWE-79", "stored-dom-xss": "CWE-79", "javascript-source-data-flow": "CWE-79",
    "dom-html-sink-canary": "CWE-79", "explicit-template-escape-bypass": "CWE-79",
    "command-execution-patterns": "CWE-78", "python-template-construction": "CWE-1336",
    "rate-limit-disabled": "CWE-799", "jwt-verification-patterns": "CWE-347",
    "hardcoded-credentials": "CWE-798", "framework-csrf-configuration": "CWE-352",
    "framework-cors-configuration": "CWE-942", "wildcard-cors": "CWE-942",
    "server-header-disclosure": "CWE-200", "http-error-observation": "CWE-209",
    "certificate-validation-disabled": "CWE-295", "jwt-expiration-disabled": "CWE-613",
    "pickle-and-yaml-patterns": "CWE-502", "additional-unsafe-deserialization": "CWE-502",
    "logging-disabled": "CWE-778", "sensitive-request-logging": "CWE-532",
    "fail-open-authorization": "CWE-636", "swallowed-security-exception": "CWE-390",
}


def category_label(edition, number):
    return f"A{number:02}:{edition} - {EDITIONS[edition][number - 1]}"


def category_for(finding, edition=DEFAULT_EDITION):
    if edition not in EDITIONS:
        raise ValueError("Unsupported OWASP edition")
    if edition == "2021":
        return finding.vuln_type.owasp_category
    number = CWE_CATEGORY.get(finding.cwe, _CATEGORY_2025.get(finding.vuln_type.value))
    return category_label(edition, number) if number else "Unmapped"


# Older Python analyzers emit a family and CWE without a rule-specific subtype.
# Only use a fallback when the capability is unambiguous.
def _unique_subtypes():
    labels = {}
    for family, subtype, mode in _CAPABILITIES:
        if mode and subtype in _CAPABILITY_CWE:
            labels.setdefault((family, _CAPABILITY_CWE[subtype]), set()).add(subtype)
    return {k: next(iter(v)) for k, v in labels.items() if len(v) == 1}


_BY_FAMILY_CWE = _unique_subtypes()


def finding_subtype(finding):
    if finding.subtype or finding.rule_id:
        return finding.subtype or _SUBTYPES.get(finding.rule_id, "unspecified")
    return _BY_FAMILY_CWE.get((finding.vuln_type.value, finding.cwe), "unspecified")


def coverage_matrix(result):
    from .finding import Finding, Severity, VulnerabilityType
    modes = set(result.scan_modes)
    rows = []
    for family, subtype, mode in _CAPABILITIES:
        cwe = _CAPABILITY_CWE.get(subtype, "")
        prototype = Finding(VulnerabilityType[family], Severity.INFO, "", "", 0, "", "", "", cwe=cwe)
        category = category_for(prototype, result.owasp_edition)
        # Incomplete scans cannot prove execution for each individual rule.
        selected = mode in modes and not (subtype == "reflected-canary" and "remote-query" in modes)
        state = ("unsupported" if mode is None else "skipped" if not selected
                 else "attempted-incomplete" if result.incomplete else "attempted")
        rows.append({"category": category, "family": family, "subtype": subtype, "cwe": cwe,
                     "mode": mode or "manual-or-future", "state": state})
    return rows


# Suggestions for a human reviewer. These are never counted as scanner checks.
_ACCESS = "Verify that each role can access only its own permitted records and actions."
_CONFIG = "Review production settings, trusted origins and cookie policy for each deployment."
_SUPPLY = "Confirm the source, approved versions and build provenance of deployed packages."
_CRYPTO = "Review how sensitive data is protected in transit and at rest, including key rotation."
_INJECTION = "Review query parameter binding, template escaping and command argument handling."
_DESIGN = "Check business rules, transaction limits and recovery paths against the threat model."
_AUTH = "Review sign-in, account recovery, session expiry and revocation together."
_INTEGRITY = "Verify the origin and integrity of updates and data before accepting them."
_LOGGING = "Confirm that sensitive actions generate useful alerts without logging credentials."
_REVIEW = {
    "2025": (_ACCESS, _CONFIG, _SUPPLY, _CRYPTO, _INJECTION, _DESIGN, _AUTH, _INTEGRITY,
             _LOGGING, "Check that errors preserve access controls and roll back incomplete changes."),
    "2021": (_ACCESS, _CRYPTO, _INJECTION, _DESIGN, _CONFIG, _SUPPLY, _AUTH, _INTEGRITY,
             _LOGGING, "Review allowed outbound destinations and network isolation for URL fetches."),
}


def category_summary(result, *, matrix=None):
    """Group reported findings and check definitions separately by OWASP category.

    Attempted states reflect selected scan modes, never verified rule execution.
    Preserve unmapped entries without assigning them to an unrelated category.
    """
    edition = result.owasp_edition
    if edition not in EDITIONS:
        raise ValueError("Unsupported OWASP edition")

    def entry(label, review):
        return {"category": label, "findings": 0, "review": review,
                "checks": {"attempted": 0, "attempted-incomplete": 0, "skipped": 0, "unsupported": 0}}

    rows = {}
    for number, review in enumerate(_REVIEW[edition], 1):
        label = category_label(edition, number)
        rows[label] = entry(label, review)

    def group(label):
        if label not in rows:
            rows[label] = entry(label, "Review separately from the selected OWASP edition.")
        return rows[label]

    if matrix is None:
        matrix = coverage_matrix(result)
    for check in matrix:
        group(check["category"])["checks"][check["state"]] += 1
    for finding in result.findings:
        group(category_for(finding, edition))["findings"] += 1
    return list(rows.values())


def classification_basis(finding, edition):
    if edition == "2025" and finding.cwe in CWE_CATEGORY:
        return "published-cwe"
    return "webvenom-family-mapping"


def cwe_coverage(result):
    """All published 2025 identifiers, separate from the subtype manifest."""
    if result.owasp_edition != "2025":
        return []
    modes = set(result.scan_modes)
    from ..verification.evidence import control_evidence
    from ..verification.review import review_plan
    tasks = {item["cwe"]: item for item in review_plan()}
    reviews = dict(result.specialist_reviews)
    evidence = {row["cwe"]: row["state"] for row in control_evidence(result)}
    counts = {}
    for finding in result.findings:
        counts[finding.cwe] = counts.get(finding.cwe, 0) + 1
    rows = []
    for category, cwes in CWE_GROUPS.items():
        for cwe in cwes:
            available = CWE_MODES.get(cwe, ())
            selected = sorted(modes.intersection(available))
            state = ("unsupported" if not available else "skipped" if not selected
                     else "attempted-incomplete" if result.incomplete else "attempted")
            rows.append({"cwe": f"CWE-{cwe}", "category": category_label("2025", category),
                         "state": state, "candidate_modes": list(available),
                         "scope": tasks[f"CWE-{cwe}"]["scope"],
                         "companion_evidence": tasks[f"CWE-{cwe}"]["companion_evidence"],
                         "control": tasks[f"CWE-{cwe}"]["control"],
                         "specialist_review": reviews.get(f"CWE-{cwe}"),
                         "control_state": evidence.get(f"CWE-{cwe}", "not-run"),
                         "findings": counts.get(f"CWE-{cwe}", 0)})
    by_id = {row["cwe"]: row for row in rows}
    for row in rows:
        task = tasks[row["cwe"]]
        if task["scope"] == "reference-only":
            row["related_checks"] = [
                {field: by_id[ref][field] for field in ("cwe", "state", "control", "control_state")}
                for ref in task["related_cwes"]
            ]
        elif task["scope"] == "manual":
            row["document_roles"] = task["document_roles"]
            row["documents_required"] = result.review_documents_required
    return rows


def cwe_coverage_summary(result):
    rows = cwe_coverage(result)
    summary = []
    for category in sorted({row["category"] for row in rows}):
        selected = [row for row in rows if row["category"] == category]
        summary.append({"category": category, "listed": len(selected),
                        "candidate_detector": sum(bool(row["candidate_modes"]) for row in selected),
                        "unsupported": sum(row["state"] == "unsupported" for row in selected)})
    return summary
