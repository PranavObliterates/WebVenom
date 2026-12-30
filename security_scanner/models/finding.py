"""Data model for a single security finding."""
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class VulnerabilityType(Enum):
    INPUT_VALIDATION = "INPUT_VALIDATION"
    SQL_INJECTION = "SQL_INJECTION"
    XSS = "XSS"
    CSRF_MISSING = "CSRF_MISSING"
    HARDCODED_SECRET = "HARDCODED_SECRET"
    DEBUG_MODE = "DEBUG_MODE"
    INSECURE_COOKIE = "INSECURE_COOKIE"
    MISSING_SECURITY_HEADER = "MISSING_SECURITY_HEADER"
    OPEN_REDIRECT = "OPEN_REDIRECT"
    SENSITIVE_DATA_EXPOSURE = "SENSITIVE_DATA_EXPOSURE"
    SSTI = "SSTI"
    INSECURE_DESERIALIZATION = "INSECURE_DESERIALIZATION"
    COMMAND_INJECTION = "COMMAND_INJECTION"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    SSRF = "SSRF"
    WEAK_CRYPTO = "WEAK_CRYPTO"
    CORS_MISCONFIGURATION = "CORS_MISCONFIGURATION"
    JWT_VULNERABILITY = "JWT_VULNERABILITY"
    DEPENDENCY_VULNERABILITY = "DEPENDENCY_VULNERABILITY"
    UNPINNED_DEPENDENCY = "UNPINNED_DEPENDENCY"
    INSECURE_DESIGN = "INSECURE_DESIGN"
    SECURITY_LOGGING_FAILURE = "SECURITY_LOGGING_FAILURE"
    BROKEN_ACCESS_CONTROL = "BROKEN_ACCESS_CONTROL"
    EXCEPTIONAL_CONDITION = "EXCEPTIONAL_CONDITION"
    SECURITY_MISCONFIGURATION = "SECURITY_MISCONFIGURATION"
    DATA_INTEGRITY_FAILURE = "DATA_INTEGRITY_FAILURE"
    XML_INJECTION = "XML_INJECTION"
    SUPPLY_CHAIN_FAILURE = "SUPPLY_CHAIN_FAILURE"
    AUTHENTICATION_FAILURE = "AUTHENTICATION_FAILURE"

    @property
    def owasp_category(self) -> str:
        mapping = {
            VulnerabilityType.SECURITY_MISCONFIGURATION: "A05:2021 - Security Misconfiguration",
            VulnerabilityType.DATA_INTEGRITY_FAILURE: "A08:2021 - Software and Data Integrity Failures",
            VulnerabilityType.XML_INJECTION: "A05:2021 - Security Misconfiguration",
            VulnerabilityType.SUPPLY_CHAIN_FAILURE: "A06:2021 - Vulnerable and Outdated Components",
            VulnerabilityType.AUTHENTICATION_FAILURE: "A07:2021 - Identification and Authentication Failures",
            VulnerabilityType.INSECURE_DESIGN: "A04:2021 - Insecure Design",
            VulnerabilityType.SECURITY_LOGGING_FAILURE: "A09:2021 - Security Logging and Monitoring Failures",
            VulnerabilityType.BROKEN_ACCESS_CONTROL: "A01:2021 - Broken Access Control",
            VulnerabilityType.INPUT_VALIDATION: "A03:2021 - Injection",
            VulnerabilityType.SQL_INJECTION: "A03:2021 - Injection",
            VulnerabilityType.COMMAND_INJECTION: "A03:2021 - Injection",
            VulnerabilityType.XSS: "A03:2021 - Injection",
            VulnerabilityType.SSTI: "A03:2021 - Injection",
            VulnerabilityType.PATH_TRAVERSAL: "A01:2021 - Broken Access Control",
            VulnerabilityType.OPEN_REDIRECT: "A01:2021 - Broken Access Control",
            VulnerabilityType.CSRF_MISSING: "A01:2021 - Broken Access Control",
            VulnerabilityType.HARDCODED_SECRET: "A02:2021 - Cryptographic Failures",
            VulnerabilityType.WEAK_CRYPTO: "A02:2021 - Cryptographic Failures",
            VulnerabilityType.SENSITIVE_DATA_EXPOSURE: "A02:2021 - Cryptographic Failures",
            VulnerabilityType.DEBUG_MODE: "A05:2021 - Security Misconfiguration",
            VulnerabilityType.INSECURE_COOKIE: "A05:2021 - Security Misconfiguration",
            VulnerabilityType.MISSING_SECURITY_HEADER: "A05:2021 - Security Misconfiguration",
            VulnerabilityType.CORS_MISCONFIGURATION: "A05:2021 - Security Misconfiguration",
            VulnerabilityType.JWT_VULNERABILITY: "A07:2021 - Identification and Authentication Failures",
            VulnerabilityType.DEPENDENCY_VULNERABILITY: "A06:2021 - Vulnerable and Outdated Components",
            VulnerabilityType.UNPINNED_DEPENDENCY: "A06:2021 - Vulnerable and Outdated Components",
            VulnerabilityType.INSECURE_DESERIALIZATION: "A08:2021 - Software and Data Integrity Failures",
            VulnerabilityType.SSRF: "A10:2021 - Server-Side Request Forgery",
        }
        return mapping.get(self, "Unmapped in OWASP 2021")


@dataclass
class Finding:
    vuln_type: VulnerabilityType
    severity: Severity
    endpoint: str
    file: str
    line: int
    code_snippet: str
    explanation: str
    fix_recommendation: str
    fix_before: str = ""
    fix_after: str = ""
    reference: str = ""
    confidence: str = "HIGH"  # HIGH, MEDIUM, LOW
    source: str = "SAST"     # SAST, DAST or CONTROL
    status: str = "potential"  # potential, confirmed, informational
    rule_id: str = ""
    cwe: str = ""
    subtype: str = ""
