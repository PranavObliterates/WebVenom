"""Conservative evidence-based checks for OWASP 2021 A04 and A09."""
import ast
from ..models.finding import Finding, Severity, VulnerabilityType


def analyze_design_logging(tree, endpoint, file_path):
    """Report explicit security control disablement; never infer absent controls."""
    findings = []

    def emit(node, kind, rule, cwe, detail, fix):
        findings.append(Finding(
            vuln_type=kind, severity=Severity.MEDIUM, endpoint=endpoint,
            file=file_path, line=node.lineno, code_snippet=rule,
            explanation=detail, fix_recommendation=fix,
            rule_id=rule, cwe=cwe, confidence="MEDIUM",
        ))

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                name = target.id if isinstance(target, ast.Name) else (
                    target.slice.value if isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant) else None
                )
                if name == "RATELIMIT_ENABLED" and isinstance(node.value, ast.Constant) and node.value.value is False:
                    emit(node, VulnerabilityType.INSECURE_DESIGN, "WV-A04-001", "CWE-770",
                         "A rate-limiting configuration is explicitly disabled. Verify compensating controls and production applicability.",
                         "Enable a bounded rate limit or document and test equivalent upstream controls.")
        elif isinstance(node, ast.Call):
            func = node.func
            if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    and func.value.id == "logging" and func.attr == "disable" and node.args):
                arg = node.args[0]
                critical = (isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name)
                            and arg.value.id == "logging" and arg.attr == "CRITICAL")
                numeric = isinstance(arg, ast.Constant) and isinstance(arg.value, int) and arg.value >= 50
                if critical or numeric:
                    emit(node, VulnerabilityType.SECURITY_LOGGING_FAILURE, "WV-A09-001", "CWE-778",
                         "Standard logging is explicitly suppressed at critical level and below. Security events may not be recorded.",
                         "Preserve security event logging and verify alerts reach the monitored destination.")
    return findings
