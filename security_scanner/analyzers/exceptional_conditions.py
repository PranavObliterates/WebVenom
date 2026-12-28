"""Conservative OWASP 2025 A10 rule: explicit fail-open authorization."""
import ast
import re

from ..models.finding import Finding, Severity, VulnerabilityType

_SECURITY_NAME = re.compile(r"^(?:authorize|authenticate|is_authorized|is_authenticated|has_permission|check_permission|check_access|verify_token|validate_token)(?:_|$)")


def analyze_exceptional_conditions(tree, endpoint, file_path):
    findings = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _SECURITY_NAME.match(fn.name):
            continue
        # Only direct handlers of this function, excluding nested function scopes.
        pending = list(fn.body)
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    findings.append(Finding(
                        VulnerabilityType.EXCEPTIONAL_CONDITION, Severity.MEDIUM, endpoint,
                        file_path, node.lineno, "except: pass",
                        "A security-named function silently discards an exception; verify that errors cannot bypass controls.",
                        "Handle the failure explicitly, fail closed where appropriate, and record a safe event.",
                        confidence="MEDIUM", rule_id="WV-EXC-002", cwe="CWE-390",
                        subtype="swallowed-security-exception",
                    ))
                for statement in node.body:
                    if isinstance(statement, ast.Return) and isinstance(statement.value, ast.Constant) and statement.value.value is True:
                        findings.append(Finding(
                            VulnerabilityType.EXCEPTIONAL_CONDITION, Severity.HIGH, endpoint,
                            file_path, statement.lineno, "except: return True",
                            "A security-named function returns success after an exception; verify that this grants access and fails open.",
                            "Deny access on validation failure and record a safe security event.",
                            confidence="MEDIUM", rule_id="WV-EXC-001", cwe="CWE-636",
                            subtype="fail-open-authorization",
                        ))
            pending.extend(ast.iter_child_nodes(node))
    return findings
