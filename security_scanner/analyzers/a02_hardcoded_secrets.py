"""Secrets detection via AST analysis — finds hardcoded passwords, API keys, tokens."""
import ast
import re
from typing import List
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_SECRETS,
    _TAG_ANNASSIGN,
    _TAG_ASSIGN,
    extract_var_name,
)
from ..models.finding import Finding, Severity, VulnerabilityType

# Patterns that suggest a variable holds a secret
SECRET_VAR_PATTERNS = re.compile(
    r"(password|passwd|secret|api_key|apikey|token|auth|credential|private_key|"
    r"access_key|secret_key|db_password|database_url|connection_string)",
    re.IGNORECASE,
)

NON_SECRET_VAR_SUFFIXES = (
    "_description", "_desc", "_prompt", "_help", "_hint",
    "_placeholder", "_msg", "_message", "_error", "_rule",
    "_regex", "_pattern", "_policy", "_len", "_length",
    "_field", "_label", "_type", "_name", "_format",
)

# Common weak/placeholder values
WEAK_VALUES = {
    "password", "password123", "123456", "admin", "test", "secret",
    "changeme", "default", "root", "qwerty", "letmein", "abc123",
    "password1", "12345678", "welcome", "monkey", "dragon",
}

_NON_SECRET_PHRASES = ("should be", "must be", "please enter", "characters")
_URL_VAR_SUFFIXES = ("_url", "_uri", "_endpoint")


def _make_finding(endpoint: str, file_path: str, line: int, code: str, var_name: str, value: str) -> Finding:
    is_weak = value.lower() in WEAK_VALUES
    severity = Severity.HIGH if is_weak else Severity.MEDIUM
    preview = f"{value[:20]}..." if len(value) > 20 else value
    env_name = var_name.rsplit(".", 1)[-1].upper()
    return Finding(
        vuln_type=VulnerabilityType.HARDCODED_SECRET,
        severity=severity,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"Variable '{var_name}' appears to contain a hardcoded secret "
            f"(value: '{preview}'). Hardcoded credentials can be "
            f"extracted from source code, version control history, or "
            f"compiled binaries. If this is a real credential, it should "
            f"be moved to environment variables or a secrets manager."
        ),
        fix_recommendation="Use environment variables instead of hardcoded secrets.",
        fix_before=f'{var_name} = "{value}"',
        fix_after=f'import os\n{var_name} = os.environ.get("{env_name}")',
        reference="https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
        source="SAST",
        cwe="CWE-798",
    )


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
) -> None:
    """Run hardcoded secrets detection against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_SECRETS):
        return

    for tag, node, _end_idx, _extra in parsed.events:
        if tag == _TAG_ASSIGN:
            targets = node.targets
            val = node.value
        elif tag == _TAG_ANNASSIGN:
            targets = (node.target,)
            val = node.value
        else:
            continue

        if type(val) is ast.Constant and isinstance(val.value, str):
            value = val.value
            if len(value) < 3:
                continue
            val_lower = value.lower()
            if len(value.split()) >= 4 or any(p in val_lower for p in _NON_SECRET_PHRASES):
                continue

            for target in targets:
                var_name = extract_var_name(target)
                if not var_name or not SECRET_VAR_PATTERNS.search(var_name):
                    continue
                var_lower = var_name.lower()
                if var_lower.endswith(NON_SECRET_VAR_SUFFIXES):
                    continue
                if (
                    var_lower.endswith(_URL_VAR_SUFFIXES)
                    and "database" not in var_lower
                    and "connection" not in var_lower
                    and "@" not in value
                ):
                    continue
                findings.append(_make_finding(
                    endpoint,
                    file_path,
                    node.lineno,
                    parsed.get_line_text(node.lineno),
                    var_name,
                    value,
                ))


class SecretsAnalyzer(BaseAnalyzer):
    """Detects hardcoded secrets, passwords, and API keys in source code.

    Looks for:
    - Variables with secret-like names assigned string literals
    - Common weak/placeholder passwords
    """

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag(self, line: int, code: str, var_name: str, value: str) -> None:
        self.findings.append(_make_finding(self.endpoint, self.file_path, line, code, var_name, value))
