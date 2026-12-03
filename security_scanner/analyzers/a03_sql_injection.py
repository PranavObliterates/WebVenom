"""SQL Injection detection via AST analysis."""
import ast
import re
from typing import Dict, List, Optional, Set
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_SQLI,
    _TAG_ASSIGN,
    _TAG_BINOP,
    _TAG_CALL,
    _TAG_JOINEDSTR,
    extract_var_name,
    find_tainted_binop_child,
    is_node_tainted,
    is_user_input_name,
    reconstruct_binop_string,
    track_tainted_assign,
)
from ..models.finding import Finding, Severity, VulnerabilityType

SQL_KEYWORDS_PATTERN = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE|EXEC)\b",
    re.IGNORECASE,
)


def _make_finding(endpoint: str, file_path: str, line: int, code: str, variable: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.SQL_INJECTION,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"Variable '{variable}' appears to come from user input and is "
            f"interpolated directly into a SQL query string. An attacker can "
            f"send input like `' OR '1'='1` to manipulate the query, "
            f"potentially accessing or deleting all data."
        ),
        fix_recommendation="Use parameterized queries instead of string interpolation.",
        fix_before=f'cursor.execute(f"SELECT ... WHERE col = {{{variable}}}")',
        fix_after=f'cursor.execute("SELECT ... WHERE col = %s", ({variable},))',
        reference="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        source="SAST",
    )


def _extract_binop_variables(node: ast.BinOp) -> List[str]:
    variables: List[str] = []
    for child in (node.left, node.right):
        ct = type(child)
        if ct is ast.Name:
            variables.append(child.id)
        elif ct is ast.BinOp:
            variables.extend(_extract_binop_variables(child))
    return variables


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
    assign_taint: Optional[Dict[int, bool]] = None,
) -> None:
    """Run SQL Injection analysis against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_SQLI):
        return

    tainted_vars: Set[str] = set()
    events = parsed.events
    n = len(events)
    i = 0
    while i < n:
        tag, node, end_idx = events[i]
        if tag == _TAG_ASSIGN:
            track_tainted_assign(parsed, i, node, tainted_vars, assign_taint)
        elif tag == _TAG_JOINEDSTR:
            const_parts: List[str] = []
            for value in node.values:
                if type(value) is ast.Constant and isinstance(value.value, str):
                    const_parts.append(value.value)
            if const_parts and SQL_KEYWORDS_PATTERN.search(
                const_parts[0] if len(const_parts) == 1 else "".join(const_parts)
            ):
                has_taint = False
                culprit_var = ""
                for value in node.values:
                    if type(value) is ast.FormattedValue:
                        var_name = extract_var_name(value.value)
                        if is_node_tainted(parsed, value.value, tainted_vars) or (
                            var_name and is_user_input_name(parsed, var_name)
                        ):
                            has_taint = True
                            culprit_var = var_name or culprit_var
                if has_taint:
                    findings.append(_make_finding(
                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), culprit_var or "input"
                    ))
        elif tag == _TAG_BINOP:
            op_t = type(node.op)
            if op_t is ast.Add:
                full_string = reconstruct_binop_string(node, " ")
                if SQL_KEYWORDS_PATTERN.search(full_string):
                    tainted_node = find_tainted_binop_child(parsed, node, tainted_vars)
                    if tainted_node is not None:
                        var_name = extract_var_name(tainted_node) or "input"
                        findings.append(_make_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                        ))
                        i = end_idx
                        continue
                    flagged = False
                    for var in _extract_binop_variables(node):
                        if is_user_input_name(parsed, var):
                            findings.append(_make_finding(
                                endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var
                            ))
                            flagged = True
                            break
                    if flagged:
                        i = end_idx
                        continue
            elif op_t is ast.Mod:
                if type(node.left) is ast.Constant and isinstance(node.left.value, str):
                    if SQL_KEYWORDS_PATTERN.search(node.left.value) and is_node_tainted(
                        parsed, node.right, tainted_vars
                    ):
                        var_name = extract_var_name(node.right) or "input"
                        findings.append(_make_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                        ))
                        i = end_idx
                        continue
        elif tag == _TAG_CALL:
            fn = node.func
            if type(fn) is ast.Attribute and fn.attr == "format":
                if type(fn.value) is ast.Constant and isinstance(fn.value.value, str):
                    if SQL_KEYWORDS_PATTERN.search(fn.value.value):
                        flagged = False
                        for arg in node.args:
                            if is_node_tainted(parsed, arg, tainted_vars):
                                var_name = extract_var_name(arg) or "input"
                                findings.append(_make_finding(
                                    endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                                ))
                                flagged = True
                                break
                        if flagged:
                            i = end_idx
                            continue
                        for kw in node.keywords:
                            if is_node_tainted(parsed, kw.value, tainted_vars):
                                var_name = kw.arg or "input"
                                findings.append(_make_finding(
                                    endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                                ))
                                flagged = True
                                break
                        if flagged:
                            i = end_idx
                            continue
        i += 1


class SQLInjectionAnalyzer(BaseAnalyzer):
    """Detects SQL injection risks in view function source code.

    Looks for:
    - f-strings containing SQL keywords with user-input variables
    - String concatenation with SQL keywords and user-input variables
    - .format() calls on strings containing SQL keywords
    """

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag(self, line: int, code: str, variable: str) -> None:
        self.findings.append(_make_finding(self.endpoint, self.file_path, line, code, variable))
