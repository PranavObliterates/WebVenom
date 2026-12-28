"""SQL Injection detection via AST analysis."""
import ast
import re
from typing import Dict, List, Optional, Set
from .base import (
    BaseAnalyzer,
    TaintTracker,
    _ParsedSource,
    _SINK_SQLI,
    _TAG_ASSIGN,
    _TAG_ANNASSIGN,
    _TAG_AUGASSIGN,
    _TAG_BINOP,
    _TAG_CALL,
    _TAG_JOINEDSTR,
    extract_const_str,
    extract_var_name,
    find_tainted_binop_child,
    reconstruct_binop_string,
)
from ..models.finding import Finding, Severity, VulnerabilityType

SQL_KEYWORDS_PATTERN = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE|EXEC)\b",
    re.IGNORECASE,
)


def _make_finding(endpoint: str, file_path: str, line: int, code: str, variable: str, *, execution: bool = False) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.SQL_INJECTION,
        severity=Severity.CRITICAL if execution else Severity.MEDIUM,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"Untrusted data from '{variable}' appears to reach a SQL execution argument."
            if execution else
            f"SQL-like string construction incorporates potentially untrusted data from '{variable}'. "
            "No database execution is established at this location; review its consumers."
        ),
        fix_recommendation="Use parameterized queries instead of string interpolation.",
        fix_before=f'cursor.execute(f"SELECT ... WHERE col = {{{variable}}}")',
        fix_after=f'cursor.execute("SELECT ... WHERE col = %s", ({variable},))',
        reference="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        source="SAST",
        confidence="HIGH" if execution else "MEDIUM",
        rule_id="WV-SQL-EXECUTION" if execution else "WV-SQL-CONSTRUCTION",
        cwe="CWE-89",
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

    tracker = TaintTracker(parsed, assign_taint)
    sql_vars: Set[str] = set()
    events = parsed.events
    n = len(events)
    i = 0
    while i < n:
        tag, node, end_idx, extra = events[i]
        if tag == _TAG_ASSIGN or tag == _TAG_ANNASSIGN:
            val = node.value
            const_val = extract_const_str(val, " ")
            targets = node.targets if tag == _TAG_ASSIGN else (node.target,)
            for t in targets:
                vname = extract_var_name(t)
                if vname:
                    if const_val is not None and SQL_KEYWORDS_PATTERN.search(const_val):
                        sql_vars.add(vname)
                    elif const_val is not None:
                        sql_vars.discard(vname)
            tracker.handle_event(i, tag, node, extra)
        elif tag == _TAG_AUGASSIGN:
            if type(node.op) is ast.Add:
                target_name = extract_var_name(node.target)
                if target_name in sql_vars and tracker.is_tainted(node.value) and type(node.value) is not ast.BinOp:
                    var_name = extract_var_name(node.value) or "input"
                    findings.append(_make_finding(
                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                    ))
            tracker.handle_event(i, tag, node, extra)
        elif tracker.handle_event(i, tag, node, extra):
            pass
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
                        if tracker.is_tainted(value.value) or (
                            var_name and tracker.is_name_tainted(var_name)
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
                    active_args = tracker.active_func_args
                    tainted_node = find_tainted_binop_child(
                        parsed, node, tracker.tainted_vars, tracker.safe_vars, active_args, tracker.safe_calls
                    )
                    if tainted_node is not None:
                        var_name = extract_var_name(tainted_node) or "input"
                        findings.append(_make_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                        ))
                        i = end_idx
                        continue
                    flagged = False
                    for var in _extract_binop_variables(node):
                        if tracker.is_name_tainted(var):
                            findings.append(_make_finding(
                                endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var
                            ))
                            flagged = True
                            break
                    if flagged:
                        i = end_idx
                        continue
            elif op_t is ast.Mod:
                left_str = extract_const_str(node.left, " ")
                if left_str is not None and SQL_KEYWORDS_PATTERN.search(left_str) and tracker.is_tainted(node.right):
                    var_name = extract_var_name(node.right) or "input"
                    findings.append(_make_finding(
                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), var_name
                    ))
                    i = end_idx
                    continue
        elif tag == _TAG_CALL:
            fn = node.func
            if isinstance(fn, ast.Attribute) and fn.attr in ("execute", "executemany", "executescript", "raw"):
                receiver = extract_var_name(fn.value).rsplit(".", 1)[-1].lower()
                sql_arg = node.args[0] if node.args else next(
                    (kw.value for kw in node.keywords if kw.arg in ("sql", "query", "statement", "operation")), None
                )
                if sql_arg is not None and receiver in {"cursor", "cur", "conn", "connection", "db", "session", "engine", "objects"}:
                    if tracker.is_tainted(sql_arg):
                        findings.append(_make_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno),
                            extract_var_name(sql_arg) or "input", execution=True,
                        ))
                        i = end_idx
                        continue
            if type(fn) is ast.Attribute and fn.attr == "format":
                fmt_str = extract_const_str(fn.value, " ")
                if fmt_str is not None and SQL_KEYWORDS_PATTERN.search(fmt_str):
                    flagged = False
                    for arg in node.args:
                        if tracker.is_tainted(arg):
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
                        if tracker.is_tainted(kw.value):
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
