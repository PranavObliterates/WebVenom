"""Server-Side Template Injection (SSTI) detection via AST analysis."""
import ast
from typing import List, Set, Tuple
from .base import (
    BaseAnalyzer,
    TaintTracker,
    _ParsedSource,
    _SINK_SSTI,
    _TAG_ANNASSIGN,
    _TAG_ASSIGN,
    _TAG_CALL,
    _TAG_FUNC_ENTER,
    _TAG_FUNC_EXIT,
    _TAG_IMPORTFROM,
    extract_call_arg,
    extract_var_name,
)
from ..models.finding import Finding, VulnerabilityType, Severity

_SSTI_FUNCS = frozenset(("render_template_string", "Template"))
_SSTI_KW_ARGS = frozenset(("source", "template_string", "template"))
_DYNAMIC_EXPR_TYPES = (ast.JoinedStr, ast.BinOp, ast.Call, ast.Subscript)


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
) -> None:
    """Run SSTI detection against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_SSTI):
        return

    tracker = TaintTracker(parsed)
    static_vars: Set[str] = set()
    dynamic_vars: Set[str] = set()
    safe_template_names: Set[str] = set()
    scope_stack: List[Tuple[Set[str], Set[str]]] = []

    for index, (tag, node, _end_idx, extra) in enumerate(parsed.events):
        tracker.handle_event(index, tag, node, extra)
        if tag == _TAG_FUNC_ENTER:
            scope_stack.append((set(static_vars), set(dynamic_vars)))
            if extra:
                dynamic_vars.update(extra)  # type: ignore[arg-type]
                static_vars.difference_update(extra)  # type: ignore[arg-type]
        elif tag == _TAG_FUNC_EXIT:
            if scope_stack:
                static_vars, dynamic_vars = scope_stack.pop()
        elif tag == _TAG_IMPORTFROM:
            if node.module == "string":
                for alias in node.names:
                    if alias.name == "Template":
                        safe_template_names.add(alias.asname or alias.name)
        elif tag == _TAG_ASSIGN or tag == _TAG_ANNASSIGN:
            val = node.value
            is_constant = type(val) is ast.Constant and isinstance(val.value, str)
            in_branch = bool(extra)
            targets = node.targets if tag == _TAG_ASSIGN else (node.target,)
            for target in targets:
                var_name = extract_var_name(target)
                if not var_name:
                    continue
                if is_constant:
                    static_vars.add(var_name)
                    if not in_branch:
                        dynamic_vars.discard(var_name)
                else:
                    dynamic_vars.add(var_name)
                    static_vars.discard(var_name)
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            if ft is ast.Attribute and type(fn.value) is ast.Name and fn.value.id == "string":
                # string.Template is safe standard library formatting, not SSTI
                continue

            if ft is ast.Name:
                if fn.id in safe_template_names:
                    continue
                func_name = fn.id
            elif ft is ast.Attribute:
                func_name = fn.attr
            else:
                continue

            if func_name in _SSTI_FUNCS:
                arg = extract_call_arg(node, _SSTI_KW_ARGS)
                if arg is not None:
                    is_dynamic = False
                    if isinstance(arg, _DYNAMIC_EXPR_TYPES):
                        is_dynamic = True
                    elif type(arg) is ast.Name:
                        var_name = arg.id
                        is_dynamic = not (var_name in static_vars and var_name not in dynamic_vars)

                    if is_dynamic:
                        findings.append(Finding(
                            vuln_type=VulnerabilityType.SSTI,
                            severity=Severity.CRITICAL if tracker.is_tainted(arg) else Severity.MEDIUM,
                            endpoint=endpoint,
                            file=file_path,
                            line=node.lineno,
                            code_snippet=parsed.get_line_text(node.lineno),
                            explanation=(
                                "Dynamic template source requires review. Attacker-controlled template syntax "
                                "can enable server-side template injection; verify the source and rendering context."
                            ),
                            fix_recommendation=(
                                "Use render_template() with a static template file instead of rendering "
                                "strings dynamically. If you must use strings, ensure input is strictly "
                                "validated or sandboxed."
                            ),
                            fix_before="render_template_string(f'Hello {user_input}')",
                            fix_after="render_template('hello.html', name=user_input)",
                            reference="https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html",
                            source="SAST",
                            confidence="HIGH" if tracker.is_tainted(arg) else "LOW",
                            cwe="CWE-1336",
                        ))


class SSTIAnalyzer(BaseAnalyzer):
    """Detects Server-Side Template Injection (SSTI)."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings
