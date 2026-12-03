"""Server-Side Template Injection (SSTI) detection via AST analysis."""
import ast
from typing import List, Set
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_SSTI,
    _TAG_ASSIGN,
    _TAG_CALL,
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

    static_vars: Set[str] = set()
    dynamic_vars: Set[str] = set()
    string_template_imported = False

    for tag, node, _end_idx in parsed.events:
        if tag == _TAG_IMPORTFROM:
            if node.module == "string":
                for alias in node.names:
                    if alias.name == "Template":
                        string_template_imported = True
        elif tag == _TAG_ASSIGN:
            is_constant = type(node.value) is ast.Constant and isinstance(node.value.value, str)
            for target in node.targets:
                var_name = extract_var_name(target)
                if var_name:
                    if is_constant:
                        static_vars.add(var_name)
                    else:
                        dynamic_vars.add(var_name)
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            if ft is ast.Attribute and type(fn.value) is ast.Name and fn.value.id == "string":
                # string.Template is safe standard library formatting, not SSTI
                continue

            if ft is ast.Name:
                func_name = fn.id
            elif ft is ast.Attribute:
                func_name = fn.attr
            else:
                continue

            if string_template_imported and func_name == "Template":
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
                            severity=Severity.CRITICAL,
                            endpoint=endpoint,
                            file=file_path,
                            line=node.lineno,
                            code_snippet=parsed.get_line_text(node.lineno),
                            explanation=(
                                "Variable appears to come from user input and is interpolated directly "
                                "into a template string, enabling Server-Side Template Injection."
                            ),
                            fix_recommendation=(
                                "Use render_template() with a static template file instead of rendering "
                                "strings dynamically. If you must use strings, ensure input is strictly "
                                "validated or sandboxed."
                            ),
                            fix_before="render_template_string(f'Hello {user_input}')",
                            fix_after="render_template('hello.html', name=user_input)",
                            reference="https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html",
                        ))


class SSTIAnalyzer(BaseAnalyzer):
    """Detects Server-Side Template Injection (SSTI)."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings
