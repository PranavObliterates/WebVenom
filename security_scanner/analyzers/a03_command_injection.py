"""Command Injection detection via AST analysis — finds os.system, subprocess calls with untrusted input."""
import ast
from typing import Dict, List, Optional
from .base import (
    BaseAnalyzer,
    TaintTracker,
    _ParsedSource,
    _SINK_CMDI,
    _TAG_CALL,
    _TAG_IMPORT,
    _TAG_IMPORTFROM,
    extract_call_arg,
    extract_var_name,
)
from ..models.finding import Finding, Severity, VulnerabilityType

DANGEROUS_CALLS = {
    ("os", "system"),
    ("os", "popen"),
    ("subprocess", "run"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "check_output"),
    ("subprocess", "check_call"),
}
_OS_METHODS = frozenset(("system", "popen"))
_SUBPROCESS_METHODS = frozenset(("run", "Popen", "call", "check_output", "check_call"))
_BARE_CMDI_FUNCS = frozenset(("system", "popen", "eval", "exec"))
_CMDI_KW_ARGS = frozenset(("args", "command", "cmd"))


def _make_finding(endpoint: str, file_path: str, line: int, code: str, func_name: str, variable: str = "") -> Finding:
    detail = f" with variable '{variable}'" if variable else ""
    return Finding(
        vuln_type=VulnerabilityType.COMMAND_INJECTION,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"Call to '{func_name}' appears to execute shell commands{detail} "
            f"derived from untrusted user input without sanitization. An attacker "
            f"can use shell metacharacters (e.g., ';', '|', '&') to execute arbitrary "
            f"system commands on the host operating system."
        ),
        fix_recommendation=(
            "Avoid passing user input to shell commands. If execution is necessary, "
            "pass argument lists with shell=False and validate input against a strict whitelist."
        ),
        fix_before=f'{func_name}(f"cmd {{{variable or "input"}}}")',
        fix_after=f'import subprocess\nsubprocess.run(["cmd", {variable or "input"}], shell=False, check=True)',
        reference="https://owasp.org/www-community/attacks/Command_Injection",
        source="SAST",
        cwe="CWE-78",
    )


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
    assign_taint: Optional[Dict[int, bool]] = None,
) -> None:
    """Run Command Injection analysis against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_CMDI):
        return

    tracker = TaintTracker(parsed, assign_taint)
    os_modules = {"os"}
    subprocess_modules = {"subprocess"}
    imported_os_funcs = set()
    imported_subproc_funcs = {}

    for i, (tag, node, _end_idx, extra) in enumerate(parsed.events):
        if tracker.handle_event(i, tag, node, extra):
            continue
        if tag == _TAG_IMPORT:
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "os":
                    os_modules.add(bound)
                elif alias.name == "subprocess":
                    subprocess_modules.add(bound)
        elif tag == _TAG_IMPORTFROM:
            if node.module == "os":
                for alias in node.names:
                    if alias.name in _OS_METHODS:
                        imported_os_funcs.add(alias.asname or alias.name)
            elif node.module == "subprocess":
                for alias in node.names:
                    if alias.name in _SUBPROCESS_METHODS:
                        imported_subproc_funcs[alias.asname or alias.name] = alias.name
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            func_name = ""
            is_subprocess = False
            is_target = False

            if ft is ast.Attribute and type(fn.value) is ast.Name:
                mod, attr = fn.value.id, fn.attr
                if (mod, attr) in DANGEROUS_CALLS:
                    func_name = f"{mod}.{attr}"
                    is_subprocess = mod == "subprocess"
                    is_target = True
                elif mod in os_modules and attr in _OS_METHODS:
                    func_name = f"{mod}.{attr}"
                    is_target = True
                elif mod in subprocess_modules and attr in _SUBPROCESS_METHODS:
                    func_name = f"{mod}.{attr}"
                    is_subprocess = True
                    is_target = True
            elif ft is ast.Name:
                if fn.id in imported_subproc_funcs:
                    func_name = f"subprocess.{imported_subproc_funcs[fn.id]}"
                    is_subprocess = True
                    is_target = True
                elif fn.id in _BARE_CMDI_FUNCS or fn.id in imported_os_funcs:
                    func_name = fn.id
                    is_target = True

            if is_target:
                cmd_arg = extract_call_arg(node, _CMDI_KW_ARGS)
                if cmd_arg is not None:
                    is_list_arg = isinstance(cmd_arg, (ast.List, ast.Tuple))
                    shell_may_run = any(
                        kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False)
                        for kw in node.keywords
                    )
                    checked_arg = cmd_arg
                    if is_list_arg and not shell_may_run and is_subprocess:
                        checked_arg = cmd_arg.elts[0] if cmd_arg.elts else None
                    if checked_arg is not None:
                        if tracker.is_tainted(checked_arg):
                            var_name = extract_var_name(cmd_arg) or "input"
                            findings.append(_make_finding(
                                endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), func_name, var_name
                            ))


class CommandInjectionAnalyzer(BaseAnalyzer):
    """Detects OS command injection vulnerabilities in view functions."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag(self, line: int, code: str, func_name: str, variable: str = "") -> None:
        self.findings.append(_make_finding(self.endpoint, self.file_path, line, code, func_name, variable))
