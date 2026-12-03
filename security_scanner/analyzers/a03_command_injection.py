"""Command Injection detection via AST analysis — finds os.system, subprocess calls with untrusted input."""
import ast
from typing import Dict, List, Optional, Set
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_CMDI,
    _TAG_ASSIGN,
    _TAG_CALL,
    extract_call_arg,
    extract_var_name,
    is_node_tainted,
    track_tainted_assign,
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
        fix_after=f'import subprocess, shlex\nsubprocess.run(["cmd", {variable or "input"}], shell=False, check=True)',
        reference="https://owasp.org/www-community/attacks/Command_Injection",
        source="SAST",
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

    tainted_cmds: Set[str] = set()
    for i, (tag, node, _end_idx) in enumerate(parsed.events):
        if tag == _TAG_ASSIGN:
            track_tainted_assign(parsed, i, node, tainted_cmds, assign_taint)
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            call_pair = None
            if ft is ast.Attribute and type(fn.value) is ast.Name:
                pair = (fn.value.id, fn.attr)
                if pair in DANGEROUS_CALLS:
                    call_pair = pair
            if call_pair is not None or (ft is ast.Name and fn.id in _BARE_CMDI_FUNCS):
                func_name = f"{call_pair[0]}.{call_pair[1]}" if call_pair else getattr(fn, "id", "command")
                cmd_arg = extract_call_arg(node, _CMDI_KW_ARGS)
                if cmd_arg is not None:
                    is_list_arg = isinstance(cmd_arg, (ast.List, ast.Tuple))
                    shell_true = any(
                        kw.arg == "shell" and type(kw.value) is ast.Constant and bool(kw.value.value)
                        for kw in node.keywords
                    )
                    if not (is_list_arg and not shell_true and call_pair is not None and call_pair[0] == "subprocess"):
                        if is_node_tainted(parsed, cmd_arg, tainted_cmds):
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
