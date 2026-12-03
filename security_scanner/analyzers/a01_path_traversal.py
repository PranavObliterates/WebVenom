"""Path Traversal detection via AST analysis — finds unsafe file opening and path usage."""
import ast
from typing import List, Set
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_PATH,
    _TAG_ASSIGN,
    _TAG_CALL,
    extract_call_arg,
    extract_var_name,
    is_node_tainted,
)
from ..models.finding import Finding, Severity, VulnerabilityType

FILE_ACCESS_FUNCS = {"open", "send_file", "send_from_directory"}
FILE_ACCESS_MODULES = {"os", "io", "flask", "django", "pathlib", "tarfile", "zipfile", "shutil"}
FILE_ACCESS_ATTRS = {
    ("os", "remove"), ("os", "unlink"), ("shutil", "rmtree"),
    ("os", "open"), ("io", "open"),
    ("flask", "send_file"), ("flask", "send_from_directory"),
}
_PATH_KW_ARGS = frozenset(("file", "filename", "filepath", "path", "path_or_file"))


def _make_finding(endpoint: str, file_path: str, line: int, code: str, func_name: str, variable: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.PATH_TRAVERSAL,
        severity=Severity.HIGH,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"File operation '{func_name}' appears to use user input '{variable}' "
            f"directly in a file path without sanitization. An attacker could supply "
            f"relative paths like `../../etc/passwd` to view, overwrite, or delete "
            f"sensitive files outside the designated directory."
        ),
        fix_recommendation=(
            "Sanitize filenames using `werkzeug.utils.secure_filename()` or verify that "
            "the canonical resolved path is strictly within the allowed base directory."
        ),
        fix_before=f'{func_name}(f"uploads/{{{variable}}}")',
        fix_after=(
            f"from werkzeug.utils import secure_filename\n"
            f"safe_name = secure_filename({variable})\n"
            f"{func_name}(os.path.join(SAFE_DIR, safe_name))"
        ),
        reference="https://owasp.org/www-community/attacks/Path_Traversal",
        source="SAST",
    )


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
) -> None:
    """Run Path Traversal analysis against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_PATH):
        return

    tainted_paths: Set[str] = set()
    can_taint = parsed.can_have_taint
    for tag, node, _end_idx in parsed.events:
        if tag == _TAG_ASSIGN:
            if not can_taint and not tainted_paths:
                continue
            val = node.value
            if type(val) is ast.Call and "secure_filename" in extract_var_name(val.func):
                continue
            if is_node_tainted(parsed, val, tainted_paths):
                for target in node.targets:
                    var_name = extract_var_name(target)
                    if var_name:
                        tainted_paths.add(var_name)
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            func_name = ""
            is_target = False

            if ft is ast.Name and fn.id in FILE_ACCESS_FUNCS:
                func_name = fn.id
                is_target = True
            elif ft is ast.Attribute and type(fn.value) is ast.Name:
                mod = fn.value.id
                attr = fn.attr
                if (mod, attr) in FILE_ACCESS_ATTRS or (mod in FILE_ACCESS_MODULES and attr in FILE_ACCESS_FUNCS):
                    func_name = f"{mod}.{attr}"
                    is_target = True

            if is_target:
                path_arg = extract_call_arg(node, _PATH_KW_ARGS)
                if path_arg is not None:
                    if type(path_arg) is ast.Call and "secure_filename" in extract_var_name(path_arg.func):
                        continue
                    if is_node_tainted(parsed, path_arg, tainted_paths):
                        var_name = extract_var_name(path_arg) or "input"
                        findings.append(_make_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), func_name, var_name
                        ))


class PathTraversalAnalyzer(BaseAnalyzer):
    """Detects path traversal risks where user input is used in file operations."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings

    def _flag(self, line: int, code: str, func_name: str, variable: str) -> None:
        self.findings.append(_make_finding(self.endpoint, self.file_path, line, code, func_name, variable))
