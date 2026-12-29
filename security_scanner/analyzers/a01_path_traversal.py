"""Path Traversal detection via AST analysis — finds unsafe file opening and path usage."""
import ast
from typing import Dict, List, Optional
from .base import (
    BaseAnalyzer,
    TaintTracker,
    _ParsedSource,
    _SINK_PATH,
    _TAG_CALL,
    extract_call_arg,
    extract_var_name,
)
from ..models.finding import Finding, Severity, VulnerabilityType

FILE_ACCESS_FUNCS = {"open", "send_file", "send_from_directory"}
FILE_ACCESS_MODULES = {"os", "io", "flask", "django", "pathlib", "tarfile", "zipfile", "shutil"}
FILE_ACCESS_ATTRS = {
    ("os", "remove"), ("os", "unlink"), ("shutil", "rmtree"),
    ("os", "open"), ("io", "open"),
    ("flask", "send_file"), ("flask", "send_from_directory"),
}
_PATH_KW_ARGS = frozenset(("file", "filename", "filepath", "path", "path_or_file", "filename_or_fp"))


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
        cwe="CWE-22",
    )



def _guarded_path_candidates(parsed):
    """Recognize two explicit, insufficient guards; never evaluate the source."""
    candidates = {}

    def imported(node, *names):
        name = extract_var_name(node)
        return (name.partition(".")[0] in parsed.sanitizer_aliases
                and parsed.sanitizer_allowed(name, frozenset(names)))

    def literal(node):
        return node.value if isinstance(node, ast.Constant) else None

    def same_name(node, name):
        return isinstance(node, ast.Name) and node.id == name

    for scope in ast.walk(parsed.tree):
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for before, guard in zip(scope.body, scope.body[1:]):
            if (not isinstance(before, ast.Assign) or len(before.targets) != 1
                    or not isinstance(before.targets[0], ast.Name)
                    or not isinstance(before.value, ast.Call)):
                continue
            name = before.targets[0].id
            source = before.value
            if (not imported(source.func, "flask.request.args.get")
                    or len(source.args) != 1 or source.keywords
                    or not isinstance(literal(source.args[0]), str)):
                continue
            if not isinstance(guard, ast.If) or guard.orelse or len(guard.body) != 1:
                continue
            test = guard.test
            # Rejecting absolute inputs does not reject parent-directory components.
            relative = (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
                        and isinstance(test.operand, ast.Call)
                        and imported(test.operand.func, "os.path.isabs", "posixpath.isabs")
                        and len(test.operand.args) == 1 and not test.operand.keywords
                        and same_name(test.operand.args[0], name))
            # Rejecting parent-directory components does not reject absolute inputs.
            absolute = (isinstance(test, ast.Compare) and len(test.ops) == 1
                        and isinstance(test.ops[0], ast.NotIn) and len(test.comparators) == 1
                        and literal(test.left) == ".." and same_name(test.comparators[0], name))
            if not (relative or absolute):
                continue
            statement = guard.body[0]
            if not isinstance(statement, (ast.Expr, ast.Assign, ast.Return)):
                continue
            call = statement.value
            if not isinstance(call, ast.Call) or not 1 <= len(call.args) <= 2 or call.keywords:
                continue
            target = extract_var_name(call.func)
            if not (imported(call.func, "builtins.open", "io.open")
                    or (target == "open" and "open" not in parsed.sanitizer_aliases
                        and parsed.sanitizer_allowed("open", frozenset({"open"})))):
                continue
            if len(call.args) == 2 and literal(call.args[1]) not in ("r", "rb", "rt"):
                continue
            join = call.args[0]
            if (not isinstance(join, ast.Call)
                    or not imported(join.func, "os.path.join", "posixpath.join")
                    or len(join.args) != 2 or join.keywords
                    or not same_name(join.args[1], name)):
                continue
            base = literal(join.args[0])
            if (not isinstance(base, str) or not base.startswith("/")
                    or base.startswith("//") or base.rstrip("/") == ""
                    or ".." in base.split("/") or "\\" in base or "\x00" in base):
                continue
            candidates[call] = (
                ("CWE-23", "WV-A01-RELATIVE-001", "relative-path-weak-guard",
                 "An absolute-path-only rejection precedes a file read using a request-derived relative path; it does not establish containment against parent-directory components.")
                if relative else
                ("CWE-36", "WV-A01-ABSOLUTE-001", "absolute-path-weak-guard",
                 "A parent-component substring rejection precedes a file read using a request-derived path; it does not establish containment against absolute paths.")
            )
    return candidates


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
    assign_taint: Optional[Dict[int, bool]] = None,
) -> None:
    """Run Path Traversal analysis against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_PATH):
        return

    specific = _guarded_path_candidates(parsed)
    tracker = TaintTracker(parsed, assign_taint, safe_calls=frozenset(('int', 'float', 'secure_filename', 'werkzeug.utils.secure_filename')))
    for i, (tag, node, _end_idx, extra) in enumerate(parsed.events):
        if tracker.handle_event(i, tag, node, extra):
            continue
        if tag == _TAG_CALL:
            if node in specific:
                cwe, rule, subtype, explanation = specific[node]
                findings.append(Finding(
                    VulnerabilityType.PATH_TRAVERSAL, Severity.HIGH, endpoint, file_path,
                    node.lineno, rule, explanation + " Runtime reachability and filesystem containment are unverified.",
                    "Reject disallowed path forms and verify the resolved path is within the intended directory.",
                    confidence="MEDIUM", status="potential", rule_id=rule, cwe=cwe, subtype=subtype,
                ))
                continue  # One specific finding, not an additional parent CWE-22 finding.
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
                    if tracker.is_tainted(path_arg):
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
