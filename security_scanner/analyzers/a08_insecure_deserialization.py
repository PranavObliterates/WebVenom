"""Insecure Deserialization detection via pickle or yaml."""
import ast
from typing import List, Set
from .base import (
    BaseAnalyzer,
    _ParsedSource,
    _SINK_DESER,
    _TAG_CALL,
    _TAG_IMPORT,
    _TAG_IMPORTFROM,
    extract_var_name,
)
from ..models.finding import Finding, VulnerabilityType, Severity

_PICKLE_MOD_DEFAULTS = ("pickle", "_pickle", "cPickle")
_PICKLE_FUNCS_SET = frozenset(("loads", "load"))
_SAFE_YAML_LOADERS = ("SafeLoader", "CSafeLoader", "BaseLoader")


def analyze_parsed(
    parsed: _ParsedSource,
    endpoint: str,
    file_path: str,
    findings: List[Finding],
) -> None:
    """Run Insecure Deserialization checks against pre-extracted AST events."""
    if not (parsed.sink_mask & _SINK_DESER):
        return

    pickle_modules: Set[str] = set(_PICKLE_MOD_DEFAULTS)
    pickle_funcs: Set[str] = set()

    for tag, node, _end_idx in parsed.events:
        if tag == _TAG_IMPORT:
            for alias in node.names:
                if alias.name in _PICKLE_MOD_DEFAULTS:
                    pickle_modules.add(alias.asname or alias.name)
        elif tag == _TAG_IMPORTFROM:
            if node.module in _PICKLE_MOD_DEFAULTS:
                for alias in node.names:
                    if alias.name in _PICKLE_FUNCS_SET:
                        pickle_funcs.add(alias.asname or alias.name)
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            if ft is ast.Attribute:
                func_name = fn.attr
                if type(fn.value) is ast.Name:
                    module_name = fn.value.id
                    if module_name in pickle_modules and func_name in _PICKLE_FUNCS_SET:
                        findings.append(Finding(
                            vuln_type=VulnerabilityType.INSECURE_DESERIALIZATION,
                            severity=Severity.CRITICAL,
                            endpoint=endpoint,
                            file=file_path,
                            line=node.lineno,
                            code_snippet=parsed.get_line_text(node.lineno),
                            explanation=(
                                f"Usage of {module_name}.{func_name}() detected. This function is inherently "
                                f"unsafe and can execute arbitrary code during deserialization."
                            ),
                            fix_recommendation="Use safer serialization formats like JSON (json.loads()) instead of pickle for untrusted data.",
                            fix_before=f"{module_name}.{func_name}(user_data)",
                            fix_after="json.loads(user_data)",
                            reference="https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
                        ))
                    elif module_name == "yaml" and func_name in ("load", "unsafe_load"):
                        is_safe_loader = False
                        for kw in node.keywords:
                            if kw.arg in ("Loader", "loader"):
                                kw_name = extract_var_name(kw.value)
                                if any(s in kw_name for s in _SAFE_YAML_LOADERS):
                                    is_safe_loader = True
                                    break
                        if not is_safe_loader:
                            findings.append(Finding(
                                vuln_type=VulnerabilityType.INSECURE_DESERIALIZATION,
                                severity=Severity.CRITICAL,
                                endpoint=endpoint,
                                file=file_path,
                                line=node.lineno,
                                code_snippet=parsed.get_line_text(node.lineno),
                                explanation="Usage of yaml.load() without SafeLoader detected. This function is unsafe and can execute arbitrary code during deserialization.",
                                fix_recommendation="Use yaml.safe_load() instead.",
                                fix_before="yaml.load(user_data, Loader=yaml.Loader)",
                                fix_after="yaml.safe_load(user_data)",
                                reference="https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
                            ))
            elif ft is ast.Name and (fn.id in pickle_funcs or fn.id in ("pickle_loads", "pickle_load")):
                findings.append(Finding(
                    vuln_type=VulnerabilityType.INSECURE_DESERIALIZATION,
                    severity=Severity.CRITICAL,
                    endpoint=endpoint,
                    file=file_path,
                    line=node.lineno,
                    code_snippet=parsed.get_line_text(node.lineno),
                    explanation="Usage of pickle deserialization detected.",
                    fix_recommendation="Use safer serialization formats like JSON (json.loads()).",
                    fix_before="pickle.loads(user_data)",
                    fix_after="json.loads(user_data)",
                    reference="https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
                ))


class DeserializationAnalyzer(BaseAnalyzer):
    """Detects Insecure Deserialization via pickle or yaml."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings
