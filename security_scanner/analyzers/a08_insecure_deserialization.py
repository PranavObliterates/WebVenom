"""Insecure Deserialization detection via pickle or yaml."""
import ast
from typing import Dict, List, Set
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
_YAML_FUNCS_SET = frozenset(("load", "unsafe_load"))
_SAFE_YAML_LOADERS = frozenset(("yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader"))


def _has_safe_yaml_loader(node: ast.Call, parsed: _ParsedSource) -> bool:
    """Only trust exact PyYAML loader identities, never substring matches."""
    candidates = [node.args[1]] if len(node.args) >= 2 else []
    candidates.extend(kw.value for kw in node.keywords if kw.arg == "Loader")
    if len(candidates) != 1:
        return False
    name = extract_var_name(candidates[0])
    root = name.partition(".")[0]
    return bool(root in parsed.sanitizer_aliases and parsed.sanitizer_allowed(name, _SAFE_YAML_LOADERS))


def _make_pickle_finding(endpoint: str, file_path: str, line: int, code: str, call_desc: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.INSECURE_DESERIALIZATION,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation=(
            f"Usage of {call_desc}() detected. This function is inherently "
            f"unsafe and can execute arbitrary code during deserialization."
        ),
        fix_recommendation="Use safer serialization formats like JSON (json.loads()) instead of pickle for untrusted data.",
        fix_before=f"{call_desc}(user_data)",
        fix_after="json.loads(user_data)",
        reference="https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
        source="SAST",
        cwe="CWE-502",
    )


def _make_yaml_finding(endpoint: str, file_path: str, line: int, code: str) -> Finding:
    return Finding(
        vuln_type=VulnerabilityType.INSECURE_DESERIALIZATION,
        severity=Severity.CRITICAL,
        endpoint=endpoint,
        file=file_path,
        line=line,
        code_snippet=code,
        explanation="Usage of yaml.load() without SafeLoader detected. This function is unsafe and can execute arbitrary code during deserialization.",
        fix_recommendation="Use yaml.safe_load() instead.",
        fix_before="yaml.load(user_data, Loader=yaml.Loader)",
        fix_after="yaml.safe_load(user_data)",
        reference="https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
        source="SAST",
        cwe="CWE-502",
    )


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
    yaml_modules: Set[str] = {"yaml"}
    pickle_funcs: Set[str] = set()
    yaml_funcs: Dict[str, str] = {}

    for tag, node, _end_idx, _extra in parsed.events:
        if tag == _TAG_IMPORT:
            for alias in node.names:
                if alias.name in _PICKLE_MOD_DEFAULTS:
                    pickle_modules.add(alias.asname or alias.name)
                elif alias.name == "yaml":
                    yaml_modules.add(alias.asname or alias.name)
        elif tag == _TAG_IMPORTFROM:
            if node.module in _PICKLE_MOD_DEFAULTS:
                for alias in node.names:
                    if alias.name in _PICKLE_FUNCS_SET:
                        pickle_funcs.add(alias.asname or alias.name)
            elif node.module == "yaml":
                for alias in node.names:
                    if alias.name in _YAML_FUNCS_SET:
                        yaml_funcs[alias.asname or alias.name] = alias.name
        elif tag == _TAG_CALL:
            fn = node.func
            ft = type(fn)
            if ft is ast.Attribute:
                func_name = fn.attr
                if type(fn.value) is ast.Name:
                    module_name = fn.value.id
                    if module_name in pickle_modules and func_name in _PICKLE_FUNCS_SET:
                        findings.append(_make_pickle_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno),
                            f"{module_name}.{func_name}"
                        ))
                    elif module_name in yaml_modules and func_name in _YAML_FUNCS_SET:
                        if func_name == "unsafe_load" or not _has_safe_yaml_loader(node, parsed):
                            findings.append(_make_yaml_finding(
                                endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno)
                            ))
            elif ft is ast.Name:
                if fn.id in pickle_funcs or fn.id in ("pickle_loads", "pickle_load"):
                    findings.append(_make_pickle_finding(
                        endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno), "pickle.loads"
                    ))
                elif fn.id in yaml_funcs:
                    orig = yaml_funcs[fn.id]
                    if orig == "unsafe_load" or not _has_safe_yaml_loader(node, parsed):
                        findings.append(_make_yaml_finding(
                            endpoint, file_path, node.lineno, parsed.get_line_text(node.lineno)
                        ))


class DeserializationAnalyzer(BaseAnalyzer):
    """Detects Insecure Deserialization via pickle or yaml."""

    def analyze(self) -> List[Finding]:
        analyze_parsed(self._parsed, self.endpoint, self.file_path, self.findings)
        return self.findings
