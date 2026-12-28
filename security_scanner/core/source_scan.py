"""Non-executing project source scan. This is not interprocedural analysis."""
import os
from pathlib import Path
import time
import tokenize

from ..analyzers import analyze_route
from ..analyzers.a06_vulnerable_components import audit_dependencies
from ..models.scan_result import ScanResult
from .scanner import _deduplicate
from .project_flow import analyze_project_flow

_SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "site-packages", "dist-packages", "build", "dist"}
_MAX_SOURCE_BYTES = 2 * 1024 * 1024


def scan_source(target, *, dependency_root="", osv_lookup=False):
    """Analyze a local .py file or directory without importing any target module."""
    started = time.perf_counter()
    path = Path(target)
    if not path.exists() and all(part.isidentifier() for part in target.split(".")):
        module = Path(*target.split("."))
        path = module.with_suffix(".py") if module.with_suffix(".py").is_file() else module
    if not path.exists() or path.is_symlink():
        raise ValueError("Static scan requires an existing non-symlink Python file or directory.")
    result = ScanResult(app_name=str(path), scan_modes=['sast'])
    if path.is_dir():
        result.scan_modes.append('project-flow')
    if dependency_root:
        result.scan_modes.append('dependencies')
    if osv_lookup:
        result.scan_modes.append('osv')
    project_sources = {}

    def walk_error(exc):
        result.incomplete = True
        result.warnings.append(f"Source discovery failed: {type(exc).__name__}")

    def files():
        if path.is_file():
            if path.suffix != ".py":
                raise ValueError("Static scan requires a Python source file.")
            yield path
            return
        for root, dirs, names in os.walk(path, followlinks=False, onerror=walk_error):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not (Path(root) / d).is_symlink())
            for name in sorted(names):
                candidate = Path(root) / name
                if name.endswith(".py") and not candidate.is_symlink():
                    yield candidate

    for file in files():
        try:
            if not file.is_file() or file.stat().st_size > _MAX_SOURCE_BYTES:
                raise ValueError("source is not a regular bounded file")
            with tokenize.open(file) as handle:
                source = handle.read(_MAX_SOURCE_BYTES + 1)
            if len(source) > _MAX_SOURCE_BYTES:
                raise ValueError("source exceeds inspection limit")
            result.findings.extend(analyze_route("(source)", str(file), source))
            result.files_scanned += 1
            if path.is_dir():
                project_sources[str(file)] = source
        except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError) as exc:
            result.incomplete = True
            result.warnings.append(f"Source skipped: {file}: {type(exc).__name__}")
    if project_sources:
        flow_findings, exhausted = analyze_project_flow(path, project_sources)
        result.findings.extend(flow_findings)
        if exhausted:
            result.incomplete = True
            result.warnings.append("Project flow analysis was limited by unsupported control flow, recursion, or its analysis budget.")
    if not result.files_scanned:
        result.incomplete = True
        result.warnings.append("No Python files were successfully analyzed.")
    if dependency_root:
        findings, warnings = audit_dependencies(dependency_root, osv_lookup=osv_lookup)
        result.findings.extend(findings)
        result.warnings.extend(warnings)
        result.incomplete |= bool(warnings)
    result.findings = _deduplicate(result.findings)
    result.scan_duration_seconds = time.perf_counter() - started
    return result
