"""Local dependency manifest checks.

This module intentionally performs deterministic checks only. Network-backed
advisory lookups belong in a separate, explicit opt-in integration.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
from typing import Dict, List, Optional, Tuple

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python <3.11 fallback
    import tomli as tomllib  # type: ignore[no-redef]

from ..models.finding import Finding, Severity, VulnerabilityType

MANIFEST_NAMES = ("requirements.txt", "requirements-dev.txt", "Pipfile", "pyproject.toml", "Pipfile.lock", "poetry.lock", "uv.lock")
_IGNORED_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", "node_modules"})

_EXACT_VERSION_BOUNDARY_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9_.+-]*)(?:\s*(?:;|--|\s|$))"
)
_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$")
_REQ_EXACT_REST_RE = re.compile(r"^\s*===?\s*[A-Za-z0-9][A-Za-z0-9_.+-]*(?:\s*(?:--|\s|$))")
_DEP_SPEC_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$")
_DEP_VERSION_RE = re.compile(r"^(?:===?|~=|>=|<=|>|<)\s*([A-Za-z0-9_.+-]+)")
_PIPFILE_EXACT_SPEC_RE = re.compile(r"^\s*===?\s*([A-Za-z0-9][A-Za-z0-9_.+-]*)\s*$")
_DB_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def _walk_manifests(root: str):
    """Yield (manifest_name, full_path) for supported manifests below root."""
    root = os.path.abspath(root)
    if os.path.isfile(root):
        root = os.path.dirname(root)
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _IGNORED_DIRS]
        file_set = set(files)
        for manifest in MANIFEST_NAMES:
            candidate = os.path.join(current, manifest)
            if manifest in file_set and not os.path.islink(candidate) and os.path.isfile(candidate):
                yield manifest, candidate


def _extract_pipfile_entry(stripped: str) -> Tuple[str, str, bool]:
    """Parse one non-empty Pipfile entry line, returning (package_name, exact_version, is_exact)."""
    try:
        parsed = tomllib.loads(stripped)
    except Exception:
        parsed = None

    if isinstance(parsed, dict) and len(parsed) == 1:
        pkg, raw_spec = next(iter(parsed.items()))
        if isinstance(raw_spec, str):
            spec_str = raw_spec
        elif isinstance(raw_spec, dict):
            spec_str = str(raw_spec.get("version", ""))
        else:
            spec_str = ""
        m = _PIPFILE_EXACT_SPEC_RE.match(spec_str)
        if m and not m.group(1).endswith("."):
            return pkg.strip(), m.group(1), True
        return pkg.strip(), "", False

    clean = stripped.split("#", 1)[0].strip()
    if "=" not in clean:
        return "", "", False
    package, spec = clean.split("=", 1)
    version = spec.strip().strip("\"'")
    m = _PIPFILE_EXACT_SPEC_RE.match(version)
    if m and not m.group(1).endswith("."):
        return package.strip(), m.group(1), True
    return package.strip(), "", False


def _collect_manifests(
    root: str,
    collect_findings: bool = True,
    collect_pinned: bool = True,
    warnings: Optional[List[str]] = None,
) -> Tuple[List[Finding], List[Tuple[str, str, str, int]]]:
    """Single-pass manifest scanner returning unpinned findings and pinned packages."""
    findings: List[Finding] = []
    packages: List[Tuple[str, str, str, int]] = []
    warnings = warnings if warnings is not None else []
    if not os.path.exists(root):
        warnings.append("Dependency scan root does not exist.")

    for manifest, path in _walk_manifests(root):
        if manifest in ("Pipfile.lock", "poetry.lock", "uv.lock"):
            try:
                with open(path, "rb") as handle:
                    data = json.load(handle) if manifest == "Pipfile.lock" else tomllib.load(handle)
                if manifest == "Pipfile.lock":
                    entries = [
                        (name, spec.get("version", "").removeprefix("=="))
                        for group in ("default", "develop")
                        for name, spec in data.get(group, {}).items() if isinstance(spec, dict)
                        and isinstance(spec.get("version"), str) and spec["version"].startswith("==")
                    ]
                else:
                    entries = [(pkg.get("name"), pkg.get("version")) for pkg in data.get("package", [])
                               if isinstance(pkg, dict)]
                for name, version in entries:
                    if isinstance(name, str) and isinstance(version, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", version):
                        if collect_pinned:
                            packages.append((name, version, path, 0))
            except (OSError, ValueError, TypeError, AttributeError) as exc:
                warnings.append(f"Manifest skipped: {path}: {type(exc).__name__}")
                continue
            continue
        if manifest == "pyproject.toml":
            try:
                dependencies = _read_pyproject(path).get("project", {}).get("dependencies") or []
            except (OSError, ValueError, ImportError, AttributeError, TypeError) as exc:
                warnings.append(f"Manifest skipped: {path}: {type(exc).__name__}")
                continue
            for spec in dependencies:
                if not isinstance(spec, str):
                    continue
                name, version = _exact_requirement(spec)
                if name and version:
                    if collect_pinned:
                        packages.append((name, version, path, 0))
                elif name and collect_findings:
                    findings.append(_finding(
                        path,
                        0,
                        name,
                        f"Dependency '{name}' is not pinned to an exact version.",
                        "Pin production dependencies to exact versions and update them through a reviewed process.",
                        VulnerabilityType.UNPINNED_DEPENDENCY,
                    ))
            continue

        if manifest == "Pipfile":
            try:
                with open(path, "rb") as handle:
                    tomllib.load(handle)
                with open(path, encoding="utf-8") as handle:
                    section = ""
                    for line_number, raw in enumerate(handle, 1):
                        no_comment = raw.split("#", 1)[0].strip()
                        if not no_comment:
                            continue
                        if no_comment.startswith("[") and no_comment.endswith("]"):
                            section = no_comment[1:-1].strip()
                            continue
                        if section not in ("packages", "dev-packages") or "=" not in no_comment:
                            continue
                        pkg_name, exact_ver, is_exact = _extract_pipfile_entry(raw.strip())
                        if not pkg_name:
                            continue
                        if is_exact:
                            if collect_pinned:
                                packages.append((pkg_name, exact_ver, path, line_number))
                        elif collect_findings:
                            findings.append(_finding(
                                path,
                                line_number,
                                pkg_name,
                                f"Dependency '{pkg_name}' is not pinned to an exact version.",
                                "Pin production dependencies to exact versions and update them through a reviewed process.",
                                VulnerabilityType.UNPINNED_DEPENDENCY,
                            ))
            except (OSError, ValueError, UnicodeError) as exc:
                warnings.append(f"Manifest skipped: {path}: {type(exc).__name__}")
                continue
            continue

        try:
            with open(path, encoding="utf-8") as handle:
                for line_number, raw in enumerate(handle, 1):
                    clean = raw.split("#", 1)[0].strip()
                    if collect_findings and re.match(r"^(?:--trusted-host(?:[=\s]|$)|--(?:extra-)?index-url(?:=|\s+)http://)", clean, re.I):
                        findings.append(Finding(VulnerabilityType.SUPPLY_CHAIN_FAILURE, Severity.MEDIUM,
                            "(dependency manifest)", path, line_number, "insecure package source option",
                            "The manifest permits an insecure package source or bypasses transport verification; review build trust.",
                            "Use HTTPS package indexes with certificate verification and reviewed package provenance.",
                            confidence="MEDIUM", rule_id="WV-SUPPLY-INDEX-001", cwe="CWE-1357", subtype="insecure-package-index"))
                    if collect_pinned:
                        clean = raw.split("#", 1)[0]
                        match = _EXACT_VERSION_BOUNDARY_RE.match(clean)
                        if match and not match.group(2).endswith("."):
                            packages.append((match.group(1), match.group(2), path, line_number))
                    if collect_findings:
                        name, pinned = _requirement_name(raw)
                        if name and not pinned:
                            findings.append(_finding(
                                path,
                                line_number,
                                name,
                                f"Dependency '{name}' is not pinned to a reproducible version.",
                                "Pin production dependencies and update them through a reviewed dependency process.",
                                VulnerabilityType.UNPINNED_DEPENDENCY,
                            ))
        except (OSError, UnicodeError) as exc:
            warnings.append(f"Manifest skipped: {path}: {type(exc).__name__}")
            continue

    return findings, packages


def _pinned_requirements(root: str) -> List[Tuple[str, str, str, int]]:
    _, packages = _collect_manifests(root, collect_findings=False, collect_pinned=True)
    return packages


def _query_osv_single(requests_mod, name: str, version: str, timeout: float):
    response = requests_mod.post(
        "https://api.osv.dev/v1/query",
        json={
            "package": {"name": name, "ecosystem": "PyPI"},
            "version": version,
        },
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json().get("vulns", [])


def _resolve_advisory_severity(advisory: dict) -> Severity:
    """Resolve Severity from numeric CVSS scores or OSV database_specific metadata."""
    for severity_entry in advisory.get("severity", []):
        try:
            score = float(severity_entry.get("score", ""))
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            return Severity.LOW
        except (TypeError, ValueError):
            continue
    db_spec = advisory.get("database_specific")
    if isinstance(db_spec, dict):
        sev_label = str(db_spec.get("severity", "")).upper()
        if sev_label in _DB_SEVERITY_MAP:
            return _DB_SEVERITY_MAP[sev_label]
    return Severity.MEDIUM


def _advisories_to_findings(
    advisories: list, name: str, version: str, path: str, line_number: int
) -> List[Finding]:
    out: List[Finding] = []
    for advisory in advisories:
        severity = _resolve_advisory_severity(advisory)
        vuln_id = advisory.get("id", "OSV advisory")
        out.append(Finding(
            vuln_type=VulnerabilityType.DEPENDENCY_VULNERABILITY,
            severity=severity,
            endpoint="(dependency manifest)",
            file=path,
            line=line_number,
            code_snippet=f"{name}=={version}",
            explanation=f"OSV reports {vuln_id} for {name} {version}.",
            fix_recommendation="Review the advisory and upgrade to a fixed version compatible with your application.",
            reference=f"https://osv.dev/vulnerability/{vuln_id}",
            source="SAST",
            status="confirmed",
            rule_id=f"PYSEC-OSV-{vuln_id}",
            cwe="CWE-1395",
            subtype="known-version-advisory",
        ))
    return out


def _query_pinned_osv(
    pinned: List[Tuple[str, str, str, int]], timeout: float = 8.0
) -> Tuple[List[Finding], List[str]]:
    """Query OSV.dev for pinned dependencies, deduplicating and parallelizing requests."""
    if not pinned:
        return [], []

    import requests

    # Deduplicate (lowercase_name, version) queries while keeping canonical casing.
    unique_keys: List[Tuple[str, str]] = []
    seen_keys: Dict[Tuple[str, str], str] = {}
    for name, version, _path, _line in pinned:
        key = (name.lower(), version)
        if key not in seen_keys:
            seen_keys[key] = name
            unique_keys.append(key)

    results: Dict[Tuple[str, str], Tuple[Optional[list], Optional[str]]] = {}

    def fetch(key: Tuple[str, str]):
        _, version = key
        orig_name = seen_keys[key]
        try:
            vulns = _query_osv_single(requests, orig_name, version, timeout)
            return key, (vulns, None)
        except (requests.RequestException, ValueError, json.JSONDecodeError) as exc:
            return key, (None, f"OSV lookup failed for {orig_name}=={version}: {exc}")

    if len(unique_keys) == 1:
        k, val = fetch(unique_keys[0])
        results[k] = val
    else:
        max_workers = min(8, len(unique_keys))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for k, val in pool.map(fetch, unique_keys):
                results[k] = val

    findings: List[Finding] = []
    warnings: List[str] = []
    for name, version, path, line_number in pinned:
        advisories, err = results[(name.lower(), version)]
        if err is not None:
            warnings.append(err)
            continue
        if advisories:
            findings.extend(_advisories_to_findings(advisories, name, version, path, line_number))
    return findings, warnings


def scan_osv_advisories(root: str, timeout: float = 8.0) -> Tuple[List[Finding], List[str]]:
    """Query OSV.dev for pinned direct dependencies; performs network access."""
    warnings: List[str] = []
    _, pinned = _collect_manifests(root, collect_findings=False, warnings=warnings)
    findings, advisory_warnings = _query_pinned_osv(pinned, timeout=timeout)
    return findings, warnings + advisory_warnings


def audit_dependencies(
    root: str, osv_lookup: bool = False, timeout: float = 8.0
) -> Tuple[List[Finding], List[str]]:
    """Audit dependency manifests and optionally query OSV in a single directory walk."""
    warnings: List[str] = []
    findings, pinned = _collect_manifests(root, collect_findings=True, collect_pinned=osv_lookup, warnings=warnings)
    if osv_lookup and pinned:
        osv_findings, advisory_warnings = _query_pinned_osv(pinned, timeout=timeout)
        warnings.extend(advisory_warnings)
        findings.extend(osv_findings)
    return findings, warnings


def _requirement_name(line: str) -> Tuple[str, bool]:
    line = line.split("#", 1)[0].split(";", 1)[0].strip()
    if not line or line.startswith(("-", "[", "git+", "http")):
        return "", False
    match = _REQ_NAME_RE.match(line)
    if not match:
        return "", False
    rest = match.group(2)
    is_exact = bool(_REQ_EXACT_REST_RE.search(rest)) and ".*" not in rest
    return match.group(1), is_exact


def _read_pyproject(path: str) -> dict:
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def _parse_dependency_string(spec: str) -> Tuple[str, str]:
    match = _DEP_SPEC_NAME_RE.match(spec.split(";", 1)[0].strip())
    if not match:
        return "", ""
    version_match = _DEP_VERSION_RE.match(match.group(2))
    return match.group(1), version_match.group(1) if version_match else ""


def _exact_requirement(spec: str) -> Tuple[str, str]:
    clean = spec.split(";", 1)[0].strip()
    exact_match = _EXACT_VERSION_BOUNDARY_RE.match(clean)
    if exact_match and not exact_match.group(2).endswith("."):
        return exact_match.group(1), exact_match.group(2)
    name, _ = _parse_dependency_string(spec)
    return (name, "") if name else ("", "")


def _finding(
    path: str,
    line: int,
    name: str,
    explanation: str,
    recommendation: str,
    vuln_type: VulnerabilityType,
) -> Finding:
    return Finding(
        vuln_type=vuln_type,
        severity=Severity.LOW if vuln_type == VulnerabilityType.UNPINNED_DEPENDENCY else Severity.INFO,
        endpoint="(dependency manifest)",
        file=path,
        line=line,
        code_snippet=name,
        explanation=explanation,
        fix_recommendation=recommendation,
        reference="https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
        source="SAST",
        status="informational",
        rule_id="PYSEC-DEP-001" if vuln_type == VulnerabilityType.UNPINNED_DEPENDENCY else "PYSEC-DEP-002",
        cwe="",
        subtype="unpinned-dependency",
    )


def scan_dependency_manifests(root: str) -> List[Finding]:
    """Audit supported dependency manifests below *root* without network access."""
    findings, _ = _collect_manifests(root, collect_findings=True, collect_pinned=False)
    return findings
