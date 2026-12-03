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

MANIFEST_NAMES = ("requirements.txt", "requirements-dev.txt", "Pipfile", "pyproject.toml")
_IGNORED_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", "node_modules"})

_REQ_PINNED_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)"
)
_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$")
_REQ_EXACT_REST_RE = re.compile(r"^\s*===?\s*[A-Za-z0-9_.+-]+")
_DEP_SPEC_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$")
_DEP_VERSION_RE = re.compile(r"^(?:===?|~=|>=|<=|>|<)\s*([A-Za-z0-9_.+-]+)")
_DEP_EXACT_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*===?\s*([A-Za-z0-9_.+-]+)"
)


def _walk_manifests(root: str):
    """Yield (manifest_name, full_path) for supported manifests below root."""
    root = os.path.abspath(root)
    if os.path.isfile(root):
        root = os.path.dirname(root)
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _IGNORED_DIRS]
        file_set = set(files)
        for manifest in MANIFEST_NAMES:
            if manifest in file_set:
                yield manifest, os.path.join(current, manifest)


def _collect_manifests(
    root: str,
    collect_findings: bool = True,
    collect_pinned: bool = True,
) -> Tuple[List[Finding], List[Tuple[str, str, str, int]]]:
    """Single-pass manifest scanner returning unpinned findings and pinned packages."""
    findings: List[Finding] = []
    packages: List[Tuple[str, str, str, int]] = []

    for manifest, path in _walk_manifests(root):
        if manifest == "pyproject.toml":
            try:
                dependencies = _read_pyproject(path).get("project", {}).get("dependencies", [])
            except (OSError, ValueError, ImportError):
                continue
            for line_number, spec in enumerate(dependencies, 1):
                name, version = _exact_requirement(spec)
                if name and version:
                    if collect_pinned:
                        packages.append((name, version, path, 0))
                elif name and collect_findings:
                    findings.append(_finding(
                        path,
                        line_number,
                        spec,
                        f"Dependency '{name}' is not pinned to an exact version.",
                        "Pin production dependencies to exact versions and update them through a reviewed process.",
                        VulnerabilityType.UNPINNED_DEPENDENCY,
                    ))
            continue

        if manifest == "Pipfile":
            try:
                with open(path, encoding="utf-8") as handle:
                    section = ""
                    for line_number, raw in enumerate(handle, 1):
                        stripped = raw.strip()
                        if stripped.startswith("[") and stripped.endswith("]"):
                            section = stripped[1:-1]
                            continue
                        if section not in ("packages", "dev-packages") or "=" not in stripped:
                            continue
                        package, spec = stripped.split("=", 1)
                        version = spec.strip().strip("\"'")
                        is_exact = version != "*" and version.startswith("==")
                        if is_exact:
                            if collect_pinned:
                                packages.append((package.strip(), version[2:].strip(), path, line_number))
                        elif collect_findings:
                            findings.append(_finding(
                                path,
                                line_number,
                                stripped,
                                f"Dependency '{package.strip()}' is not pinned to an exact version.",
                                "Pin production dependencies to exact versions and update them through a reviewed process.",
                                VulnerabilityType.UNPINNED_DEPENDENCY,
                            ))
            except OSError:
                continue
            continue

        try:
            with open(path, encoding="utf-8") as handle:
                for line_number, raw in enumerate(handle, 1):
                    if collect_pinned:
                        match = _REQ_PINNED_LINE_RE.match(raw.split("#", 1)[0])
                        if match:
                            packages.append((match.group(1), match.group(2), path, line_number))
                    if collect_findings:
                        name, pinned = _requirement_name(raw)
                        if name and not pinned:
                            findings.append(_finding(
                                path,
                                line_number,
                                raw.strip(),
                                f"Dependency '{name}' is not pinned to a reproducible version.",
                                "Pin production dependencies and update them through a reviewed dependency process.",
                                VulnerabilityType.UNPINNED_DEPENDENCY,
                            ))
        except OSError:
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


def _advisories_to_findings(
    advisories: list, name: str, version: str, path: str, line_number: int
) -> List[Finding]:
    out: List[Finding] = []
    for advisory in advisories:
        severity = Severity.MEDIUM
        for severity_entry in advisory.get("severity", []):
            try:
                score = float(severity_entry.get("score", "0"))
                if score >= 7:
                    severity = Severity.HIGH
                elif score >= 4:
                    severity = Severity.MEDIUM
            except (TypeError, ValueError):
                continue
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
            cwe="CWE-1104",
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
    return _query_pinned_osv(_pinned_requirements(root), timeout=timeout)


def audit_dependencies(
    root: str, osv_lookup: bool = False, timeout: float = 8.0
) -> Tuple[List[Finding], List[str]]:
    """Audit dependency manifests and optionally query OSV in a single directory walk."""
    findings, pinned = _collect_manifests(root, collect_findings=True, collect_pinned=osv_lookup)
    warnings: List[str] = []
    if osv_lookup and pinned:
        osv_findings, warnings = _query_pinned_osv(pinned, timeout=timeout)
        findings.extend(osv_findings)
    return findings, warnings


def _requirement_name(line: str) -> Tuple[str, bool]:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith(("-", "[", "git+", "http")):
        return "", False
    match = _REQ_NAME_RE.match(line)
    if not match:
        return "", False
    return match.group(1), bool(_REQ_EXACT_REST_RE.search(match.group(2)))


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
    exact_match = _DEP_EXACT_RE.match(clean)
    if exact_match:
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
        cwe="CWE-1104",
    )


def scan_dependency_manifests(root: str) -> List[Finding]:
    """Audit supported dependency manifests below *root* without network access."""
    findings, _ = _collect_manifests(root, collect_findings=True, collect_pinned=False)
    return findings
