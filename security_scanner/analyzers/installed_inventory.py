"""Read an explicitly selected installed metadata directory without importing packages."""
from importlib.metadata import distributions
from pathlib import Path

from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from .a06_vulnerable_components import _query_pinned_osv


def audit_installed_inventory(metadata_root, osv_lookup=False):
    root = Path(metadata_root)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Installed inventory requires an explicit metadata directory.")
    packages = {}
    ambiguous = set()
    warnings = []
    metadata = []
    for dist in distributions(path=[str(root)]):
        try:
            name = dist.metadata["Name"]
            if not name:
                raise ValueError("missing name")
            version = str(Version(dist.version))
            key = canonicalize_name(name)
            requirements = list(dist.requires or [])
        except (ValueError, TypeError, OSError):
            warnings.append("Unreadable or invalid installed package metadata.")
            continue
        if key in packages:
            ambiguous.add(key)
        packages[key] = version
        metadata.append((key, requirements))
    for key in sorted(ambiguous):
        packages.pop(key, None)
        warnings.append(f"Multiple metadata records for {key}; no single installed version inferred.")
    edges = []
    for parent, requirements in sorted(metadata):
        if parent in ambiguous:
            continue
        for raw in sorted(requirements):
            try:
                req = Requirement(raw)
            except InvalidRequirement:
                warnings.append(f"Invalid dependency declaration in {parent}.")
                continue
            target = canonicalize_name(req.name)
            version = packages.get(target)
            if target in ambiguous:
                state = "ambiguous"
            elif req.marker is not None or req.extras:
                state = "conditional"
            elif version is None:
                state = "missing"
            elif req.url:
                state = "origin-unverified"
            elif not req.specifier.contains(version, prereleases=True):
                state = "version-mismatch"
            else:
                state = "satisfied"
            edges.append({"from": parent, "to": target, "specifier": str(req.specifier),
                          "marker": str(req.marker) if req.marker else "",
                          "extras": sorted(req.extras), "state": state})
    inventory = {"scope": "explicit-installed-metadata", "packages": [
        {"name": name, "version": version} for name, version in sorted(packages.items())
    ], "edges": edges, "ambiguous_packages": sorted(ambiguous)}
    if not packages:
        warnings.append("No unambiguous installed package metadata was found.")
    findings = []
    if osv_lookup:
        findings, advisory_warnings = _query_pinned_osv([
            (name, version, str(root), 0) for name, version in sorted(packages.items())
        ])
        warnings.extend(advisory_warnings)
        for finding in findings:
            finding.endpoint = "(installed dependency metadata)"
            finding.status = "potential"
    return inventory, findings, warnings
