"""Check a WebVenom release inventory offline. Authenticate provenance separately."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from scripts.verify_installed_controls import unique_fields, verify_archive


def _inventory(records):
    if type(records) is not list or not records:
        raise ValueError("Empty component inventory")
    versions = {}
    for record in records:
        if type(record) is not dict:
            raise ValueError("Invalid component")
        name, version = record.get("name"), record.get("version")
        if (
            type(name) is not str
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
            or type(version) is not str
            or not version
            or version != version.strip()
        ):
            raise ValueError("Invalid name or version")
        key = re.sub("[-_.]+", "-", name).lower()
        if key in versions:
            raise ValueError("Duplicate component")
        versions[key] = version
    return versions


def _read(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    if type(data) is not dict:
        raise ValueError("Invalid inventory document")
    return data


def verify_bundle(root):
    folder, sums = root / "dist", root / "SHA256SUMS"
    if (
        folder.is_symlink()
        or sums.is_symlink()
        or not folder.is_dir()
        or not sums.is_file()
    ):
        raise ValueError("Expected a release folder and checksum manifest")
    files = {p.name: p for p in folder.iterdir()}
    if len(files) != 4 or any(
        p.is_symlink() or not p.is_file() or p.stat().st_size == 0
        for p in files.values()
    ):
        raise ValueError("Unexpected or missing release files")
    manifest = {}
    for line in sums.read_text("utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  dist/([A-Za-z0-9_.+-]+)", line)
        if not match or match[2] in manifest:
            raise ValueError("Invalid or duplicate checksum")
        manifest[match[2]] = match[1]
    if manifest.keys() != files.keys():
        raise ValueError("Checksum inventory differs from release")
    for name, path in files.items():
        if sha256(path.read_bytes()).hexdigest() != manifest[name]:
            raise ValueError("Release checksum mismatch")
    if not {"runtime.json", "runtime.cdx.json"} <= files.keys():
        raise ValueError("Missing runtime inventories")
    report = _read(files["runtime.json"])
    sbom = _read(files["runtime.cdx.json"])
    installed = report.get("installed")
    if (
        report.get("version") != "1"
        or type(installed) is not list
        or not all(type(row) is dict for row in installed)
        or sbom.get("bomFormat") != "CycloneDX"
    ):
        raise ValueError("Expected pip inspect and CycloneDX inventories")
    inventory = _inventory([row.get("metadata") for row in installed])
    if inventory != _inventory(sbom.get("components")) or "webvenom" not in inventory:
        raise ValueError("Installed inventory and SBOM do not agree")
    stem = "webvenom-" + inventory["webvenom"]
    wheel = stem + "-py3-none-any.whl"
    if {wheel, stem + ".tar.gz"} - files.keys():
        raise ValueError("Distribution versions differ from installed project")
    installation = next(
        row for row in installed if row["metadata"]["name"].lower() == "webvenom"
    )
    origin = installation.get("direct_url")
    if type(origin) is not dict or type(origin.get("url")) is not str:
        raise ValueError("Missing local wheel receipt")
    url = urlsplit(origin["url"])
    if (
        url.scheme != "file"
        or url.netloc
        or url.query
        or url.fragment
        or unquote(url.path).split("/")[-1] != wheel
        or set(origin) != {"url", "archive_info"}
    ):
        raise ValueError("Invalid local wheel receipt")
    verify_archive(files[wheel], origin["archive_info"])
    return len(inventory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    count = verify_bundle(parser.parse_args().root)
    print(
        f"Release checksums and wheel receipt matched. Compared {count} installed components."
    )
