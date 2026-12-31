"""Local file comparisons. Test files never run as packages."""

from hashlib import sha256
import json

import pytest

from scripts.verify_release_bundle import verify_bundle


def bundle(tmp_path):
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "webvenom-0.3.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    (dist / "webvenom-0.3.0.tar.gz").write_bytes(b"source")
    project = {"name": "webvenom", "version": "0.3.0"}
    dependency = {"name": "Fixture.Test", "version": "2"}
    sbom = {
        "bomFormat": "CycloneDX",
        "components": [project, dependency | {"name": "fixture_test"}],
    }
    origin = {
        "url": wheel.as_uri(),
        "archive_info": {"hashes": {"sha256": sha256(b"wheel").hexdigest()}},
    }
    report = {
        "version": "1",
        "installed": [
            {"metadata": dependency},
            {"metadata": project, "direct_url": origin},
        ],
    }
    return dist, report, sbom


def save(dist, report, sbom):
    (dist / "runtime.json").write_text(json.dumps(report), "utf-8")
    (dist / "runtime.cdx.json").write_text(json.dumps(sbom), "utf-8")
    sums = dist.parent / "SHA256SUMS"
    sums.write_text(
        "".join(
            f"{sha256(p.read_bytes()).hexdigest()}  dist/{p.name}\n"
            for p in sorted(dist.iterdir())
        ),
        "utf-8",
    )
    return sums


def test_complete_bundle(tmp_path):
    save(*bundle(tmp_path))
    assert verify_bundle(tmp_path) == 2


@pytest.mark.parametrize(
    "issue",
    [
        "duplicate",
        "extra",
        "removed",
        "changed",
        "wrong version",
        "bad receipt",
        "missing origin",
        "renamed",
        "invalid format",
        "wrong project",
        "bad basename",
        "different wheel",
        "unexpected origin",
    ],
)
def test_inconsistent_bundle_even_with_recomputed_checksums(tmp_path, issue):
    dist, report, sbom = bundle(tmp_path)
    app = report["installed"][1]
    components = sbom["components"]
    if issue == "duplicate":
        components.append(dict(name="FIXTURE-test", version="2"))
    elif issue == "extra":
        components.append(dict(name="extra", version="2"))
    elif issue == "removed":
        components.pop()
    elif issue == "changed":
        components[-1]["version"] = "1"
    elif issue == "wrong version":
        app["metadata"]["version"] = "0.4.0"
    elif issue == "bad receipt":
        app["direct_url"]["archive_info"] = None
    elif issue == "missing origin":
        del app["direct_url"]
    elif issue == "renamed":
        next(dist.glob("*.whl")).rename(dist / "other.whl")
    elif issue == "invalid format":
        sbom["bomFormat"] = "other"
    elif issue == "wrong project":
        app["metadata"]["name"] = "other"
    elif issue == "bad basename":
        app["direct_url"]["url"] = "file:///wrong.whl"
    elif issue == "different wheel":
        next(dist.glob("*.whl")).write_bytes(b"different wheel")
    else:
        app["direct_url"]["dir_info"] = {}
    save(dist, report, sbom)
    with pytest.raises(ValueError):
        verify_bundle(tmp_path)


@pytest.mark.parametrize(
    "issue", ["extra", "missing", "empty", "tamper", "omission", "duplicate", "path"]
)
def test_invalid_checksum_inventory(tmp_path, issue):
    sums = save(*bundle(tmp_path))
    dist = tmp_path / "dist"
    source = next(dist.glob("*.tar.gz"))
    if issue == "extra":
        (dist / "extra").write_bytes(b"extra")
    elif issue == "missing":
        source.unlink()
    elif issue == "empty":
        source.write_bytes(b"")
    elif issue == "tamper":
        source.write_bytes(b"changed")
    elif issue == "omission":
        sums.write_text(sums.read_text().splitlines()[0])
    elif issue == "duplicate":
        sums.write_text(sums.read_text() * 2)
    else:
        sums.write_text(sums.read_text().replace("dist/", "dist/../"))
    with pytest.raises(ValueError):
        verify_bundle(tmp_path)
