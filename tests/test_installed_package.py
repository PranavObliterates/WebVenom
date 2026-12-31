"""Boundary tests for the installed package checks run by portable CI."""

import json
from importlib.metadata import PathDistribution

import pytest

from scripts.verify_installed_controls import compare_modules, verify_origin


@pytest.fixture
def installation(tmp_path):
    source = tmp_path / "test checkout"
    source.mkdir()
    info = tmp_path / "fixture-1.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Name: fixture\nVersion: 1\n", encoding="utf-8")
    return (
        {"name": "fixture", "version": "1"},
        PathDistribution(info),
        source,
        info / "direct_url.json",
    )


def test_origin_receipt(installation):
    expected, dist, source, receipt = installation
    with pytest.raises(ValueError):
        verify_origin(expected, dist, source)
    receipt.write_text(json.dumps({"url": source.as_uri(), "dir_info": {}}))
    verify_origin(expected, dist, source)
    with pytest.raises(ValueError):
        verify_origin(expected | {"version": "2"}, dist, source)
    with pytest.raises(ValueError):
        verify_origin(expected, dist, source.parent)


@pytest.mark.parametrize(
    "change",
    [
        {"dir_info": {"editable": True}},
        {"url": "https://example.invalid/fixture"},
        {"url": "file://other.invalid/fixture"},
        {"url": None},
        {"subdirectory": "second"},
        {"archive_info": {}},
        {"vcs_info": {}},
    ],
)
def test_reject_ambiguous_source(installation, change):
    expected, dist, source, receipt = installation
    receipt.write_text(json.dumps({"url": source.as_uri(), "dir_info": {}} | change))
    with pytest.raises(ValueError):
        verify_origin(expected, dist, source)


def test_no_last_value_wins(installation):
    expected, dist, source, receipt = installation
    receipt.write_text(
        '{"url":"file:///other","dir_info":{},"url":'
        + json.dumps(source.as_uri())
        + "}"
    )
    with pytest.raises(ValueError, match="Duplicate"):
        verify_origin(expected, dist, source)


@pytest.mark.parametrize("change", ["extra", "absent", "different", "same-root"])
def test_installed_module_boundary(tmp_path, change):
    checkout, installed = tmp_path / "source", tmp_path / "site"
    for root in (checkout, installed):
        for name in ("webvenom", "security_scanner"):
            (root / name).mkdir(parents=True)
            (root / name / "__init__.py").write_bytes(b"")
        (root / "webvenom" / "sample.py").write_bytes(b"# a")
    assert compare_modules(checkout, installed) == 3
    target = installed / "webvenom" / "sample.py"
    if change == "extra":
        target.with_name("other.py").write_bytes(b"")
    elif change == "absent":
        target.unlink()
    elif change == "different":
        target.write_bytes(b"# b")
    else:
        installed = checkout
    with pytest.raises(ValueError):
        compare_modules(checkout, installed)
