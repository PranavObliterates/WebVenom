"""Exercise the installed library with temporary files. Run with python -I."""

import argparse
import hashlib
import json
import os
from importlib.metadata import distribution
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import unquote, urlsplit

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

from webvenom import (
    control_catalog,
    review_plan,
    verify_category,
    verify_controls,
    verify_protection_events,
)


PACKAGES = ("security_scanner", "webvenom")


def unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate field in the installation receipt")
    return dict(pairs)


def verify_archive(source, archive):
    if type(archive) is not dict:
        raise ValueError("Invalid archive receipt")
    hashes = archive.get("hashes", {})
    if type(hashes) is not dict:
        raise ValueError("Invalid archive digest inventory")
    digest = hashlib.sha256()
    with source.open("rb") as wheel:
        for chunk in iter(lambda: wheel.read(1024 * 1024), b""):
            digest.update(chunk)
    expected = digest.hexdigest()
    if (
        "hashes" not in archive
        and "hash" not in archive
        or "hashes" in archive
        and hashes.get("sha256") != expected
        or "hash" in archive
        and archive["hash"] != "sha256=" + expected
    ):
        raise ValueError("Missing or inconsistent wheel SHA-256 receipt")


def verify_origin(project, dist, source):
    """Check the installer's local origin receipt against an independent input."""
    receipt = json.loads(
        dist.read_text("direct_url.json") or "{}", object_pairs_hook=unique_fields
    )
    if type(receipt) is not dict or type(receipt.get("url")) is not str:
        raise ValueError("Missing or invalid installation receipt")
    origin = urlsplit(receipt["url"])
    kind = "dir_info" if source.is_dir() else "archive_info"
    if (
        origin.scheme != "file"
        or origin.netloc
        or origin.query
        or origin.fragment
        or type(receipt.get(kind)) is not dict
        or receipt[kind].get("editable", False) is not False
        or {"archive_info", "dir_info", "vcs_info"}.intersection(receipt) != {kind}
        or "subdirectory" in receipt
    ):
        raise ValueError("Expected a non-editable local installation receipt")

    if kind == "archive_info":
        verify_archive(source, receipt[kind])

    # Windows installers differ on drive letter case and colon encoding.
    def source_path(url):
        return os.path.normcase(unquote(url.path, errors="strict"))

    result = verify_controls(
        "installation",
        {
            "component_sources": [
                {
                    "inventory": [f"{project['name']}=={project['version']}"],
                    "approved_sources": [source_path(urlsplit(source.as_uri()))],
                    "observed_components": [f"{dist.metadata['Name']}=={dist.version}"],
                    "observed_sources": [source_path(origin)],
                }
            ]
        },
    )
    if result.incomplete or result.findings:
        raise ValueError(
            "Installed component or source differs from the declared input"
        )


def module_paths(root):
    paths = set()
    for name in PACKAGES:
        folder = root / name
        if folder.is_symlink() or not (folder / "__init__.py").is_file():
            raise ValueError("Missing or linked package root")
        for entry in folder.rglob("*"):
            if entry.is_symlink():
                raise ValueError("Unexpected link in the package")
            if entry.suffix == ".py" and entry.is_file():
                paths.add(entry.relative_to(root).as_posix())
    return paths


def compare_modules(checkout, installed):
    if checkout.samefile(installed):
        raise ValueError("Expected a separate installation")
    expected = module_paths(checkout)
    if expected != module_paths(installed):
        raise ValueError("Installed Python file inventory differs from the checkout")
    for path in sorted(expected):
        if (checkout / path).read_bytes() != (installed / path).read_bytes():
            raise ValueError(f"Installed Python file differs from checkout at {path}")
    return len(expected)


def verify_installation(wheel):
    checkout = Path(__file__).resolve().parents[1]
    project = tomllib.loads((checkout / "pyproject.toml").read_text("utf-8"))["project"]
    source = checkout
    if wheel is not None:
        if not wheel.is_file() or wheel.suffix != ".whl":
            raise ValueError("Expected a local wheel")
        source = wheel.resolve()
    dist = distribution(project["name"])
    verify_origin(project, dist, source)
    installed = Path(dist.locate_file("")).resolve()
    for name in PACKAGES:
        if not (installed / name / "__init__.py").samefile(find_spec(name).origin):
            raise ValueError("Imported package is outside the installed distribution")
    count = compare_modules(checkout, installed)
    print(f"Verified the recorded local source and {count} installed Python files")


def verify_local_files(root):
    original = root / "original"
    original.write_bytes(b"fixture")
    other = root / "other"
    other.write_bytes(b"alternate")
    label = "fixture-process"
    if os.name == "nt":

        def sample(target):
            alias = root / (target.name + "-link")
            os.link(target, alias)
            assert alias.samefile(target)
            expected = original.stat()
            observed = alias.stat()
            assert observed.st_ino and observed.st_nlink >= 2
            # Test only the fixture process. No claim of enumerating Windows ACLs.
            observed_readers = [label] if alias.read_bytes() else []
            return dict(
                volume_id=str(expected.st_dev),
                file_id=str(expected.st_ino),
                opened_volume=str(observed.st_dev),
                opened_id=str(observed.st_ino),
                link_count=observed.st_nlink,
                allowed_readers=[label],
                effective_readers=observed_readers,
            )

        name = "windows_alias"
    else:

        def ident(st):
            return f"{st.st_dev}:{st.st_ino}"

        def sample(target):
            alias = root / (target.name + "-link")
            alias.symlink_to(target)
            with alias.open("rb") as stream:
                return dict(
                    allowed_target_ids=[ident(original.stat())],
                    opened_id=ident(os.fstat(stream.fileno())),
                    followed_link=alias.is_symlink(),
                )

        name = "posix_link"
    result = verify_controls("local", {name: [sample(original), sample(other)]})
    assert not result.incomplete and result.control_results[0].failed == (2,)
    print(f"{name} matched the approved file and rejected a different file")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--wheel", type=Path, help="Expected local wheel. Default is the checkout."
    )
    verify_installation(parser.parse_args().wheel)
    assert control_catalog() and len(review_plan()) == 249
    assert verify_controls("example", {}, required=["mfa"]).incomplete
    events = [
        dict(attempt=attempt, sequence=i, event=event)
        for attempt, end in [("safe", "aborted"), ("unsafe", "committed")]
        for i, event in enumerate(["started", "timeout", end])
    ]
    decision = verify_protection_events(
        "installed", expected=["safe", "unsafe", "missing"], events=events
    )
    (outcome,) = decision.control_results
    assert decision.incomplete and outcome.failed == (2,) and outcome.invalid == (3,)
    assert len(decision.findings) == 1 and decision.findings[0].rule_id == "WV-CTRL-325"
    observed = verify_protection_events(
        "installed",
        expected=["safe"],
        events=events[:3],
        stores=["primary", "mirror"],
        readbacks=[
            dict(attempt="safe", store=store, sequence=3, present=store == "mirror")
            for store in ("primary", "mirror")
        ],
    )
    assert not observed.incomplete and len(observed.findings) == 1
    assert observed.control_results[0].storage.disagreed == (1,)
    for n in range(1, 11):
        code = f"A{n:02}"
        required = {r["control"] for r in review_plan(code) if r["control"]}
        result = verify_category("installed", code, {})
        assert required and result.incomplete and not result.findings
        assert {
            r.name for r in result.control_results if r.state == "incomplete"
        } == required
    with TemporaryDirectory() as tmp:
        verify_local_files(Path(tmp))
