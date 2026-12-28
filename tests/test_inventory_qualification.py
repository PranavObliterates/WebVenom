"""Independent installed metadata fixture: no target package imports or network."""
import json

from security_scanner.analyzers.installed_inventory import audit_installed_inventory
from webvenom.cli import main
import pytest


def package(root, name, version, requirements=()):
    directory = root / f"{name}-{version}.dist-info"
    directory.mkdir()
    body = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    body += "".join(f"Requires-Dist: {req}\n" for req in requirements)
    (directory / "METADATA").write_text(body, encoding="utf-8")


def test_installed_graph_and_ambiguity(tmp_path):
    package(tmp_path, "root-app", "1.0", ["middle>=1", "missing", "optional; extra == 'dev'"])
    package(tmp_path, "middle", "1.2", ["leaf>=2", "conflict"])
    package(tmp_path, "leaf", "1.0")
    package(tmp_path, "conflict", "1.0")
    package(tmp_path, "conflict", "2.0")
    inventory, findings, warnings = audit_installed_inventory(tmp_path)
    assert not findings
    assert warnings and inventory["ambiguous_packages"] == ["conflict"]
    states = {(edge["from"], edge["to"]): edge["state"] for edge in inventory["edges"]}
    assert states == {
        ("root-app", "middle"): "satisfied", ("root-app", "missing"): "missing",
        ("root-app", "optional"): "conditional", ("middle", "leaf"): "version-mismatch",
        ("middle", "conflict"): "ambiguous",
    }


def test_cli_installed_inventory_export(tmp_path):
    site = tmp_path / "metadata"
    site.mkdir()
    package(site, "demo-package", "1.2.3")
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    output = tmp_path / "report.json"
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(target), "--static-only", "--installed-dependencies", str(site), "--json", str(output)])
    assert exc.value.code == 0
    assert json.loads(output.read_text())["dependency_inventory"]["packages"] == [{"name": "demo-package", "version": "1.2.3"}]
