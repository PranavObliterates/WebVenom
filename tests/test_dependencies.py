from security_scanner.analyzers.a06_vulnerable_components import scan_dependency_manifests, scan_osv_advisories
from security_scanner.models.finding import VulnerabilityType
from unittest.mock import patch


def test_unpinned_requirements_are_reported(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("flask\nrequests==2.32.0\n", encoding="utf-8")

    findings = scan_dependency_manifests(str(tmp_path))

    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.UNPINNED_DEPENDENCY
    assert findings[0].file == str(manifest)


def test_dependency_scan_skips_virtual_environments(tmp_path):
    ignored = tmp_path / ".venv"
    ignored.mkdir()
    (ignored / "requirements.txt").write_text("bad-package\n", encoding="utf-8")

    assert scan_dependency_manifests(str(tmp_path)) == []


def test_pyproject_exact_pin_and_range_are_distinguished(tmp_path):
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text(
        '[project]\ndependencies = ["safe-lib==1.2.3", "loose-lib>=2.0", "wildcard-lib==2.3.*"]\n',
        encoding="utf-8",
    )

    findings = scan_dependency_manifests(str(tmp_path))

    assert len(findings) == 2
    snippets = " ".join(f.code_snippet for f in findings)
    assert "loose-lib" in snippets
    assert "wildcard-lib" in snippets


def test_wildcard_pin_not_queried_as_pinned_in_osv(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("wildcard-pkg==1.2.*\npinned-pkg===2.0.1\n", encoding="utf-8")

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"vulns": []}

    with patch("requests.post", return_value=Response()) as post:
        findings, warnings = scan_osv_advisories(str(tmp_path))

    assert not warnings
    assert findings == []
    post.assert_called_once()
    assert post.call_args.kwargs["json"]["package"]["name"] == "pinned-pkg"
    assert post.call_args.kwargs["json"]["version"] == "2.0.1"


def test_pipfile_comments_and_inline_tables_parsed_cleanly(tmp_path):
    pipfile = tmp_path / "Pipfile"
    pipfile.write_text(
        "[packages] # production deps\n"
        "# commented-pkg = '*'\n"
        "pinned = '==1.2.3'\n"
        'table_pinned = {version = "==2.0.0", extras = ["standard"]}\n'
        'unpinned = ">=1.0"\n',
        encoding="utf-8",
    )

    findings = scan_dependency_manifests(str(tmp_path))
    assert len(findings) == 1
    assert "unpinned" in findings[0].explanation

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"vulns": []}

    with patch("requests.post", return_value=Response()) as post:
        scan_osv_advisories(str(tmp_path))
    queried = {c.kwargs["json"]["package"]["name"]: c.kwargs["json"]["version"] for c in post.call_args_list}
    assert queried == {"pinned": "1.2.3", "table_pinned": "2.0.0"}


def test_osv_query_reports_advisory_for_pinned_package(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo-package==1.2.3\n", encoding="utf-8")

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"vulns": [{"id": "OSV-TEST-1", "severity": [{"score": "8.0"}]}]}

    with patch("requests.post", return_value=Response()) as post:
        findings, warnings = scan_osv_advisories(str(tmp_path))

    post.assert_called_once()
    assert not warnings
    assert len(findings) == 1
    assert findings[0].vuln_type == VulnerabilityType.DEPENDENCY_VULNERABILITY
    assert findings[0].severity.value == "HIGH"


def test_osv_query_parses_cvss_vector_with_database_specific_severity(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo-package==1.2.3\n", encoding="utf-8")

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "vulns": [{
                    "id": "GHSA-TEST-999",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                    "database_specific": {"severity": "CRITICAL"},
                }]
            }

    with patch("requests.post", return_value=Response()):
        findings, warnings = scan_osv_advisories(str(tmp_path))

    assert not warnings
    assert len(findings) == 1
    assert findings[0].severity.value == "CRITICAL"
