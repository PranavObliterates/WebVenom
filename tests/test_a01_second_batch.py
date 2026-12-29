"""Synthetic source controls: no archive extraction or target code execution."""
import json
import pytest
from pypdf import PdfReader
from security_scanner.analyzers import analyze_route
from security_scanner.core.source_scan import scan_source
from security_scanner.models.owasp import category_for, coverage_matrix, cwe_coverage
from security_scanner.reporting.json_report import generate_json_report
from security_scanner.reporting.html_report import generate_html_report
from security_scanner.reporting.pdf_report import save_pdf_report
from security_scanner.reporting.sarif_report import generate_sarif_report

MARKER = "ghp_" + "A" * 36  # Deliberately synthetic, never submitted to a provider.
TAR = "import tarfile as tf\nwith tf.open('sample.tar') as archive:\n    archive.extractall(filter='fully_trusted')"


@pytest.mark.parametrize("rule,cwe,source,safe,ambiguous", [
    ("WV-A01-SENDPRIVATE-001", "CWE-552",
     "from flask import send_file as serve\nserve('private/credentials.json')",
     "from flask import send_file as serve\nserve('public/style.css')",
     "from flask import send_file as serve\nserve = custom\nserve('credentials.json')"),
    ("WV-A01-TARLINK-001", "CWE-59", TAR, TAR.replace("fully_trusted", "data"),
     TAR.replace("    archive.extractall", "    archive = other\n    archive.extractall")),
    ("WV-A01-COMMENT-001", "CWE-615", "# token: " + MARKER,
     "# token: PLACEHOLDER", "text = " + repr("# token: " + MARKER)),
])
def test_positive_negative_ambiguity(rule, cwe, source, safe, ambiguous):
    found = [f for f in analyze_route("/", "app.py", source) if f.rule_id == rule]
    assert len(found) == 1
    assert found[0].cwe == cwe and found[0].status == "potential"
    assert category_for(found[0], "2025").startswith("A01:2025")
    assert category_for(found[0], "2021").startswith("A01:2021")
    assert MARKER not in repr(found[0])
    for control in (safe, ambiguous):
        assert not any(f.rule_id == rule for f in analyze_route("/", "app.py", control))


def test_tar_unrelated_binding_and_delayed_call():
    for source in (TAR.replace("import tarfile", "import other"),
                   TAR.replace("    archive.extractall", "    check(archive)\n    archive.extractall")):
        assert not any(f.rule_id == "WV-A01-TARLINK-001" for f in analyze_route("/", "app.py", source))



TEMPDIR = "import os as system\nimport tempfile as temp\nsystem.chmod('/fixture/shared', 0o777)\nfd = temp.mkstemp(dir='/fixture/shared')"
TEMP_RULE = "WV-A01-TEMPDIR-001"


@pytest.mark.parametrize("source", [
    TEMPDIR,
    TEMPDIR.replace("fd = temp.mkstemp", "fd = temp.NamedTemporaryFile"),
    "from os import chmod\nfrom tempfile import mkstemp\nchmod('/fixture/shared', 0o703)\nmkstemp(dir='/fixture/shared')",
])
def test_insecure_temp_directory_positive(source):
    matches = [f for f in analyze_route("/", "app.py", source) if f.rule_id == TEMP_RULE]
    assert len(matches) == 1
    assert matches[0].cwe == "CWE-379" and matches[0].status == "potential"
    assert category_for(matches[0], "2025").startswith("A01:2025")
    assert category_for(matches[0], "2021").startswith("A01:2021")


@pytest.mark.parametrize("source", [
    TEMPDIR.replace("0o777", "0o700"),
    TEMPDIR.replace("0o777", "0o1777"),
    TEMPDIR.replace("0o777", "0o775"),
    TEMPDIR.replace("0o777", "mode"),
    TEMPDIR.replace("dir='/fixture/shared'", "dir='/fixture/other'"),
    TEMPDIR.replace("dir='/fixture/shared'", "dir=directory"),
    TEMPDIR.replace("fd = ", "system.chmod('/fixture/shared', 0o700)\nfd = "),
    TEMPDIR.replace("fd = ", "temp = custom\nfd = "),
    TEMPDIR.replace("system.chmod", "system = custom\nsystem.chmod"),
    TEMPDIR.replace("import tempfile as temp", "import other as temp"),
    TEMPDIR.replace("system.chmod", "system.mkdir"),
    TEMPDIR.replace("dir='/fixture/shared'", "dir='/fixture/shared', **options"),
    TEMPDIR.replace("fd = ", "if enabled:\n    fd = "),
])
def test_insecure_temp_directory_negative_or_ambiguous(source):
    assert not any(f.rule_id == TEMP_RULE for f in analyze_route("/", "app.py", source))



DEFAULTPERM = "import os as system\nsystem.umask(0o022)\nwith open('/fixture/private/credentials.json', 'x') as handle:\n    pass"
DEFAULT_RULE = "WV-A01-DEFAULTPERM-001"


@pytest.mark.parametrize("source", [
    DEFAULTPERM,
    "from os import umask\nfrom io import open as create\numask(0)\nhandle = create('private.key', 'xb')",
    "import os\nimport builtins as bi\nos.umask(0o004)\nbi.open('.env', 'xt')",
])
def test_default_permissions_positive(source):
    matches = [f for f in analyze_route("/", "app.py", source) if f.rule_id == DEFAULT_RULE]
    assert len(matches) == 1
    assert matches[0].cwe == "CWE-276" and matches[0].status == "potential"
    assert category_for(matches[0], "2025").startswith("A01:2025")
    assert category_for(matches[0], "2021").startswith("A01:2021")


@pytest.mark.parametrize("source", [
    DEFAULTPERM.replace("0o022", "0o077"),
    DEFAULTPERM.replace("0o022", "0o006"),
    DEFAULTPERM.replace("0o022", "mask"),
    DEFAULTPERM.replace("0o022", "True"),
    DEFAULTPERM.replace("0o022", "0o1000"),
    DEFAULTPERM.replace("credentials.json", "public.txt"),
    DEFAULTPERM.replace("'x'", "'w'"),
    DEFAULTPERM.replace("'x'", "'r'"),
    DEFAULTPERM.replace("'x'", "'x', opener=custom"),
    DEFAULTPERM.replace("'x'", "'x', **options"),
    DEFAULTPERM.replace("with open", "open = custom\nwith open"),
    DEFAULTPERM.replace("system.umask", "system = custom\nsystem.umask"),
    DEFAULTPERM.replace("with open", "system.umask(0o077)\nwith open"),
    DEFAULTPERM.replace("with open", "unknown()\nwith open"),
    DEFAULTPERM.replace("import os as system", "import other as system"),
    DEFAULTPERM.replace("'/fixture/private/credentials.json'", "path"),
    DEFAULTPERM.replace("/fixture/private/", "/fixture/../private/"),
])
def test_default_permissions_negative_or_ambiguous(source):
    assert not any(f.rule_id == DEFAULT_RULE for f in analyze_route("/", "app.py", source))


def test_all_formats_and_coverage(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    source = tmp_path / "app.py"
    source.write_text(TAR + "\nfrom flask import send_file\nsend_file('credentials.json')\n# token: " + MARKER + "\n" + TEMPDIR + "\n" + DEFAULTPERM.replace("system", "mask_os"), encoding="utf-8")
    result = scan_source(str(source))
    expected = {"WV-A01-SENDPRIVATE-001", "WV-A01-TARLINK-001", "WV-A01-COMMENT-001", TEMP_RULE, DEFAULT_RULE}
    assert expected <= {f.rule_id for f in result.findings}
    data = generate_json_report(result)
    html = generate_html_report(result)
    sarif = json.dumps(generate_sarif_report(result))
    path = tmp_path / "report.pdf"
    save_pdf_report(result, str(path))
    pdf = "\n".join(p.extract_text() or "" for p in PdfReader(path).pages)
    for output in (data, html, sarif, pdf):
        assert MARKER not in output
        for rule in expected:
            assert rule in output
    rows = {r["cwe"]: r for r in cwe_coverage(result)}
    for cwe in ("CWE-59", "CWE-552", "CWE-615", "CWE-379", "CWE-276"):
        assert rows[cwe]["state"] == "attempted" and rows[cwe]["findings"] == 1
    historical = {22, 59, 200, 219, 352, 377, 548, 552, 601, 615, 732, 862, 918, 1275}
    available = {int(r["cwe"].split("-")[1]) for r in rows.values()
                 if r["category"].startswith("A01:2025") and r["candidate_modes"]}
    assert historical | {379, 276} <= available
    assert all(r["category"].startswith("A01:2025") for r in coverage_matrix(result) if r["cwe"] in ("CWE-59", "CWE-552", "CWE-615", "CWE-379", "CWE-276"))
