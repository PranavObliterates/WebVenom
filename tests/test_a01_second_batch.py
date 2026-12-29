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
    TEMPDIR.replace("/fixture/shared", "/fixture/\\x00shared"),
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



RELATIVE = "import os as guard_os\nfrom flask import request as req\nname = req.args.get('file')\nif not guard_os.path.isabs(name):\n    open(guard_os.path.join('/fixture/base', name), 'r')"
ABSOLUTE = RELATIVE.replace("not guard_os.path.isabs(name)", "'..' not in name")
PATH_RULES = {"WV-A01-RELATIVE-001", "WV-A01-ABSOLUTE-001"}


@pytest.mark.parametrize("source,rule,cwe", [
    (RELATIVE, "WV-A01-RELATIVE-001", "CWE-23"),
    (ABSOLUTE, "WV-A01-ABSOLUTE-001", "CWE-36"),
    (RELATIVE.replace("import os as guard_os", "import posixpath as guard_os").replace("guard_os.path.", "guard_os."),
     "WV-A01-RELATIVE-001", "CWE-23"),
])
def test_specific_path_guard_positive(source, rule, cwe):
    findings = analyze_route("/", "app.py", source)
    matches = [f for f in findings if f.rule_id in PATH_RULES]
    assert len(matches) == 1 and matches[0].rule_id == rule
    assert matches[0].cwe == cwe and matches[0].status == "potential"
    assert category_for(matches[0], "2025").startswith("A01:2025")
    assert category_for(matches[0], "2021").startswith("A01:2021")
    assert not any(f.cwe == "CWE-22" and f.line == matches[0].line for f in findings)


@pytest.mark.parametrize("source", [
    RELATIVE.replace("not guard_os.path.isabs(name)", "not guard_os.path.isabs(name) and '..' not in name"),
    ABSOLUTE.replace("'..' not in name", "'..' not in name and not guard_os.path.isabs(name)"),
    RELATIVE.replace("req.args.get('file')", "'fixture.txt'"),
    RELATIVE.replace("from flask import request", "from other import request"),
    RELATIVE.replace("name = req", "req = other\nname = req"),
    RELATIVE.replace("name = req", "guard_os = other\nname = req"),
    RELATIVE.replace("name = req", "open = other\nname = req"),
    RELATIVE.replace("name = req", "guard_os.path.join = custom\nname = req"),
    RELATIVE.replace("'/fixture/base'", "directory"),
    RELATIVE.replace("'/fixture/base'", "'/'"),
    RELATIVE.replace("'/fixture/base'", "'/fixture/../base'"),
    RELATIVE.replace("name), 'r'", "name), 'w'"),
    RELATIVE.replace("if not", "check(name)\nif not"),
    RELATIVE.replace("    open", "    check(name)\n    open"),
    RELATIVE.replace("name), 'r'", "name), 'r', opener=custom"),
])
def test_specific_path_guard_negative_or_ambiguous(source):
    assert not any(f.rule_id in PATH_RULES for f in analyze_route("/", "app.py", source))



RESPONSE_SECRET = "import os as config_os\nfrom flask import jsonify as reply\ndef view():\n    return reply(value=config_os.getenv('SECRET_KEY'))"
PUBLIC_SECRET = "import os as config_os\nwith open('static/settings.txt', 'w') as public_handle:\n    public_handle.write(config_os.environ['API_KEY'])"
EXPOSURE_RULES = {"WV-A01-RESPSECRET-001", "WV-A01-PUBLICSECRET-001"}


@pytest.mark.parametrize("source,rule,cwe", [
    (RESPONSE_SECRET, "WV-A01-RESPSECRET-001", "CWE-201"),
    (RESPONSE_SECRET.replace("value=config_os.getenv('SECRET_KEY')", "{'value': config_os.environ.get('DB_PASSWORD')}"),
     "WV-A01-RESPSECRET-001", "CWE-201"),
    (PUBLIC_SECRET, "WV-A01-PUBLICSECRET-001", "CWE-538"),
    (PUBLIC_SECRET.replace("config_os.environ['API_KEY']", "config_os.getenv('JWT_SECRET')"),
     "WV-A01-PUBLICSECRET-001", "CWE-538"),
])
def test_explicit_secret_exposure_positive(source, rule, cwe):
    matches = [f for f in analyze_route("/", "app.py", source) if f.rule_id in EXPOSURE_RULES]
    assert len(matches) == 1 and matches[0].rule_id == rule
    assert matches[0].cwe == cwe and matches[0].status == "potential"
    assert category_for(matches[0], "2025").startswith("A01:2025")
    assert category_for(matches[0], "2021").startswith("A01:2021")


@pytest.mark.parametrize("source", [
    RESPONSE_SECRET.replace("SECRET_KEY", "DISPLAY_NAME"),
    RESPONSE_SECRET.replace("config_os.getenv('SECRET_KEY')", "'redacted'"),
    RESPONSE_SECRET.replace("config_os.getenv('SECRET_KEY')", "redact(config_os.getenv('SECRET_KEY'))"),
    RESPONSE_SECRET.replace("from flask import", "from other import"),
    RESPONSE_SECRET.replace("def view():", "reply = custom\ndef view():"),
    RESPONSE_SECRET.replace("def view():", "config_os = custom\ndef view():"),
    RESPONSE_SECRET.replace("return reply", "reply"),
    RESPONSE_SECRET.replace("value=config_os.getenv('SECRET_KEY')", "**options"),
    RESPONSE_SECRET.replace("value=config_os.getenv('SECRET_KEY')", "{'v': config_os.getenv('SECRET_KEY'), 'v': 'redacted'}"),
    PUBLIC_SECRET.replace("static/", "private/"),
    PUBLIC_SECRET.replace("settings.txt", "credentials.json"),
    PUBLIC_SECRET.replace("'w'", "'r'"),
    PUBLIC_SECRET.replace("'w'", "'w', opener=custom"),
    PUBLIC_SECRET.replace("config_os.environ['API_KEY']", "redact(config_os.environ['API_KEY'])"),
    PUBLIC_SECRET.replace("API_KEY", "LANGUAGE"),
    PUBLIC_SECRET.replace("with open", "open = custom\nwith open"),
    PUBLIC_SECRET.replace("    public_handle.write", "    public_handle = other\n    public_handle.write"),
    PUBLIC_SECRET.replace("static/", "static/../private/"),
    PUBLIC_SECRET.replace("import os as config_os", "import other as config_os"),
])
def test_explicit_secret_exposure_negative_or_ambiguous(source):
    assert not any(f.rule_id in EXPOSURE_RULES for f in analyze_route("/", "app.py", source))



SYSTEMINFO = "import platform as hostinfo\nfrom flask import jsonify as reply\ndef diagnostic():\n    return reply(host=hostinfo.node())"
STORAGE = "import os as storage_os\nwith open('/fixture/private/state.txt', 'w') as storage_handle:\n    storage_handle.write(storage_os.getenv('API_KEY'))\nstorage_os.chmod('/fixture/private/state.txt', 0o644)"
RPC = "import os as rpc_os\nfrom xmlrpc.server import SimpleXMLRPCServer as Server\nrpc = Server(('127.0.0.1', 0))\nrpc.register_function(rpc_os.remove)"
FINAL_RULES = {"WV-A01-SYSTEMINFO-001", "WV-A01-STORAGESECRET-001", "WV-A01-RPCMETHOD-001"}


@pytest.mark.parametrize("source,rule,cwe", [
    (SYSTEMINFO, "WV-A01-SYSTEMINFO-001", "CWE-497"),
    (SYSTEMINFO.replace("host=hostinfo.node()", "{'host': hostinfo.uname()}"), "WV-A01-SYSTEMINFO-001", "CWE-497"),
    (STORAGE, "WV-A01-STORAGESECRET-001", "CWE-922"),
    (STORAGE.replace("0o644", "0o602"), "WV-A01-STORAGESECRET-001", "CWE-922"),
    (RPC, "WV-A01-RPCMETHOD-001", "CWE-749"),
    (RPC.replace("rpc_os.remove)", "rpc_os.unlink, 'fixture_method')"), "WV-A01-RPCMETHOD-001", "CWE-749"),
])
def test_final_a01_positive(source, rule, cwe):
    findings = analyze_route("/", "app.py", source)
    matches = [f for f in findings if f.rule_id in FINAL_RULES]
    assert len(matches) == 1 and matches[0].rule_id == rule
    assert matches[0].cwe == cwe and matches[0].status == "potential"
    assert category_for(matches[0], "2025").startswith("A01:2025")
    assert category_for(matches[0], "2021").startswith("A01:2021")


@pytest.mark.parametrize("source", [
    SYSTEMINFO.replace("hostinfo.node()", "'healthy'"),
    SYSTEMINFO.replace("hostinfo.node()", "redact(hostinfo.node())"),
    SYSTEMINFO.replace("hostinfo.node()", "hostinfo.node(unknown)"),
    SYSTEMINFO.replace("import platform", "import custom"),
    SYSTEMINFO.replace("def diagnostic():", "reply = custom\ndef diagnostic():"),
    SYSTEMINFO.replace("def diagnostic():", "hostinfo.node = custom\ndef diagnostic():"),
    SYSTEMINFO.replace("return reply", "reply"),
    STORAGE.replace("0o644", "0o600"),
    STORAGE.replace("0o644", "mode"),
    STORAGE.replace("0o644", "True"),
    STORAGE.replace("'/fixture/private/state.txt', 0o644", "'/fixture/private/other.txt', 0o644"),
    STORAGE.replace("storage_os.chmod", "check()\nstorage_os.chmod"),
    STORAGE.replace("API_KEY", "LANGUAGE"),
    STORAGE.replace("storage_os.getenv('API_KEY')", "protect(storage_os.getenv('API_KEY'))"),
    STORAGE.replace("with open", "open = custom\nwith open"),
    STORAGE.replace("import os", "import custom"),
    STORAGE.replace("/fixture/private/", "/fixture/static/"),
    STORAGE.replace("state.txt", "private.key"),
    RPC.replace("rpc_os.remove", "safe_wrapper"),
    RPC.replace("from xmlrpc.server", "from other"),
    RPC.replace("rpc = Server", "Server = custom\nrpc = Server"),
    RPC.replace("rpc.register_function", "rpc = other\nrpc.register_function"),
    RPC.replace("rpc.register_function", "check()\nrpc.register_function"),
    RPC.replace("rpc.register_function", "rpc.register_function = custom\nrpc.register_function"),
    RPC.replace("rpc_os.remove", "rpc_os.getcwd"),
    RPC.replace("('127.0.0.1', 0)", "address"),
    RPC.replace("('127.0.0.1', 0)", "('127.0.0.1', 0), requestHandler=custom"),
])
def test_final_a01_negative_or_ambiguous(source):
    assert not any(f.rule_id in FINAL_RULES for f in analyze_route("/", "app.py", source))


def test_all_formats_and_coverage(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    source = tmp_path / "app.py"
    source.write_text(TAR + "\nfrom flask import send_file\nsend_file('credentials.json')\n# token: " + MARKER + "\n" + TEMPDIR + "\n" + DEFAULTPERM.replace("system", "mask_os") + "\n" + RELATIVE + "\n" + ABSOLUTE + "\n" + RESPONSE_SECRET + "\n" + PUBLIC_SECRET + "\n" + SYSTEMINFO + "\n" + STORAGE + "\n" + RPC, encoding="utf-8")
    result = scan_source(str(source))
    expected = {"WV-A01-SENDPRIVATE-001", "WV-A01-TARLINK-001", "WV-A01-COMMENT-001", TEMP_RULE, DEFAULT_RULE} | PATH_RULES | EXPOSURE_RULES | FINAL_RULES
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
    for cwe in ("CWE-59", "CWE-552", "CWE-615", "CWE-379", "CWE-276", "CWE-23", "CWE-36", "CWE-201", "CWE-538", "CWE-497", "CWE-749", "CWE-922"):
        assert rows[cwe]["state"] == "attempted" and rows[cwe]["findings"] == 1
    historical = {22, 59, 200, 219, 352, 377, 548, 552, 601, 615, 732, 862, 918, 1275}
    available = {int(r["cwe"].split("-")[1]) for r in rows.values()
                 if r["category"].startswith("A01:2025") and r["candidate_modes"]}
    assert historical | {379, 276, 23, 36, 201, 538, 497, 749, 922} <= available
    assert all(r["category"].startswith("A01:2025") for r in coverage_matrix(result) if r["cwe"] in ("CWE-59", "CWE-552", "CWE-615", "CWE-379", "CWE-276", "CWE-23", "CWE-36", "CWE-201", "CWE-538", "CWE-497", "CWE-749", "CWE-922"))
