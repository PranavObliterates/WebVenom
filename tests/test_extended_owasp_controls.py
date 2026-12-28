"""Positive and negative controls for the bounded additions."""
import pytest
from security_scanner.analyzers import analyze_route
from security_scanner.analyzers.a06_vulnerable_components import audit_dependencies
from security_scanner.core.source_scan import scan_source
from security_scanner.models.owasp import cwe_coverage, category_for
from security_scanner.models.scan_result import ScanResult


@pytest.mark.parametrize("rule,source,safe", [
    ("WV-TLS-001", "import requests as r\nr.get(url, verify=False)", "import requests as r\nr.get(url, verify=True)"),
    ("WV-XML-001", "from lxml import etree\netree.XMLParser(resolve_entities=True)", "from lxml import etree\netree.XMLParser(resolve_entities=False)"),
    ("WV-CRYPTO-PRNG-001", "import random\nreset_token = random.randint(0, 9)", "import random\nscore = random.randint(0, 9)"),
    ("WV-CRYPTO-ECB-001", "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)", "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_GCM)"),
    ("WV-DESER-EXT-001", "import torch\ntorch.load(path, weights_only=False)", "import torch\ntorch.load(path, weights_only=True)"),
    ("WV-JWT-EXP-001", "import jwt\njwt.decode(token, key, options={'verify_exp':False})", "import jwt\njwt.decode(token, key, options={'verify_exp':True})"),
    ("WV-LOG-SECRET-001", "import logging\nlogging.info(request.headers.get('Authorization'))", "import logging\nlogging.info('redacted')"),
    ("WV-EXC-002", "def authenticate():\n    try:\n        check()\n    except Exception:\n        pass", "def authenticate():\n    try:\n        check()\n    except Exception:\n        return False"),
])
def test_rule_pairs(rule, source, safe):
    assert any(f.rule_id == rule for f in analyze_route("/", "app.py", source))
    assert not any(f.rule_id == rule for f in analyze_route("/", "app.py", safe))


def test_xml_and_tls_official_classification():
    xml = analyze_route("/", "a.py", "from lxml import etree\netree.XMLParser(resolve_entities=True)")[0]
    tls = analyze_route("/", "a.py", "import requests\nrequests.get(url, verify=False)")[0]
    assert category_for(xml).startswith("A02:2025")
    assert category_for(tls).startswith("A07:2025")


def test_dependency_transport_option(tmp_path):
    (tmp_path / "requirements.txt").write_text("--index-url http://example.invalid/simple\ndemo==1.0\n", encoding="utf-8")
    found, warnings = audit_dependencies(str(tmp_path))
    assert not warnings
    assert any(f.rule_id == "WV-SUPPLY-INDEX-001" for f in found)


def test_template_scope_and_comment_controls(tmp_path):
    path = tmp_path / "page.html"
    path.write_text("{# {{ comment|safe }} #}\n{{ title }}\n{{ content|safe }}\n{% autoescape off %}", encoding="utf-8")
    result = scan_source(str(path))
    assert not result.incomplete
    assert result.scan_modes == ["templates"]
    assert [f.line for f in result.findings] == [3, 4]
    assert all(f.rule_id == "WV-XSS-TEMPLATE-001" for f in result.findings)


def test_published_cwe_register_is_not_detector_coverage():
    result = ScanResult("test", scan_modes=["sast"])
    rows = cwe_coverage(result)
    assert len(rows) == len({r["cwe"] for r in rows}) == 249
    assert len({r["category"] for r in rows}) == 10
    assert next(r for r in rows if r["cwe"] == "CWE-611")["state"] == "attempted"
    assert next(r for r in rows if r["cwe"] == "CWE-639")["state"] == "unsupported"
