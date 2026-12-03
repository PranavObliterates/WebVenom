"""Performance and regression tests for WebVenom SAST and core scanning."""
import inspect
import time
from unittest.mock import patch

from security_scanner import scan_app
from security_scanner.analyzers import (
    CommandInjectionAnalyzer,
    DeserializationAnalyzer,
    JWTAnalyzer,
    OpenRedirectAnalyzer,
    PathTraversalAnalyzer,
    SecretsAnalyzer,
    SQLInjectionAnalyzer,
    SSRFAnalyzer,
    SSTIAnalyzer,
    WeakCryptoAnalyzer,
    XSSAnalyzer,
    analyze_route,
)
from security_scanner.analyzers.a06_vulnerable_components import (
    audit_dependencies,
    scan_dependency_manifests,
    scan_osv_advisories,
)
from security_scanner.core.route_discovery import discover_flask_routes
from security_scanner.core.scanner import _deduplicate
from security_scanner.models.finding import VulnerabilityType


def _run_individual_analyzers(endpoint: str, file_path: str, source: str):
    """Run all 11 individual analyzer classes for ground-truth comparison."""
    classes = (
        SQLInjectionAnalyzer,
        XSSAnalyzer,
        SecretsAnalyzer,
        SSTIAnalyzer,
        DeserializationAnalyzer,
        CommandInjectionAnalyzer,
        PathTraversalAnalyzer,
        SSRFAnalyzer,
        WeakCryptoAnalyzer,
        OpenRedirectAnalyzer,
        JWTAnalyzer,
    )
    findings = []
    for cls in classes:
        findings.extend(cls(endpoint, file_path, source).analyze())
    return findings


def test_analyze_route_matches_individual_analyzers():
    """Single-pass analyze_route must produce identical findings to all 11 analyzers."""
    samples = [
        (
            "/sqli",
            """
            def sqli_view():
                uid = request.args.get("id")
                q = f"SELECT * FROM users WHERE id = {uid}"
                return q
            """,
        ),
        (
            "/xss-ssti",
            """
            def ssti_view():
                name = request.args.get("name", "")
                return render_template_string(f"<h1>{name}</h1>")
            """,
        ),
        (
            "/multi",
            """
            def multi_view():
                import hashlib, hmac, os, pickle, requests
                db_password = "password123"
                cmd = request.form.get("cmd")
                os.system(cmd)
                url = request.args.get("url")
                requests.get(url)
                next_url = request.args.get("next")
                h = hashlib.md5(cmd.encode()).hexdigest()
                obj = pickle.loads(request.data)
                token_data = jwt.decode(cmd, "hardcoded-jwt-secret", verify=False)
                with open(cmd) as f:
                    return redirect(next_url)
            """,
        ),
        (
            "/safe",
            """
            def safe_view():
                from markupsafe import escape
                uid = int(request.args.get("id", "0"))
                safe_term = escape(request.args.get("q", ""))
                return f"<h1>{safe_term}</h1>"
            """,
        ),
    ]

    for endpoint, src in samples:
        combined = _deduplicate(analyze_route(endpoint, "app.py", src))
        individual = _deduplicate(_run_individual_analyzers(endpoint, "app.py", src))
        assert [(f.vuln_type, f.line, f.code_snippet, f.severity) for f in combined] == [
            (f.vuln_type, f.line, f.code_snippet, f.severity) for f in individual
        ]


def test_user_input_name_chained_and_sanitized_edges():
    """Cached pre-scan in BaseAnalyzer preserves chained and safe-attribute rules."""
    code = """
def handler():
    a = b = request.path
    c = d = request.args.get("x")
    e = int(request.args.get("n"))
    return a, b, c, d, e
"""
    analyzer = SQLInjectionAnalyzer("/edge", "test.py", code)
    assert analyzer._is_user_input_name("a") is False
    assert analyzer._is_user_input_name("b") is False
    assert analyzer._is_user_input_name("c") is True
    assert analyzer._is_user_input_name("d") is True
    assert analyzer._is_user_input_name("e") is False


def test_dedent_ast_cache_shared_across_indentation():
    """Differently indented copies of the same code share the parsed AST."""
    a1 = SQLInjectionAnalyzer("/a", "app.py", '    x = request.args.get("x")')
    a2 = XSSAnalyzer("/b", "app.py", 'x = request.args.get("x")')
    assert a1._tree is a2._tree


def test_route_discovery_matches_inspect_getsource(tmp_path):
    """Cached line-block route discovery matches inspect.getsource exactly."""
    app_file = tmp_path / "sample_flask.py"
    app_file.write_text(
        '''import functools
from flask import Flask, request

app = Flask(__name__)

def wrap(fn):
    @functools.wraps(fn)
    def inner(*a, **kw):
        return fn(*a, **kw)
    return inner

@app.route(
    "/multi-line",
    methods=["GET", "POST"],
)
def multi_line():
    return request.args.get("q", "")

@app.route("/wrapped")
@wrap
def wrapped_route():
    return "ok"
''',
        encoding="utf-8",
    )

    import importlib.util

    spec = importlib.util.spec_from_file_location("tmp_sample_flask", str(app_file))
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)

    routes = discover_flask_routes(mod.app, skip_third_party_source=True)
    assert len(routes) == 2
    for route in routes:
        expected = inspect.getsource(route.view_function)
        assert route.source_code == expected


def test_multi_route_sast_scan_speed_and_accuracy(tmp_path):
    """Scanning a 60-route Flask app should be fast and detect all expected vulnerabilities."""
    lines = [
        "from flask import Flask, request\n",
        'app = Flask("perf_60")\n',
        'app.secret_key = "a" * 32\n',
    ]
    for i in range(60):
        if i % 4 == 0:
            lines.append(
                f'@app.route("/r{i}")\n'
                f"def view_{i}():\n"
                f'    uid = request.args.get("id", "1")\n'
                f'    return f"SELECT * FROM t WHERE id = {{uid}}"\n\n'
            )
        elif i % 4 == 1:
            lines.append(
                f'@app.route("/r{i}")\n'
                f"def view_{i}():\n"
                f'    name = request.args.get("name", "")\n'
                f'    return f"<h1>Hello {{name}}</h1>"\n\n'
            )
        else:
            lines.append(
                f'@app.route("/r{i}")\n'
                f"def view_{i}():\n"
                f'    return "ok_{i}"\n\n'
            )

    app_file = tmp_path / "app60.py"
    app_file.write_text("".join(lines), encoding="utf-8")

    import importlib.util

    spec = importlib.util.spec_from_file_location("tmp_perf_60", str(app_file))
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)

    t0 = time.perf_counter()
    cold_result = scan_app(mod.app, dynamic=False)
    cold_elapsed = time.perf_counter() - t0

    t1 = time.perf_counter()
    warm_result = scan_app(mod.app, dynamic=False)
    warm_elapsed = time.perf_counter() - t1

    assert cold_result.routes_scanned == 60
    sqli = [f for f in cold_result.findings if f.vuln_type == VulnerabilityType.SQL_INJECTION]
    xss = [f for f in cold_result.findings if f.vuln_type == VulnerabilityType.XSS]
    assert len(sqli) == 15
    assert len(xss) == 15
    assert len(warm_result.findings) == len(cold_result.findings)
    assert cold_elapsed < 1.0, f"Cold 60-route SAST scan took {cold_elapsed:.3f}s"
    assert warm_elapsed < 0.1, f"Warm 60-route SAST scan took {warm_elapsed:.3f}s"


def test_large_route_count_exceeding_lru_cache():
    """Scanning >128 unique routes works accurately without cache-eviction regressions."""
    findings_total = 0
    for i in range(160):
        src = f'uid_{i} = request.args.get("id")\nq = f"SELECT * FROM t_{i} WHERE id = {{uid_{i}}}"\n'
        findings_total += len(analyze_route(f"/r{i}", "big.py", src))
    assert findings_total == 160


def test_parallel_osv_and_single_walk_dependency_audit(tmp_path):
    """audit_dependencies walks once and scan_osv_advisories deduplicates & parallelizes."""
    req = tmp_path / "requirements.txt"
    req_lines = [f"pkg-{i}==1.0.{i}\n" for i in range(8)]
    req_lines.append("pkg-0==1.0.0\n")  # duplicate should trigger single OSV query
    req_lines.append("unpinned-lib\n")
    req.write_text("".join(req_lines), encoding="utf-8")

    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"vulns": [{"id": "OSV-PERF-1", "severity": [{"score": "7.5"}]}]}

    calls = []

    def slow_post(*args, **kwargs):
        calls.append(kwargs.get("json", {}).get("package", {}).get("name"))
        time.sleep(0.05)
        return FakeResp()

    with patch("requests.post", side_effect=slow_post):
        t0 = time.perf_counter()
        osv_findings, osv_warnings = scan_osv_advisories(str(tmp_path))
        elapsed = time.perf_counter() - t0

        audit_findings, audit_warnings = audit_dependencies(str(tmp_path), osv_lookup=True)

    assert not osv_warnings
    assert not audit_warnings
    assert len(calls) == 16  # 8 unique per call x 2 calls (deduped pkg-0)
    assert len(osv_findings) == 9  # all 9 pinned occurrences reported
    assert elapsed < 0.35, f"Parallel OSV lookup should beat sequential 8*50ms=0.40s, took {elapsed:.3f}s"

    manifest_only = scan_dependency_manifests(str(tmp_path))
    assert len(manifest_only) == 1
    assert len(audit_findings) == len(manifest_only) + len(osv_findings)
