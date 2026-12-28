"""Actual browser safety tests against exclusively local synthetic servers."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import threading
from urllib.parse import urlparse

import pytest

from security_scanner.dynamic.remote import scan_remote_url


@contextmanager
def server(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        thread.join(timeout=2)
        httpd.server_close()


def test_browser_budget_scope_redirect_and_mutation():
    pytest.importorskip("playwright")
    observed = []
    outside = []

    class Foreign(BaseHTTPRequestHandler):
        def do_GET(self):
            outside.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    with server(Foreign) as (_, foreign_url):
        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                observed.append(("GET", self.path))
                path = urlparse(self.path).path
                if path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", foreign_url + "/redirected")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = (
                    f'<html><div id="out"></div><img src="{foreign_url}/image">'
                    '<img src="/redirect"><script>'
                    'document.getElementById("out").innerHTML = new URLSearchParams(location.search).get("pysecure_browser");'
                    'fetch("/mutation", {method:"POST",body:"synthetic"}).catch(()=>{});'
                    '</script></html>'
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                observed.append(("POST", self.path))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        with server(Target) as (_, target_url):
            result = scan_remote_url(target_url, max_pages=1, max_depth=0,
                                     max_requests=5, delay=0.1, browser=True)
    if not result.browser_pages_tested and os.environ.get("WEBVENOM_REQUIRE_BROWSER") != "1":
        pytest.skip("Optional Chromium unavailable")
    assert result.browser_pages_tested == 1, result.warnings
    assert any(f.rule_id == "PYSEC-DAST-003" and f.status == "potential" for f in result.findings)
    assert not outside
    assert all(method == "GET" for method, _ in observed)
    assert len(observed) == result.requests_attempted <= 5

def test_browser_decoded_resource_limit():
    pytest.importorskip("playwright")
    import gzip
    import warnings

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            if urlparse(self.path).path == "/large":
                body = gzip.compress(b"A" * (1024 * 1024 + 1))
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Type", "application/octet-stream")
            else:
                body = b'<html><img src="/large"><div>bounded</div></html>'
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with warnings.catch_warnings():
        with server(Target) as (_, target_url):
            result = scan_remote_url(target_url, max_pages=1, max_depth=0,
                                     max_requests=5, delay=0.1, browser=True)
    if not result.browser_pages_tested and os.environ.get("WEBVENOM_REQUIRE_BROWSER") != "1":
        pytest.skip("Optional Chromium unavailable")
    assert result.browser_pages_tested == 1, result.warnings
    assert result.incomplete
    assert any("Browser resource exceeded" in warning for warning in result.warnings)
    assert result.requests_attempted <= 5

def test_discovered_query_reflection_and_baseline_control():
    from urllib.parse import parse_qs

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            query = parse_qs(urlparse(self.path).query)
            reflected = query.get("q", [""])[0]
            # Static marker deliberately appears in the baseline, independent
            # of requests, and must not qualify as a reflected input.
            body = ("<html>pysecure-canary-9f31 " + reflected + "</html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with server(Target) as (_, url):
        static = scan_remote_url(url, max_pages=1, max_depth=0, max_requests=3, delay=0.1, active=True)
        assert not any(f.rule_id == "PYSEC-DAST-001" for f in static.findings)
        dynamic = scan_remote_url(url + "/?q=seed", max_pages=1, max_depth=0, max_requests=3, delay=0.1, active=True)
        assert any(f.rule_id == "PYSEC-DAST-001" and f.code_snippet == "Reflected query parameter: q" for f in dynamic.findings)
        assert dynamic.requests_attempted == 2


def test_browser_new_sinks_and_static_marker_negative():
    pytest.importorskip("playwright")

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            body = (
                '<html><div id="out"></div><div id="fixed"></div><script>'
                'const value = new URLSearchParams(location.search).get("pysecure_browser") || "";'
                'document.getElementById("fixed").innerHTML = "pysecure-canary-9f31";'
                'document.getElementById("out").outerHTML = value;'
                'document.createRange().createContextualFragment(value);'
                'new DOMParser().parseFromString(value, "text/html");'
                '</script></html>'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with server(Target) as (_, url):
        result = scan_remote_url(url, max_pages=1, max_depth=0, max_requests=5, delay=0.1, browser=True)
    if not result.browser_pages_tested and os.environ.get("WEBVENOM_REQUIRE_BROWSER") != "1":
        pytest.skip("Optional Chromium unavailable")
    assert result.browser_pages_tested == 1, result.warnings
    observed = {f.code_snippet for f in result.findings if f.rule_id == "PYSEC-DAST-003"}
    assert observed == {"Canary reached outerHTML", "Canary reached createContextualFragment", "Canary reached DOMParser.parseFromString"}
