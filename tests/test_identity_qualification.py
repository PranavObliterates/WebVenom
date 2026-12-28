"""Authenticated and anonymous identity checks with local synthetic fixtures."""
import json
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import urlparse

import pytest

from security_scanner.dynamic.remote import scan_remote_url
@contextmanager
def server(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    try:
        yield httpd, f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        worker.join(timeout=2)
        httpd.server_close()


def test_identity_and_protected_markers(tmp_path):
    observed = []

    class Target(BaseHTTPRequestHandler):
        def reply(self, status, body=b"", cookie=False):
            self.send_response(status)
            if cookie:
                self.send_header("Set-Cookie", "auth=ok; Path=/; HttpOnly")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            observed.append(self.path)
            self.reply(200, b"login", cookie=True)

        def do_GET(self):
            observed.append(self.path)
            path = urlparse(self.path).path
            authenticated = "auth=ok" in self.headers.get("Cookie", "")
            if path == "/identity":
                self.reply(200, b"synthetic-identity" if authenticated else b"guest")
            elif path == "/protected":
                self.reply(200, b"synthetic-protected-content")
            elif path == "/login-page":
                self.reply(200, b"synthetic-protected-content" if authenticated else b"login form")
            else:
                self.reply(200, b"home")

        def log_message(self, *args):
            pass

    config = {
        "login": {"path": "/login", "identity": {"path": "/identity", "marker": "synthetic-identity"}},
        "authorization": [
            {"path": "/protected", "protected_marker": "synthetic-protected-content"},
            {"path": "/login-page", "protected_marker": "synthetic-protected-content"},
        ],
    }
    path = tmp_path / "auth.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with server(Target) as (_, url):
        result = scan_remote_url(url, max_pages=1, max_depth=0, max_requests=10,
                                 delay=0.1, auth_config_path=str(path))
        assert result.requests_attempted == len(observed) == 8
        authz = [f for f in result.findings if f.rule_id == "PYSEC-AUTHZ-001"]
        assert len(authz) == 1 and authz[0].endpoint.endswith("/protected")
        assert "independently distinguished" in authz[0].explanation
        assert authz[0].status == "potential"
        config["login"]["identity"]["marker"] = "nonexistent"
        path.write_text(json.dumps(config), encoding="utf-8")
        with pytest.raises(ValueError, match="did not distinguish"):
            scan_remote_url(url, max_pages=1, max_requests=8, delay=0.1, auth_config_path=str(path))
        with pytest.raises(ValueError, match="budget is too small"):
            scan_remote_url(url, max_pages=1, max_requests=2, delay=0.1, auth_config_path=str(path))
