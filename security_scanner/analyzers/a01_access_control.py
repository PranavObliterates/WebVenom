"""Explicit A01 candidates; source analysis only, never execute target code."""
import ast
from pathlib import PurePosixPath
from .base import extract_var_name
from ..models.finding import Finding, Severity, VulnerabilityType

_PRIVATE = {".env", "credentials.json", "secrets.json", "secrets.yml", "secrets.yaml",
            "id_rsa", "id_ed25519", "private.key", "private.pem", "database.sqlite3"}
_PUBLIC = {"static", "public", "wwwroot", "htdocs"}


def analyze_access_control(parsed, endpoint, file_path):
    findings = []

    def imported(node, *names):
        name = extract_var_name(node)
        return (name.partition(".")[0] in parsed.sanitizer_aliases
                and parsed.sanitizer_allowed(name, frozenset(names)))

    def arg(node, index, key):
        values = [kw.value for kw in node.keywords if kw.arg == key]
        if len(values) > 1 or (values and len(node.args) > index):
            return None
        return node.args[index] if len(node.args) > index else (values[0] if values else None)

    def literal(node):
        return node.value if isinstance(node, ast.Constant) else None

    def private_path(node):
        value = literal(node)
        if not isinstance(value, str):
            return None
        path = PurePosixPath(value.replace("\\", "/"))
        return path if path.name.lower() in _PRIVATE else None

    def emit(node, rule, cwe, subtype, explanation, recommendation):
        findings.append(Finding(
            VulnerabilityType.BROKEN_ACCESS_CONTROL, Severity.HIGH, endpoint, file_path,
            node.lineno, rule, explanation, recommendation, confidence="MEDIUM",
            status="potential", rule_id=rule, cwe=cwe, subtype=subtype,
        ))

    for node in ast.walk(parsed.tree):
        if not isinstance(node, ast.Call):
            continue
        name = extract_var_name(node.func)
        if imported(node.func, "os.chmod"):
            path = private_path(arg(node, 0, "path"))
            mode = literal(arg(node, 1, "mode"))
            if path is not None and type(mode) is int and 0 <= mode <= 0o7777 and mode & 0o007:
                emit(node, "WV-A01-PERM-001", "CWE-732", "critical-file-other-permissions",
                     "Explicit chmod grants other users permissions on a sensitive-named file. Verify actual ownership and effective permissions.",
                     "Apply least-privilege permissions and verify access under the intended service identity.")
        is_open = (imported(node.func, "builtins.open", "io.open")
                   or (name == "open" and "open" not in parsed.sanitizer_aliases
                       and parsed.sanitizer_allowed("open", frozenset({"open"}))))
        if is_open:
            path = private_path(arg(node, 0, "file"))
            mode = literal(arg(node, 1, "mode"))
            if (path is not None and ".." not in path.parts
                    and _PUBLIC.intersection(part.lower() for part in path.parts[:-1])
                    and isinstance(mode, str) and any(flag in mode for flag in "wax+")):
                emit(node, "WV-A01-WEBROOT-001", "CWE-219", "sensitive-file-public-directory",
                     "A write-capable open targets a sensitive-named file in a conventional public directory. Actual web exposure is not established.",
                     "Store private application data outside the document root; verify actual server configuration.")
        if imported(node.func, "http.server.HTTPServer", "http.server.ThreadingHTTPServer"):
            handler = arg(node, 1, "RequestHandlerClass")
            if handler is not None and imported(handler, "http.server.SimpleHTTPRequestHandler"):
                emit(node, "WV-A01-LISTING-001", "CWE-548", "standard-directory-listing-handler",
                     "The standard SimpleHTTPRequestHandler may list directories without an index file. Verify exposure and deployment configuration.",
                     "Serve only explicitly public resources and disable directory listings.")
        if imported(node.func, "tempfile.mktemp"):
            emit(node, "WV-A01-TEMP-001", "CWE-377", "non-atomic-tempfile-name",
                 "tempfile.mktemp returns a name without atomically reserving it; subsequent use may be unsafe.",
                 "Create temporary files atomically with mkstemp or NamedTemporaryFile and manage cleanup.")
    return findings
