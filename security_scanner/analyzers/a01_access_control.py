"""Explicit A01 candidates; source analysis only, never execute target code."""
import ast
import io
import re
import tokenize
from pathlib import PurePosixPath
from .base import extract_var_name
from ..models.finding import Finding, Severity, VulnerabilityType

_PRIVATE = {".env", "credentials.json", "secrets.json", "secrets.yml", "secrets.yaml",
            "id_rsa", "id_ed25519", "private.key", "private.pem", "database.sqlite3"}
_PUBLIC = {"static", "public", "wwwroot", "htdocs"}
_COMMENT_CREDENTIAL = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|AIza[A-Za-z0-9_-]{35}|AKIA[A-Z0-9]{16})\b")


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
        if imported(node.func, "flask.send_file"):
            path = private_path(arg(node, 0, "path_or_file"))
            if path is not None:
                emit(node, "WV-A01-SENDPRIVATE-001", "CWE-552", "sensitive-file-response",
                     "A recognized response helper serves a literal sensitive-named file. Verify route authorization and whether the file is intended for this recipient.",
                     "Keep sensitive files outside public responses and enforce resource-level authorization before serving them.")
        if imported(node.func, "tempfile.mktemp"):
            emit(node, "WV-A01-TEMP-001", "CWE-377", "non-atomic-tempfile-name",
                 "tempfile.mktemp returns a name without atomically reserving it; subsequent use may be unsafe.",
                 "Create temporary files atomically with mkstemp or NamedTemporaryFile and manage cleanup.")
    # Only adjacent, straight-line statements in a module or function qualify.
    # An explicit chmod is stronger evidence than mkdir's requested mode,
    # which can be masked by umask. No directory is inspected or created.
    for scope in ast.walk(parsed.tree):
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for before, after in zip(scope.body, scope.body[1:]):
            if not isinstance(before, ast.Expr) or not isinstance(before.value, ast.Call):
                continue
            change = before.value
            if (not imported(change.func, "os.chmod") or len(change.args) != 2
                    or change.keywords):
                continue
            directory, mode = map(literal, change.args)
            if (not isinstance(directory, str) or not directory.startswith("/")
                    or directory.startswith("//") or "\\x00" in directory
                    or ".." in PurePosixPath(directory).parts
                    or type(mode) is not int or not 0 <= mode <= 0o7777
                    or mode & 0o003 != 0o003 or mode & 0o1000):
                continue
            if not isinstance(after, (ast.Expr, ast.Assign, ast.AnnAssign)):
                continue
            create = after.value
            if (not isinstance(create, ast.Call) or create.args
                    or any(kw.arg is None for kw in create.keywords)
                    or not imported(create.func, "tempfile.mkstemp", "tempfile.NamedTemporaryFile")):
                continue
            if literal(arg(create, 0, "dir")) != directory:
                continue
            emit(create, "WV-A01-TEMPDIR-001", "CWE-379", "explicit-insecure-temp-directory",
                 "A temporary-file helper uses the same literal directory immediately after chmod grants other users write and search permissions without the sticky bit. Effective permissions and runtime reachability are not established.",
                 "Use a private service-owned temporary directory and verify its effective permissions and ownership.")
    # An explicitly unrestricted tar extraction can resolve archive links outside
    # the destination. Restrict to a resolved context manager and its first
    # statement; do not guess the identity of arbitrary extractall methods.
    for node in ast.walk(parsed.tree):
        if not isinstance(node, ast.With) or len(node.items) != 1 or not node.body:
            continue
        item = node.items[0]
        if not (isinstance(item.context_expr, ast.Call)
                and imported(item.context_expr.func, "tarfile.open")
                and isinstance(item.optional_vars, ast.Name)):
            continue
        local = item.optional_vars.id
        ambiguous = any(
            (isinstance(n, ast.Name) and n.id == local and isinstance(n.ctx, (ast.Store, ast.Del)) and n is not item.optional_vars)
            or (isinstance(n, ast.arg) and n.arg == local)
            or (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == local)
            or (isinstance(n, ast.alias) and (n.asname or n.name.split(".")[0]) == local)
            for n in ast.walk(parsed.tree)
        )
        if ambiguous:
            continue
        first = node.body[0]
        if not isinstance(first, ast.Expr) or not isinstance(first.value, ast.Call):
            continue
        call = first.value
        if extract_var_name(call.func) != local + ".extractall":
            continue
        if any(kw.arg == "filter" and literal(kw.value) == "fully_trusted" for kw in call.keywords):
            emit(call, "WV-A01-TARLINK-001", "CWE-59", "unrestricted-tar-link-resolution",
                 "A recognized tar archive is extracted with the explicitly unrestricted fully_trusted filter. Archive links may resolve outside the destination; verify archive trust.",
                 "Use a restrictive extraction filter, validate link destinations and extract untrusted archives only inside an isolated directory.")
    # Tokenization distinguishes actual Python comments from string literals.
    # Only credential-shaped markers qualify; no matched value is exported.
    try:
        for token in tokenize.generate_tokens(io.StringIO(parsed.source_code).readline):
            if token.type == tokenize.COMMENT and _COMMENT_CREDENTIAL.search(token.string):
                findings.append(Finding(
                    VulnerabilityType.BROKEN_ACCESS_CONTROL, Severity.MEDIUM, endpoint,
                    file_path, token.start[0], "credential-shaped value in comment [REDACTED]",
                    "A source comment contains a credential-shaped value. Verify whether it is a real secret and who can access the source.",
                    "Remove secrets from comments and rotate any exposed real credentials.",
                    confidence="MEDIUM", status="potential", rule_id="WV-A01-COMMENT-001",
                    cwe="CWE-615", subtype="credential-shaped-source-comment",
                ))
    except (tokenize.TokenError, IndentationError):
        pass  # The shared parser handles invalid source admission.
    return findings
