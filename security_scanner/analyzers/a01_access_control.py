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
    # A small explicit source catalogue; never inspect the process environment.
    def secret_source(node):
        keys = {"SECRET_KEY", "API_KEY", "DATABASE_PASSWORD", "DB_PASSWORD", "JWT_SECRET"}
        if isinstance(node, ast.Call):
            return (imported(node.func, "os.getenv", "os.environ.get")
                    and len(node.args) == 1 and not node.keywords
                    and isinstance(literal(node.args[0]), str) and literal(node.args[0]) in keys)
        if isinstance(node, ast.Subscript):
            return (imported(node.value, "os.environ")
                    and isinstance(literal(node.slice), str) and literal(node.slice) in keys)
        return False

    def system_source(node):
        return (isinstance(node, ast.Call) and not node.args and not node.keywords
                and imported(node.func, "os.getcwd", "os.getlogin", "platform.node", "platform.uname"))

    # Restrict response candidates to explicit return of a resolved JSON helper.
    for node in ast.walk(parsed.tree):
        if not isinstance(node, ast.Return) or not isinstance(node.value, ast.Call):
            continue
        call = node.value
        if not imported(call.func, "flask.jsonify"):
            continue
        values = []
        if not call.args and call.keywords and all(kw.arg is not None for kw in call.keywords):
            values = [kw.value for kw in call.keywords]
        elif len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Dict):
            mapping = call.args[0]
            labels = [literal(key) for key in mapping.keys]
            if all(isinstance(key, str) for key in labels) and len(set(labels)) == len(labels):
                values = mapping.values
        if any(secret_source(value) for value in values):
            emit(call, "WV-A01-RESPSECRET-001", "CWE-201", "environment-secret-json-response",
                 "A returned JSON response directly includes a value from a sensitive-named environment entry. Actual value, recipient and authorization are unverified.",
                 "Exclude secret configuration values from response schemas and verify recipient-specific disclosure policy.")
        if any(system_source(value) for value in values):
            emit(call, "WV-A01-SYSTEMINFO-001", "CWE-497", "system-information-json-response",
                 "A returned JSON response directly includes host identity, operating-system details or a service working directory. Actual sensitivity and recipient authorization are unverified.",
                 "Return only approved diagnostic fields and restrict detailed system information to authorized operators.")

    # Explicitly shared storage: associate a completed write context with the
    # immediately following resolved chmod. Never inspect actual permissions.
    shared_storage = {}
    for scope in ast.walk(parsed.tree):
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for before, after in zip(scope.body, scope.body[1:]):
            if not isinstance(before, ast.With) or not isinstance(after, ast.Expr):
                continue
            change = after.value
            if (not isinstance(change, ast.Call) or not imported(change.func, "os.chmod")
                    or len(change.args) != 2 or change.keywords):
                continue
            raw, mode = map(literal, change.args)
            if isinstance(raw, str) and type(mode) is int and 0 <= mode <= 0o7777 and mode & 0o006:
                shared_storage[before] = raw

    # One direct write through a resolved open context, with no intervening
    # operations. Exclude sensitive filenames already handled by CWE-219/732.
    for node in ast.walk(parsed.tree):
        if not isinstance(node, ast.With) or len(node.items) != 1 or len(node.body) != 1:
            continue
        item = node.items[0]
        call = item.context_expr
        if (not isinstance(call, ast.Call) or len(call.args) != 2 or call.keywords
                or not isinstance(item.optional_vars, ast.Name)):
            continue
        name = extract_var_name(call.func)
        if not (imported(call.func, "builtins.open", "io.open")
                or (name == "open" and "open" not in parsed.sanitizer_aliases
                    and parsed.sanitizer_allowed("open", frozenset({"open"})))):
            continue
        raw, mode = map(literal, call.args)
        if (not isinstance(raw, str) or "\\" in raw or "\x00" in raw
                or mode not in ("w", "wt", "x", "xt", "a", "at")):
            continue
        path = PurePosixPath(raw)
        public = bool(_PUBLIC.intersection(part.lower() for part in path.parts[:-1]))
        shared = shared_storage.get(node) == raw
        if (".." in path.parts or path.name.lower() in _PRIVATE or not (public or shared)):
            continue
        local = item.optional_vars.id
        if any(
            (isinstance(n, ast.Name) and n.id == local and isinstance(n.ctx, (ast.Store, ast.Del))
             and n is not item.optional_vars)
            or (isinstance(n, ast.arg) and n.arg == local)
            or (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == local)
            or (isinstance(n, ast.alias) and (n.asname or n.name.split(".")[0]) == local)
            for n in ast.walk(parsed.tree)
        ):
            continue
        statement = node.body[0]
        if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
            continue
        write = statement.value
        if (extract_var_name(write.func) == local + ".write" and len(write.args) == 1
                and not write.keywords and secret_source(write.args[0])):
            if public:
                emit(write, "WV-A01-PUBLICSECRET-001", "CWE-538", "environment-secret-public-file",
                     "A sensitive-named environment entry is written directly into a file under a conventional public directory. Actual value and external accessibility are unverified.",
                     "Keep sensitive values out of public files and verify document-root and access configuration.")
            elif shared:
                emit(write, "WV-A01-STORAGESECRET-001", "CWE-922", "secret-file-other-permissions",
                     "A sensitive-named environment entry is written to a file immediately before explicit chmod permits other-user read or write. Effective permissions, content and ownership are unverified.",
                     "Use protected secret storage and verify effective access restrictions on any persisted sensitive data.")

    # Explicit registration of a dangerous filesystem operation as an RPC
    # method on a directly constructed standard server. Never instantiate it.
    for scope in ast.walk(parsed.tree):
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for before, after in zip(scope.body, scope.body[1:]):
            if (not isinstance(before, ast.Assign) or len(before.targets) != 1
                    or not isinstance(before.targets[0], ast.Name)
                    or not isinstance(before.value, ast.Call) or not isinstance(after, ast.Expr)):
                continue
            server = before.value
            if (not imported(server.func, "xmlrpc.server.SimpleXMLRPCServer")
                    or len(server.args) != 1 or server.keywords):
                continue
            address = server.args[0]
            if not isinstance(address, ast.Tuple) or len(address.elts) != 2:
                continue
            host, port = map(literal, address.elts)
            if not isinstance(host, str) or type(port) is not int or not 0 <= port <= 65535:
                continue
            binding = before.targets[0]
            local = binding.id
            if any(
                (isinstance(n, ast.Name) and n.id == local and isinstance(n.ctx, (ast.Store, ast.Del))
                 and n is not binding)
                or (isinstance(n, ast.arg) and n.arg == local)
                or (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == local)
                or (isinstance(n, ast.alias) and (n.asname or n.name.split(".")[0]) == local)
                or (isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))
                    and extract_var_name(n).startswith(local + "."))
                for n in ast.walk(parsed.tree)
            ):
                continue
            register = after.value
            if (not isinstance(register, ast.Call)
                    or extract_var_name(register.func) != local + ".register_function"
                    or not 1 <= len(register.args) <= 2 or register.keywords
                    or not imported(register.args[0], "os.remove", "os.unlink")
                    or (len(register.args) == 2 and not isinstance(literal(register.args[1]), str))):
                continue
            emit(register, "WV-A01-RPCMETHOD-001", "CWE-749", "dangerous-rpc-registration",
                 "A standard XML-RPC server directly registers a filesystem deletion function as a callable method. Network reachability and external authorization controls are unverified.",
                 "Do not register unrestricted filesystem operations; expose narrowly authorized wrappers with validated resource identifiers.")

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
                    or directory.startswith("//") or "\x00" in directory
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
    # Exclusive creation of a sensitive-named file under an explicitly
    # permissive POSIX umask. Avoid guessing inherited process settings,
    # existing file permissions, custom openers or intervening calls.
    for scope in ast.walk(parsed.tree):
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for before, after in zip(scope.body, scope.body[1:]):
            if not isinstance(before, ast.Expr) or not isinstance(before.value, ast.Call):
                continue
            mask_call = before.value
            if (not imported(mask_call.func, "os.umask") or len(mask_call.args) != 1
                    or mask_call.keywords):
                continue
            mask = literal(mask_call.args[0])
            if type(mask) is not int or not 0 <= mask <= 0o777 or not (0o006 & ~mask):
                continue
            if isinstance(after, ast.With) and len(after.items) == 1:
                create = after.items[0].context_expr
            elif isinstance(after, (ast.Expr, ast.Assign, ast.AnnAssign)):
                create = after.value
            else:
                continue
            if not isinstance(create, ast.Call) or len(create.args) != 2 or create.keywords:
                continue
            name = extract_var_name(create.func)
            if not (imported(create.func, "builtins.open", "io.open")
                    or (name == "open" and "open" not in parsed.sanitizer_aliases
                        and parsed.sanitizer_allowed("open", frozenset({"open"})))):
                continue
            path = private_path(create.args[0])
            raw_path = literal(create.args[0])
            mode = literal(create.args[1])
            if (path is None or not isinstance(raw_path, str) or "\x00" in raw_path
                    or "\\" in raw_path or ".." in path.parts
                    or mode not in ("x", "xb", "xt")):
                continue
            emit(create, "WV-A01-DEFAULTPERM-001", "CWE-276", "permissive-sensitive-file-default",
                 "Exclusive creation of a sensitive-named file follows an explicit umask permitting other-user read or write under ordinary POSIX creation defaults. Actual file permissions and sensitivity are not established.",
                 "Use explicit restrictive creation permissions or a restrictive service umask and verify effective ownership and ACLs.")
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
