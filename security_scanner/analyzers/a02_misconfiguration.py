"""Bounded A02 source and configuration candidates; never execute target code."""
import ast
import configparser
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .base import extract_var_name
from ..models.finding import Finding, Severity, VulnerabilityType as VT

_CONFIG_NAMES = {"web.xml", "web.config", "database.ini"}
_ENV_KEYS = {"DB_PASSWORD", "DATABASE_PASSWORD", "API_KEY", "SECRET_KEY", "JWT_SECRET"}
_PASSWORD_FIELDS = {"password", "passwd", "pwd"}
_XML_NAMESPACES = {"http://java.sun.com/xml/ns/j2ee", "http://java.sun.com/xml/ns/javaee",
                   "http://xmlns.jcp.org/xml/ns/javaee", "https://jakarta.ee/xml/ns/jakartaee"}


def is_config_file(path):
    return Path(path).name.lower() in _CONFIG_NAMES


def _finding(kind, endpoint, file, line, rule, cwe, subtype, detail, fix):
    return Finding(kind, Severity.HIGH, endpoint, str(file), line, rule, detail, fix,
                   confidence="MEDIUM", status="potential", rule_id=rule, cwe=cwe,
                   subtype=subtype)


def _literal_secret(value):
    if not isinstance(value, str):
        return False
    value = value.strip()
    return (bool(value) and value.lower() not in {"redacted", "placeholder", "none", "null"}
            and not any(char in value for char in '$%{}<>"\x27\r\n')
            and not value.startswith(("env:", "vault:", "secret:", "*")))


def analyze_misconfiguration_source(parsed, endpoint, file):
    findings = []

    def imported(node, *names):
        name = extract_var_name(node)
        return (name.partition(".")[0] in parsed.sanitizer_aliases
                and parsed.sanitizer_allowed(name, frozenset(names)))

    def literal(node):
        return node.value if isinstance(node, ast.Constant) else None

    def request_value(node, containers, fields=None):
        if isinstance(node, ast.Subscript):
            obj, key = node.value, node.slice
            names = containers
        elif isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords:
            obj, key = node.func, node.args[0]
            names = tuple(name + ".get" for name in containers)
        else:
            return False
        value = literal(key)
        return (isinstance(value, str) and (fields is None or value.lower() in fields)
                and imported(obj, *names))

    def sensitive_value(node):
        if request_value(node, ("flask.request.form",), _PASSWORD_FIELDS):
            return True
        if isinstance(node, ast.Subscript):
            key = literal(node.slice)
            return imported(node.value, "os.environ") and isinstance(key, str) and key in _ENV_KEYS
        if isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords:
            key = literal(node.args[0])
            return (imported(node.func, "os.getenv", "os.environ.get")
                    and isinstance(key, str) and key in _ENV_KEYS)
        return False

    def emit(node, kind, rule, cwe, subtype, detail, fix):
        findings.append(_finding(kind, endpoint, file, node.lineno, rule, cwe, subtype, detail, fix))

    for node in ast.walk(parsed.tree):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Subscript):
            continue
        key = literal(target.slice)
        if not isinstance(key, str):
            continue
        if (key == "DEBUG" and imported(target.value, "flask.current_app.config")
                and request_value(node.value, ("flask.request.args", "flask.request.form"))):
            emit(node, VT.DEBUG_MODE, "WV-A02-EXTCONFIG-001", "CWE-15", "request-controlled-debug-setting",
                 "A request field directly sets Flask's debug configuration; authorization and effective runtime behavior are unverified.",
                 "Keep debug configuration under trusted deployment control, not request input.")
        if (key in _ENV_KEYS and imported(target.value, "os.environ")
                and (_literal_secret(literal(node.value))
                     or request_value(node.value, ("flask.request.form",), _PASSWORD_FIELDS))):
            emit(node, VT.SENSITIVE_DATA_EXPOSURE, "WV-A02-ENVSTORE-001", "CWE-526", "explicit-cleartext-environment-storage",
                 "A literal value or raw password field is assigned to a sensitive process environment entry. No environment contents were accessed.",
                 "Use a scoped secret provider and avoid placing request passwords or literal credentials in process environment storage.")

    # One locally constructed response, one direct cookie write, then return.
    for scope in ast.walk(parsed.tree):
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for first, second, third in zip(scope.body, scope.body[1:], scope.body[2:]):
            if (not isinstance(first, ast.Assign) or len(first.targets) != 1
                    or not isinstance(first.targets[0], ast.Name) or not isinstance(first.value, ast.Call)
                    or not imported(first.value.func, "flask.Response")
                    or first.value.keywords or len(first.value.args) > 1
                    or (first.value.args and not isinstance(literal(first.value.args[0]), str))):
                continue
            local = first.targets[0].id
            if any(
                (isinstance(n, ast.Name) and n.id == local and isinstance(n.ctx, (ast.Store, ast.Del))
                 and n is not first.targets[0])
                or (isinstance(n, ast.arg) and n.arg == local)
                or (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == local)
                or (isinstance(n, ast.alias) and (n.asname or n.name.split(".")[0]) == local)
                for n in ast.walk(parsed.tree)
            ):
                continue
            if (not isinstance(second, ast.Expr) or not isinstance(second.value, ast.Call)
                    or not isinstance(third, ast.Return) or not isinstance(third.value, ast.Name)
                    or third.value.id != local):
                continue
            call = second.value
            if (extract_var_name(call.func) != local + ".set_cookie" or len(call.args) != 2
                    or not isinstance(literal(call.args[0]), str)
                    or any(kw.arg not in {"secure", "httponly", "samesite", "path"} for kw in call.keywords)
                    or any(not isinstance(kw.value, ast.Constant) for kw in call.keywords)
                    or not sensitive_value(call.args[1])):
                continue
            emit(call, VT.INSECURE_COOKIE, "WV-A02-COOKIEVALUE-001", "CWE-315", "raw-sensitive-cookie-value",
                 "A locally constructed Flask response stores a raw sensitive value in a cookie. Cookie transport flags do not encrypt client-side storage.",
                 "Use an opaque session identifier; never store raw passwords or server secrets in client cookies.")
    return findings


def analyze_config_file(source, file):
    """Only selected, bounded descriptors; reject DTDs and ambiguous config forms."""
    findings = []
    name = Path(file).name.lower()

    def emit(kind, rule, cwe, subtype, detail, fix):
        findings.append(_finding(kind, "(config file)", file, 0, rule, cwe, subtype, detail, fix))

    if name == "database.ini":
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        try:
            parser.read_string(source)
        except configparser.Error:
            raise ValueError("Unsupported or ambiguous INI configuration") from None
        if parser.defaults():
            return findings
        for section in parser.sections():
            if section.lower() not in {"database", "db"}:
                continue
            keys = [key for key in parser[section] if key in _PASSWORD_FIELDS]
            if len(keys) == 1 and _literal_secret(parser[section][keys[0]]):
                emit(VT.HARDCODED_SECRET, "WV-A02-INIPASSWORD-001", "CWE-260", "literal-database-ini-password",
                     "A database configuration section contains an explicit literal password; its value is withheld.",
                     "Use a deployment-managed secret reference and restrict configuration access.")
                break
        return findings
    if name not in {"web.xml", "web.config"}:
        return findings
    if "\x00" in source or re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", source, re.I):
        raise ValueError("DTD and entity declarations are not admitted")
    try:
        root = ET.fromstring(source)
    except ET.ParseError:
        raise ValueError("Unsupported XML descriptor") from None
    if name == "web.xml":
        namespace = root.tag[1:].split("}", 1)[0] if root.tag.startswith("{") else ""
        if namespace and namespace not in _XML_NAMESPACES:
            return findings
        prefix = "{" + namespace + "}" if namespace else ""

        def children(parent, tag):
            return parent.findall(prefix + tag)

        constraints = children(root, "security-constraint")
        if root.tag != prefix + "web-app" or len(constraints) != 1:
            return findings
        constraint = constraints[0]
        auth = children(constraint, "auth-constraint")
        user = children(constraint, "user-data-constraint")
        resources = children(constraint, "web-resource-collection")
        if len(auth) == len(user) == 1 and resources:
            roles = children(auth[0], "role-name")
            guarantees = children(user[0], "transport-guarantee")
            if (any((role.text or "").strip() for role in roles)
                    and len(guarantees) == 1 and (guarantees[0].text or "").strip() == "NONE"
                    and any((pattern.text or "").strip() for resource in resources
                            for pattern in children(resource, "url-pattern"))):
                emit(VT.SENSITIVE_DATA_EXPOSURE, "WV-A02-J2EE-TRANSPORT-001", "CWE-5", "j2ee-explicit-none-transport",
                     "A role-constrained Java web descriptor explicitly declares transport guarantee NONE. Effective proxy and container TLS policy are unknown.",
                     "Require confidential transport for protected resources and verify the effective deployment policy.")
        return findings

    if root.tag != "configuration" or root.findall("location"):
        return findings
    systems = root.findall("system.web")
    if len(systems) == 1 and not systems[0].attrib:
        compilations = systems[0].findall("compilation")
        if len(compilations) == 1 and compilations[0].get("debug") == "true" and "configSource" not in compilations[0].attrib:
            emit(VT.DEBUG_MODE, "WV-A02-ASPNET-DEBUG-001", "CWE-11", "aspnet-debug-compilation",
                 "The ASP.NET configuration explicitly enables debug compilation. Effective release build settings are unverified.",
                 "Disable debug compilation in deployed release configuration.")
    sections = root.findall("connectionStrings")
    if len(sections) != 1 or sections[0].attrib:
        return findings
    entries = list(sections[0])
    names = [entry.get("name") for entry in entries]
    if any(entry.tag != "add" for entry in entries) or None in names or len(set(names)) != len(names):
        return findings
    for entry in entries:
        text = entry.get("connectionString", "")
        if any(char in text for char in '"\x27{}'):
            continue
        parts = [piece.partition("=") for piece in text.split(";") if piece.strip()]
        keys = [part[0].strip().lower() for part in parts]
        if any(not part[1] for part in parts) or len(set(keys)) != len(keys):
            continue
        passwords = [part[2] for key, part in zip(keys, parts) if key in _PASSWORD_FIELDS]
        if len(passwords) == 1 and _literal_secret(passwords[0]):
            emit(VT.HARDCODED_SECRET, "WV-A02-ASPNET-PASSWORD-001", "CWE-13", "aspnet-literal-connection-password",
                 "An ASP.NET connection string contains a literal password; its value is withheld.",
                 "Use protected configuration or a managed secret provider.")
            break
    return findings
