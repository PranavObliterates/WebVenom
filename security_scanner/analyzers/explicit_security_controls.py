"""Additional bounded OWASP 2025 candidates using exact explicit library bindings."""
import ast
import re

from .base import extract_var_name
from ..models.finding import Finding, Severity, VulnerabilityType as VT

_HTTP = frozenset(
    f"{mod}.{method}" for mod in ("requests", "httpx")
    for method in ("get", "post", "put", "patch", "delete", "head", "request", "options")
) | frozenset(("httpx.Client", "httpx.AsyncClient"))
_UNSAFE_LOAD = frozenset(("marshal.load", "marshal.loads", "dill.load", "dill.loads",
                          "joblib.load", "cloudpickle.load", "cloudpickle.loads"))
_RANDOM = frozenset(("random.random", "random.randint", "random.randrange",
                     "random.choice", "random.choices", "random.getrandbits"))
_LOG = frozenset(f"logging.{name}" for name in ("debug", "info", "warning", "error", "critical", "exception", "log"))
_SECURITY_NAME = re.compile(r"(?:^|_)(?:token|nonce|otp|password|secret|session_id|api_key)(?:_|$)", re.I)
_SENSITIVE = {"authorization", "cookie", "password", "passwd", "secret", "token", "api_key", "access_token", "refresh_token"}


def analyze_explicit_controls(parsed, endpoint, file_path):
    findings = []

    def is_call(name, targets):
        root = name.partition(".")[0]
        return root in parsed.sanitizer_aliases and parsed.sanitizer_allowed(name, targets)

    def kw_value(node, key, value):
        return any(kw.arg == key and isinstance(kw.value, ast.Constant) and kw.value.value is value for kw in node.keywords)

    def emit(node, kind, rule, cwe, subtype, detail, fix, severity=Severity.HIGH):
        findings.append(Finding(kind, severity, endpoint, file_path, node.lineno,
                                rule, detail, fix, confidence="MEDIUM", rule_id=rule,
                                cwe=cwe, subtype=subtype, status="potential"))

    for node in ast.walk(parsed.tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(value, ast.Call) and is_call(extract_var_name(value.func), _RANDOM):
                if any(_SECURITY_NAME.search(extract_var_name(target)) for target in targets):
                    emit(node, VT.WEAK_CRYPTO, "WV-CRYPTO-PRNG-001", "CWE-338", "predictable-security-token",
                         "A non-cryptographic random generator populates a security-named variable. Verify its actual security use.",
                         "Use secrets or an approved cryptographic random generator.")
        if not isinstance(node, ast.Call):
            continue
        name = extract_var_name(node.func)
        if (is_call(name, _HTTP) and kw_value(node, "verify", False)) or is_call(name, frozenset(("ssl._create_unverified_context",))):
            emit(node, VT.AUTHENTICATION_FAILURE, "WV-TLS-001", "CWE-295", "certificate-validation-disabled",
                 "A recognized TLS client explicitly disables certificate verification.", "Require certificate and hostname verification.")
        if is_call(name, frozenset(("lxml.etree.XMLParser",))) and kw_value(node, "resolve_entities", True):
            emit(node, VT.XML_INJECTION, "WV-XML-001", "CWE-611", "explicit-xml-entity-resolution",
                 "An XML parser explicitly enables entity resolution; review whether untrusted XML reaches it.",
                 "Disable entity resolution and DTD loading for untrusted XML; use a hardened parser.")
        if is_call(name, _UNSAFE_LOAD) or (is_call(name, frozenset(("torch.load",))) and kw_value(node, "weights_only", False)):
            emit(node, VT.INSECURE_DESERIALIZATION, "WV-DESER-EXT-001", "CWE-502", "additional-unsafe-deserialization",
                 "A recognized loader can process unsafe serialized objects; verify input trust and artifact integrity.",
                 "Use a safe data-only format or trusted and verified artifacts.")
        if is_call(name, frozenset(("Crypto.Cipher.AES.new", "Cryptodome.Cipher.AES.new"))):
            modes = {extract_var_name(arg) for arg in node.args[1:2]} | {extract_var_name(kw.value) for kw in node.keywords if kw.arg == "mode"}
            if any(is_call(mode, frozenset(("Crypto.Cipher.AES.MODE_ECB", "Cryptodome.Cipher.AES.MODE_ECB"))) for mode in modes):
                emit(node, VT.WEAK_CRYPTO, "WV-CRYPTO-ECB-001", "CWE-327", "explicit-ecb-mode",
                     "AES is explicitly configured with ECB mode.", "Use an approved authenticated encryption mode.")
        if is_call(name, frozenset(("jwt.decode", "jose.jwt.decode"))):
            for kw in node.keywords:
                if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                    if any(isinstance(k, ast.Constant) and k.value == "verify_exp" and isinstance(v, ast.Constant) and v.value is False for k, v in zip(kw.value.keys, kw.value.values)):
                        emit(node, VT.JWT_VULNERABILITY, "WV-JWT-EXP-001", "CWE-613", "jwt-expiration-disabled",
                             "JWT expiration validation is explicitly disabled; verify whether the token is used for authentication.",
                             "Validate token expiry and intended audience, issuer and signature.")
        if is_call(name, _LOG):
            direct = []
            for arg in node.args:
                if isinstance(arg, ast.Call) and extract_var_name(arg.func) in ("request.headers.get", "request.form.get", "request.cookies.get") and arg.args:
                    direct.append(arg.args[0])
                if isinstance(arg, ast.Subscript) and extract_var_name(arg.value) in ("request.headers", "request.form", "request.cookies"):
                    direct.append(arg.slice)
            if any(isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value.lower() in _SENSITIVE for key in direct):
                emit(node, VT.SECURITY_LOGGING_FAILURE, "WV-LOG-SECRET-001", "CWE-532", "sensitive-request-logging",
                     "A recognized logging call receives a sensitive request field directly; review downstream masking.",
                     "Avoid logging credentials and session values; log safe identifiers instead.")
    return findings
