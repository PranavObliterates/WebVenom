"""Configuration security checks — debug mode, secrets, CSRF, cookies."""
from typing import List, Optional, Tuple
from ..models.finding import Finding, Severity, VulnerabilityType

WEAK_SECRETS = [
    "secret", "password", "password123", "123456", "changeme",
    "default", "admin", "test", "debug", "development",
    "super_secret", "mysecret", "flask-secret", "totally_not_secret",
]
_WEAK_SECRETS_SET = frozenset(WEAK_SECRETS)
_DJANGO_WEAK_PREFIXES = ("django-insecure", "test-", "dev-", "secret-")
_DJANGO_WEAK_KEYWORDS = ("password", "dummy", "changeme")
_WILDCARD_ORIGIN_REGEXES = frozenset((".*", "^.*$", "https?://.*", "https?://.*$"))


def _classify_secret(secret_key, *, min_len: int, django_checks: bool = False) -> Tuple[bool, Optional[str]]:
    """Evaluate secret key weakness; returns (is_weak, display_text_or_none_if_missing)."""
    if not secret_key:
        return True, None
    if isinstance(secret_key, (bytes, bytearray)):
        if len(secret_key) < min_len:
            return True, secret_key.decode("utf-8", errors="replace")
        decoded = secret_key.decode("latin-1").lower()
        if decoded in _WEAK_SECRETS_SET:
            return True, secret_key.decode("utf-8", errors="replace")
        return False, ""
    if isinstance(secret_key, str):
        secret_lower = secret_key.lower()
        if len(secret_key) < min_len or secret_lower in _WEAK_SECRETS_SET:
            return True, secret_key
        if django_checks and (
            secret_lower.startswith(_DJANGO_WEAK_PREFIXES)
            or any(w in secret_lower for w in _DJANGO_WEAK_KEYWORDS)
        ):
            return True, secret_key
    return False, ""


def check_flask_config(app) -> List[Finding]:
    """Run all configuration checks on a Flask app.

    Checks:
    1. Debug mode enabled
    2. Weak or hardcoded SECRET_KEY
    3. Missing CSRF protection
    """
    findings = []

    # Check 1: Debug mode
    if getattr(app, "debug", False):
        findings.append(Finding(
            vuln_type=VulnerabilityType.DEBUG_MODE,
            severity=Severity.HIGH,
            endpoint="(global config)",
            file="app configuration",
            line=0,
            code_snippet="app.run(debug=True)",
            explanation=(
                "Debug mode is enabled. Flask's debugger allows "
                "anyone to execute arbitrary Python code on your server. "
                "If this is exposed to the internet, an attacker gets "
                "full control of your machine."
            ),
            fix_recommendation="Never run debug=True in production.",
            fix_before="app.run(debug=True)",
            fix_after="app.run(debug=False)",
            reference="https://flask.palletsprojects.com/en/stable/debugging/",
            source="SAST",
            cwe="CWE-489",
        ))

    # Check 2: Weak or hardcoded SECRET_KEY
    config = getattr(app, "config", {}) or {}
    secret_key = config.get("SECRET_KEY", "")
    is_weak, secret_display = _classify_secret(secret_key, min_len=16, django_checks=False)
    if is_weak:
        if secret_display is not None:
            findings.append(Finding(
                vuln_type=VulnerabilityType.HARDCODED_SECRET,
                severity=Severity.HIGH,
                endpoint="(global config)",
                file="app configuration",
                line=0,
                code_snippet=f'app.secret_key = "{secret_display}"',
                explanation=(
                    f"SECRET_KEY is weak or easily guessable ('{secret_display}'). "
                    f"Flask uses this key to sign session cookies. An attacker "
                    f"who knows this key can forge sessions and impersonate "
                    f"any user, including admins."
                ),
                fix_recommendation="Use a long random secret key from environment variables.",
                fix_before=f'app.secret_key = "{secret_display}"',
                fix_after='import os\napp.secret_key = os.environ.get("SECRET_KEY")',
                reference="https://flask.palletsprojects.com/en/stable/config/#SECRET_KEY",
                source="SAST",
                cwe="CWE-798",
            ))
        else:
            findings.append(Finding(
                vuln_type=VulnerabilityType.HARDCODED_SECRET,
                severity=Severity.MEDIUM,
                endpoint="(global config)",
                file="app configuration",
                line=0,
                code_snippet="SECRET_KEY not set",
                explanation=(
                    "No SECRET_KEY is configured. Flask sessions and flash "
                    "messages will not work, and any feature relying on "
                    "cookie signing is insecure."
                ),
                fix_recommendation="Set a strong SECRET_KEY.",
                fix_before="# no secret key set",
                fix_after='import os\napp.secret_key = os.environ.get("SECRET_KEY")',
                source="SAST",
                cwe="CWE-798",
            ))

    # Check 3: CSRF protection
    extensions = getattr(app, "extensions", None)
    has_csrf = (
        any("csrf" in ext_name.lower() or "seasurf" in ext_name.lower() for ext_name in extensions)
        if extensions
        else False
    )

    if not has_csrf:
        findings.append(Finding(
            vuln_type=VulnerabilityType.CSRF_MISSING,
            severity=Severity.HIGH,
            endpoint="(global config)",
            file="app configuration",
            line=0,
            code_snippet="No CSRF protection detected",
            explanation=(
                "No CSRF protection (like Flask-WTF CSRFProtect) is active. "
                "Without CSRF tokens, an attacker can create a malicious webpage "
                "that submits forms to your app on behalf of logged-in users — "
                "for example, changing their password or making purchases."
            ),
            fix_recommendation="Add Flask-WTF CSRF protection.",
            fix_before="app = Flask(__name__)\n# no CSRF",
            fix_after="from flask_wtf.csrf import CSRFProtect\napp = Flask(__name__)\nCSRFProtect(app)",
            reference="https://owasp.org/www-community/attacks/csrf",
            source="SAST",
            cwe="CWE-352",
        ))

    return findings


def check_django_config(settings=None) -> List[Finding]:
    """Run all configuration checks on a Django project.

    Checks:
    1. DEBUG mode enabled
    2. Weak or hardcoded SECRET_KEY
    3. Missing CsrfViewMiddleware
    4. Missing SecurityMiddleware
    """
    if settings is None:
        from django.conf import settings
    if not getattr(settings, "configured", True):
        return []

    findings = []

    # Check 1: Debug mode
    if getattr(settings, "DEBUG", False):
        findings.append(Finding(
            vuln_type=VulnerabilityType.DEBUG_MODE,
            severity=Severity.HIGH,
            endpoint="(global config)",
            file="settings.py",
            line=0,
            code_snippet="DEBUG = True",
            explanation=(
                "DEBUG mode is enabled. Django's debug mode exposes detailed "
                "error pages with full tracebacks, local variables, and SQL "
                "queries to anyone who triggers an error. In production, "
                "this gives attackers a roadmap of your application."
            ),
            fix_recommendation="Set DEBUG = False in production settings.",
            fix_before="DEBUG = True",
            fix_after="DEBUG = False",
            reference="https://docs.djangoproject.com/en/stable/ref/settings/#debug",
            source="SAST",
            cwe="CWE-489",
        ))

    # Check 2: Weak or hardcoded SECRET_KEY
    secret_key = getattr(settings, "SECRET_KEY", "")
    is_weak, secret_display = _classify_secret(secret_key, min_len=25, django_checks=True)
    if is_weak:
        if secret_display is not None:
            findings.append(Finding(
                vuln_type=VulnerabilityType.HARDCODED_SECRET,
                severity=Severity.HIGH,
                endpoint="(global config)",
                file="settings.py",
                line=0,
                code_snippet=f'SECRET_KEY = "{secret_display[:20]}..."',
                explanation=(
                    "SECRET_KEY is weak or easily guessable. Django uses "
                    "this key to sign cookies, CSRF tokens, and password "
                    "reset tokens. An attacker who knows this key can "
                    "forge any of these."
                ),
                fix_recommendation="Use a long random secret key from environment variables.",
                fix_before=f'SECRET_KEY = "{secret_display[:20]}..."',
                fix_after='import os\nSECRET_KEY = os.environ.get("DJANGO_SECRET_KEY")',
                reference="https://docs.djangoproject.com/en/stable/ref/settings/#secret-key",
                source="SAST",
                cwe="CWE-798",
            ))
        else:
            findings.append(Finding(
                vuln_type=VulnerabilityType.HARDCODED_SECRET,
                severity=Severity.MEDIUM,
                endpoint="(global config)",
                file="settings.py",
                line=0,
                code_snippet="SECRET_KEY not set",
                explanation="No SECRET_KEY is configured. Django cannot function securely without one.",
                fix_recommendation="Set a strong SECRET_KEY.",
                fix_before="# no secret key set",
                fix_after='import os\nSECRET_KEY = os.environ.get("DJANGO_SECRET_KEY")',
                source="SAST",
                cwe="CWE-798",
            ))

    # Check 3 & 4: CSRF and Security middleware in a single pass
    middleware = getattr(settings, "MIDDLEWARE", None) or getattr(settings, "MIDDLEWARE_CLASSES", None) or ()
    has_csrf = False
    has_security = False
    for m in middleware:
        ml = str(m).lower()
        if not has_csrf and "csrf" in ml:
            has_csrf = True
        if not has_security and "security" in ml:
            has_security = True
        if has_csrf and has_security:
            break

    if not has_csrf:
        findings.append(Finding(
            vuln_type=VulnerabilityType.CSRF_MISSING,
            severity=Severity.HIGH,
            endpoint="(global config)",
            file="settings.py",
            line=0,
            code_snippet="CsrfViewMiddleware not in MIDDLEWARE",
            explanation=(
                "Django's CsrfViewMiddleware is not in your MIDDLEWARE list. "
                "Without it, all POST/PUT/DELETE forms are vulnerable to "
                "Cross-Site Request Forgery attacks."
            ),
            fix_recommendation="Add CsrfViewMiddleware to MIDDLEWARE.",
            fix_before='MIDDLEWARE = [...]\n# missing CsrfViewMiddleware',
            fix_after='MIDDLEWARE = [\n    ...\n    "django.middleware.csrf.CsrfViewMiddleware",\n    ...\n]',
            reference="https://docs.djangoproject.com/en/stable/ref/csrf/",
            source="SAST",
            cwe="CWE-352",
        ))

    if not has_security:
        findings.append(Finding(
            vuln_type=VulnerabilityType.MISSING_SECURITY_HEADER,
            severity=Severity.MEDIUM,
            endpoint="(global config)",
            file="settings.py",
            line=0,
            code_snippet="SecurityMiddleware not in MIDDLEWARE",
            explanation=(
                "Django's SecurityMiddleware is not in your MIDDLEWARE list. "
                "It provides important protections like HTTPS redirect, "
                "HSTS, XSS filter header, and content-type sniffing prevention."
            ),
            fix_recommendation="Add SecurityMiddleware to MIDDLEWARE.",
            fix_before='MIDDLEWARE = [...]\n# missing SecurityMiddleware',
            fix_after='MIDDLEWARE = [\n    "django.middleware.security.SecurityMiddleware",\n    ...\n]',
            reference="https://docs.djangoproject.com/en/stable/ref/middleware/#django.middleware.security.SecurityMiddleware",
            source="SAST",
            cwe="CWE-693",
        ))

    return findings


def check_fastapi_config(app) -> List[Finding]:
    """Run configuration security checks on a FastAPI or Starlette application.

    Checks:
    1. Debug mode enabled in production
    2. CORS wildcard with credentials enabled (Same-Origin Policy bypass)
    """
    findings = []

    # Check 1: Debug mode
    if getattr(app, "debug", False):
        findings.append(Finding(
            vuln_type=VulnerabilityType.DEBUG_MODE,
            severity=Severity.HIGH,
            endpoint="(global config)",
            file="app configuration",
            line=0,
            code_snippet="FastAPI(debug=True)",
            explanation=(
                "Debug mode is enabled in FastAPI. Unhandled exceptions will expose "
                "detailed internal stack traces, system paths, and source code."
            ),
            fix_recommendation="Disable debug mode in production: FastAPI(debug=False).",
            fix_before="FastAPI(debug=True)",
            fix_after="FastAPI(debug=False)",
            reference="https://fastapi.tiangolo.com/tutorial/debugging/",
            source="SAST",
            cwe="CWE-489",
        ))

    # Check 2: CORS wildcard with credentials
    for middleware in getattr(app, "user_middleware", ()):
        cls = getattr(middleware, "cls", None)
        if cls and "CORSMiddleware" in getattr(cls, "__name__", ""):
            kwargs = getattr(middleware, "kwargs", {}) or {}
            allow_origins = kwargs.get("allow_origins") or ()
            allow_origin_regex = kwargs.get("allow_origin_regex") or ""
            allow_credentials = kwargs.get("allow_credentials", False)
            has_wildcard_origin = "*" in allow_origins or allow_origin_regex in _WILDCARD_ORIGIN_REGEXES
            if allow_credentials and has_wildcard_origin:
                findings.append(Finding(
                    vuln_type=VulnerabilityType.CORS_MISCONFIGURATION,
                    severity=Severity.HIGH,
                    endpoint="(global config)",
                    file="app configuration",
                    line=0,
                    code_snippet='CORSMiddleware(allow_origins=["*"], allow_credentials=True)',
                    explanation=(
                        "CORS is configured with allow_origins=['*'] and allow_credentials=True. "
                        "This configuration allows any external origin to make authenticated requests "
                        "using cookies/credentials, completely bypassing the Same-Origin Policy."
                    ),
                    fix_recommendation="Specify exact trusted domains in allow_origins instead of wildcard '*' when credentials are required.",
                    fix_before='CORSMiddleware(allow_origins=["*"], allow_credentials=True)',
                    fix_after='CORSMiddleware(allow_origins=["https://yourdomain.com"], allow_credentials=True)',
                    reference="https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
                    source="SAST",
                    cwe="CWE-942",
                ))

    return findings
