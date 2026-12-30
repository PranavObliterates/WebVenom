"""Rate-limited, private-network-only web crawler and passive DAST scanner."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import secrets
import time
from collections import deque
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl, urlencode

from ..models.finding import Finding, Severity, VulnerabilityType
from ..models.scan_result import ScanResult
from .response_analyzer import (
    check_cookie_security,
    check_response_hardening,
    check_security_headers,
)

if TYPE_CHECKING:
    import requests

MAX_BODY_BYTES = 1_000_000
MAX_REDIRECTS = 4
CANARY = "pysecure-canary-9f31"
_CANARY_BYTES = b"pysecure-canary-9f31"
_CHUNK_SIZE = 32_768
_FORM_FIELD_TAGS = frozenset(("input", "textarea", "select"))
_SKIP_SCHEMES = ("mailto:", "javascript:", "data:", "tel:")
logger = logging.getLogger(__name__)


def _get_requests():
    """Lazily import requests so non-remote CLI/SAST runs pay zero import cost."""
    req = globals().get("requests")
    if req is None:
        import requests as req
        globals()["requests"] = req
    return req


def __getattr__(name: str):
    if name == "requests":
        return _get_requests()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class ScopeError(ValueError):
    """Raised when a URL is outside the scanner's permitted private scope."""


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.forms: List[Dict[str, object]] = []
        self._form: Optional[Dict[str, object]] = None

    def reset_page(self) -> None:
        self.reset()
        self.links.clear()
        self.forms.clear()
        self._form = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        # HTMLParser already lowercases tag names; filter tags before building dicts
        if tag == "a":
            for key, value in attrs:
                if key == "href":
                    if value:
                        self.links.append(value)
                    break
        elif tag == "form":
            attributes = dict(attrs)
            self._form = {
                "action": attributes.get("action", ""),
                "method": attributes.get("method", "get").lower(),
                "fields": [],
            }
        elif self._form is not None and tag in _FORM_FIELD_TAGS:
            for key, value in attrs:
                if key == "name":
                    if value:
                        self._form["fields"].append(value)
                    break

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class _HiddenInputParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.values: Dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag != "input":
            return
        attributes = dict(attrs)
        if attributes.get("type", "").lower() == "hidden" and attributes.get("name"):
            self.values[attributes["name"]] = attributes.get("value", "")


def _validate_parsed_private_url(parsed) -> Tuple[str, str, int]:
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScopeError("Only absolute HTTP(S) URLs are accepted.")
    if parsed.username or parsed.password:
        raise ScopeError("Credentials in target URLs are not permitted.")
    host = parsed.hostname.rstrip(".").lower()
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ScopeError(f"Invalid target URL port: {exc}") from exc
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        if host != "localhost":
            raise ScopeError("Use localhost or a literal private IP address; DNS hostnames are not accepted.")
        try:
            addresses = {
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            }
        except OSError as exc:
            raise ScopeError(f"Could not resolve target host: {exc}") from exc
    for raw_addr in addresses:
        mapped = getattr(raw_addr, "ipv4_mapped", None)
        address = mapped if mapped is not None else raw_addr
        if (
            not (address.is_loopback or address.is_private)
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or address.is_global
        ):
            raise ScopeError("Remote scanning is restricted to localhost/private IP targets.")
    if not addresses:
        raise ScopeError("Remote scanning is restricted to localhost/private IP targets.")
    return parsed.scheme, host, port


def _validate_private_url(url: str) -> Tuple[str, str, int]:
    return _validate_parsed_private_url(urlparse(url))


def _origin(url: str) -> Tuple[str, str, int]:
    return _validate_private_url(url)


def _safe_join(
    base: str,
    candidate: str,
    base_origin: Optional[Tuple[str, str, int]] = None,
) -> Optional[str]:
    stripped = candidate.lstrip()
    if stripped and not stripped.startswith("#") and stripped[:11].lower().startswith(_SKIP_SCHEMES):
        return None
    try:
        joined = urljoin(base, candidate)
        parsed = urlparse(joined)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None

    host = parsed.hostname.rstrip(".").lower()
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None
    try:
        origin_base = base_origin if base_origin is not None else _origin(base)
    except ScopeError:
        return None

    # Compare against the pre-validated origin directly to avoid repeating
    # socket.getaddrinfo("localhost", ...) on every discovered link; _request_limited
    # still re-validates private scope immediately before each HTTP request.
    if (parsed.scheme, host, port) != origin_base:
        return None
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, parsed.query, ""))


def _read_auth_config(path: Optional[str]) -> dict:
    if not path:
        return {}
    with open(path, encoding="utf-8") as handle:
        config = json.load(handle)
    if not isinstance(config, dict):
        raise ValueError("Authentication configuration must be a JSON object.")
    return config


def _resolve_env(value):
    if isinstance(value, dict) and set(value) == {"env"}:
        env_name = value["env"]
        if not isinstance(env_name, str) or not os.environ.get(env_name):
            raise ValueError(f"Required authentication environment variable is unset: {env_name}")
        return os.environ[env_name]
    return value


def _read_bounded_bytes(response, limit: int = MAX_BODY_BYTES) -> Optional[bytes]:
    """Stream response body up to limit bytes, rejecting oversized payloads early."""
    raw_len = response.headers.get("Content-Length")
    if raw_len and not response.headers.get("Content-Encoding"):
        try:
            if int(raw_len) > limit:
                response.close()
                return None
        except ValueError:
            pass

    chunks: List[bytes] = []
    size = 0
    for chunk in response.iter_content(_CHUNK_SIZE):
        size += len(chunk)
        if size > limit:
            response.close()
            return None
        chunks.append(chunk)
    if not chunks:
        return b""
    return chunks[0] if len(chunks) == 1 else b"".join(chunks)


def _auth_session(
    base_url: str,
    config: dict,
    timeout: float,
    delay: float,
    base_origin: Optional[Tuple[str, str, int]] = None,
) -> Optional[requests.Session]:
    login = config.get("login")
    if not login:
        return None
    if not isinstance(login, dict):
        raise ValueError("Authentication 'login' must be an object.")
    method = str(login.get("method", "POST")).upper()
    if method not in ("POST", "PUT"):
        raise ValueError("Authentication login method must be POST or PUT.")
    login_url = _safe_join(base_url, str(login.get("path", "")), base_origin=base_origin)
    if not login_url:
        raise ValueError("Authentication path must remain within the target origin.")
    req = _get_requests()
    session = req.Session()
    session.trust_env = False
    fields = login.get("form", {})
    if not isinstance(fields, dict):
        session.close()
        raise ValueError("Authentication 'form' must be an object.")
    try:
        values = {key: _resolve_env(value) for key, value in fields.items()}
        last_request = [0.0]

        def wait_for_slot() -> None:
            remaining = delay - (time.monotonic() - last_request[0])
            if remaining > 0:
                time.sleep(remaining)
            last_request[0] = time.monotonic()

        csrf = login.get("csrf")
        if csrf:
            if not isinstance(csrf, dict) or not csrf.get("path") or not csrf.get("field"):
                raise ValueError("Authentication csrf requires path and field values.")
            csrf_url = _safe_join(base_url, str(csrf["path"]), base_origin=base_origin)
            if not csrf_url:
                raise ValueError("Authentication CSRF path must remain within the target origin.")
            wait_for_slot()
            csrf_response = session.get(
                csrf_url, timeout=timeout, allow_redirects=False, stream=True
            )
            try:
                if csrf_response.status_code >= 400:
                    raise ValueError(f"Authentication CSRF page returned HTTP {csrf_response.status_code}.")
                csrf_bytes = _read_bounded_bytes(csrf_response, MAX_BODY_BYTES)
                if csrf_bytes is None:
                    raise ValueError("Authentication CSRF page exceeded the 1 MB inspection limit.")
            finally:
                csrf_response.close()
            parser = _HiddenInputParser()
            parser.feed(csrf_bytes.decode("utf-8", errors="replace"))
            csrf_value = parser.values.get(str(csrf["field"]))
            if csrf_value is None:
                raise ValueError(f"Authentication CSRF field was not found: {csrf['field']}")
            values[str(csrf["field"])] = csrf_value

        wait_for_slot()
        response = session.request(
            method,
            login_url,
            data=values,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
        try:
            if response.status_code >= 400:
                raise ValueError(f"Authentication request returned HTTP {response.status_code}.")
            login_body = _read_bounded_bytes(response, MAX_BODY_BYTES)
            if login_body is None:
                raise ValueError("Authentication response exceeded the 1 MB inspection limit.")
            marker = login.get("success_marker")
            if marker is not None:
                if not isinstance(marker, str) or not marker or marker.encode("utf-8") not in login_body:
                    raise ValueError("Configured login success marker was not observed.")
        finally:
            response.close()
        session.webvenom_login_marker_observed = bool(login.get("success_marker"))
        session.webvenom_identity_verified = False
        session.webvenom_auth_requests = 1 + int(bool(csrf))
        identity = login.get("identity")
        if identity is not None:
            if not isinstance(identity, dict) or not isinstance(identity.get("marker"), str) or not identity["marker"]:
                raise ValueError("Identity check requires an explicit nonempty marker.")
            identity_url = _safe_join(base_url, str(identity.get("path", "")), base_origin=base_origin)
            if not identity_url:
                raise ValueError("Identity check must remain within the target origin.")
            expected_status = identity.get("status", 200)
            if type(expected_status) is not int or not 200 <= expected_status < 300:
                raise ValueError("Identity status must be an HTTP success code.")
            marker_bytes = identity["marker"].encode("utf-8")
            with req.Session() as guest:
                guest.trust_env = False
                observations = []
                for client in (guest, session):
                    wait_for_slot()
                    with client.get(identity_url, timeout=timeout, allow_redirects=False, stream=True) as check:
                        body = _read_bounded_bytes(check, MAX_BODY_BYTES)
                        if body is None:
                            raise ValueError("Identity response exceeded the inspection limit.")
                        observations.append((check.status_code, marker_bytes in body))
                    session.webvenom_auth_requests += 1
            anonymous_observation, authenticated_observation = observations
            if anonymous_observation[1] or authenticated_observation != (expected_status, True):
                raise ValueError("Identity marker did not distinguish authenticated and anonymous sessions.")
            session.webvenom_identity_verified = True
        return session
    except Exception:
        session.close()
        raise


def _remote_finding(
    vuln_type: VulnerabilityType,
    severity: Severity,
    url: str,
    rule_id: str,
    cwe: str,
    explanation: str,
    snippet: str,
    recommendation: str,
    status: str = "confirmed",
    subtype: str = "",
) -> Finding:
    return Finding(
        vuln_type=vuln_type,
        severity=severity,
        endpoint=url,
        file="HTTP response",
        line=0,
        code_snippet=snippet[:240],
        explanation=explanation,
        fix_recommendation=recommendation,
        source="DAST",
        status=status,
        rule_id=rule_id,
        cwe=cwe,
        subtype=subtype,
    )


def _request_limited(
    session: requests.Session,
    url: str,
    timeout: float,
    delay: float,
    last_request: List[float],
    request_limit: int = MAX_REDIRECTS + 1,
    base_origin: Optional[Tuple[str, str, int]] = None,
    follow_redirects: bool = True,
) -> Tuple[Optional[requests.Response], Optional[str], int]:
    current_url = url
    requests_used = 0
    debug_enabled = logger.isEnabledFor(logging.DEBUG)

    for _ in range(min(MAX_REDIRECTS + 1, request_limit)):
        current = time.monotonic()
        wait = delay - (current - last_request[0])
        if wait > 0:
            time.sleep(wait)
        last_request[0] = time.monotonic()

        parsed_url = urlparse(current_url)
        validated_origin = _validate_parsed_private_url(parsed_url)
        if base_origin is not None and validated_origin != base_origin:
            return None, "Request left the original target origin.", requests_used
        if debug_enabled:
            log_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
            request_started = time.monotonic()
            logger.debug("Requesting %s", log_url)

        requests_used += 1
        try:
            response = session.get(current_url, timeout=timeout, allow_redirects=False, stream=True)
        except _get_requests().RequestException:
            return None, "HTTP request failed.", requests_used

        if debug_enabled:
            logger.debug(
                "Received HTTP %d from %s in %.3fs",
                response.status_code,
                log_url,
                time.monotonic() - request_started,
            )

        if response.is_redirect and follow_redirects:
            location = response.headers.get("Location")
            response.close()
            if not location:
                return None, "Redirect response did not include a Location header.", requests_used
            next_url = _safe_join(current_url, location, base_origin=base_origin or validated_origin)
            if not next_url:
                return None, "Redirect left the original target origin; it was blocked.", requests_used
            current_url = next_url
            continue

        try:
            body_bytes = _read_bounded_bytes(response, MAX_BODY_BYTES)
        except _get_requests().RequestException:
            response.close()
            return None, "HTTP response read failed.", requests_used
        if body_bytes is None:
            return None, "Response exceeded the configured 1 MB inspection limit.", requests_used
        response._content = body_bytes
        response._content_consumed = True
        if debug_enabled:
            logger.debug("Read %d response bytes from %s", len(body_bytes), log_url)
        return response, None, requests_used

    warning = "Request budget exhausted while following redirects." if request_limit <= requests_used else "Redirect limit exceeded."
    return None, warning, requests_used


def _response_contains_canary(response: requests.Response, marker: str = CANARY) -> bool:
    raw = response.content
    enc = (response.encoding or "").lower()
    if "utf-16" in enc or "utf-32" in enc:
        return marker in raw.decode(enc, errors="replace")
    # Fast byte search skips requests.Response.text's pure-Python charset_normalizer scan
    return (_CANARY_BYTES if marker == CANARY else marker.encode("ascii")) in raw


def scan_remote_url(
    target_url: str,
    max_pages: int = 50,
    max_depth: int = 3,
    max_requests: int = 150,
    delay: float = 0.25,
    timeout: float = 5.0,
    active: bool = False,
    auth_config_path: Optional[str] = None,
    browser: bool = False,
) -> ScanResult:
    """Crawl and passively assess one explicitly provided private-network origin."""
    if not 1 <= max_pages <= 500:
        raise ValueError("max_pages must be between 1 and 500.")
    if not 0 <= max_depth <= 8:
        raise ValueError("max_depth must be between 0 and 8.")
    if not 1 <= max_requests <= 1000:
        raise ValueError("max_requests must be between 1 and 1000.")
    if not 0.1 <= delay <= 60:
        raise ValueError("delay must be between 0.1 and 60 seconds.")
    if not 0.1 <= timeout <= 30:
        raise ValueError("timeout must be between 0.1 and 30 seconds.")

    started = time.monotonic()
    parsed_start = urlparse(target_url)
    origin = _validate_parsed_private_url(parsed_start)
    root = urlunparse((parsed_start.scheme, parsed_start.netloc, parsed_start.path or "/", parsed_start.params, parsed_start.query, ""))

    auth_config = _read_auth_config(auth_config_path)
    login_config = auth_config.get("login", {})
    if login_config and not isinstance(login_config, dict):
        raise ValueError("Authentication 'login' must be an object.")
    auth_budget = (1 + int(bool(login_config.get("csrf"))) +
                   2 * int(login_config.get("identity") is not None)) if login_config else 0
    if auth_budget > max_requests:
        raise ValueError("Request budget is too small for the configured authentication workflow.")

    req = _get_requests()
    anonymous = req.Session()
    anonymous.trust_env = False
    authenticated: Optional[requests.Session] = None

    try:
        authenticated = _auth_session(root, auth_config, timeout, delay, base_origin=origin)
        queue = deque([(root, 0)])
        visited: Set[str] = set()
        findings: List[Finding] = []
        forms: List[Dict[str, object]] = []
        last_request = [0.0]
        requests_made = getattr(authenticated, "webvenom_auth_requests", 0)
        result = ScanResult(app_name=f"remote:{origin[1]}", scan_modes=["dast"])
        if active:
            result.scan_modes.extend(("active", "remote-query"))
        if browser:
            result.scan_modes.append("browser")
        if auth_config.get("authorization"):
            result.scan_modes.append("authorization")
        logger.debug(
            "Starting private-target scan of %s (page limit=%d, depth=%d, request budget=%d)",
            root,
            max_pages,
            max_depth,
            max_requests,
        )
        queued = {root}
        page_parser = _PageParser()

        while queue and len(visited) < max_pages and requests_made < max_requests:
            url, depth = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            try:
                response, warning, used = _request_limited(
                    anonymous, url, timeout, delay, last_request, max_requests - requests_made,
                    base_origin=origin,
                )
            except req.RequestException as exc:
                if url == root:
                    raise
                result.incomplete = True
                result.warnings.append(f"{url}: Request failed ({exc})")
                continue
            requests_made += used
            if warning:
                result.incomplete = True
                result.warnings.append(f"{url}: {warning}")
                continue
            if response is None:
                continue
            result.routes_tested += 1

            headers = response.headers
            cookie_headers = headers
            raw_headers = getattr(getattr(response, "raw", None), "headers", None)
            if raw_headers is not None and hasattr(raw_headers, "getlist"):
                raw_cookies = raw_headers.getlist("Set-Cookie")
                if raw_cookies:
                    cookie_headers = {"Set-Cookie": raw_cookies}
            findings.extend(check_security_headers(headers, url))
            findings.extend(check_cookie_security(cookie_headers, url))
            findings.extend(check_response_hardening(headers, url))

            encoding = response.encoding or "utf-8"
            raw_content = response.content
            content_type = headers.get("Content-Type", "").lower()
            is_html = "html" in content_type

            if is_html:
                body = raw_content.decode(encoding, errors="replace")
            else:
                # Avoid decoding huge non-HTML payloads unless HTML sniffing triggers
                prefix = raw_content[:1024].decode(encoding, errors="replace")
                if "<html" in prefix[:512].lower():
                    is_html = True
                    body = raw_content.decode(encoding, errors="replace")
                else:
                    body = prefix

            if response.status_code >= 500:
                findings.append(_remote_finding(
                    VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                    Severity.LOW,
                    url,
                    "PYSEC-DAST-002",
                    "CWE-209",
                    f"A benign GET returned HTTP {response.status_code}. Review error handling for information disclosure.",
                    f"HTTP {response.status_code}; response body omitted",
                    "Return a generic error page and keep diagnostics in server-side logs.",
                    status="potential",
                ))

            if is_html:
                page_parser.reset_page()
                page_parser.feed(body)
                for form in page_parser.forms:
                    action_raw = str(form.get("action", ""))
                    action = _safe_join(url, action_raw, base_origin=origin)
                    forms.append({
                        "page": url,
                        "action": action or action_raw,
                        "method": form.get("method", "get"),
                        "fields": list(form.get("fields", [])),
                    })
                if depth < max_depth and len(queue) + len(visited) < max_pages:
                    seen_raw: Set[str] = set()
                    for link in page_parser.links:
                        if link in seen_raw:
                            continue
                        seen_raw.add(link)
                        child = _safe_join(url, link, base_origin=origin)
                        if (
                            child
                            and child not in visited
                            and child not in queued
                        ):
                            queue.append((child, depth + 1))
                            queued.add(child)
                            if len(queue) + len(visited) >= max_pages:
                                break

                if active:
                    parsed_page = urlparse(url)
                    pairs = parse_qsl(parsed_page.query, keep_blank_values=True)
                    # Existing query parameters only, excluding credential and action-like
                    # parameters; no form submission or mutation requests.
                    sensitive = ("password", "passwd", "token", "secret", "auth", "session",
                                 "key", "csrf", "action", "delete", "logout", "redirect", "next")
                    keys = list(dict.fromkeys(k for k, _ in pairs if not any(s in k.lower() for s in sensitive)))
                    candidates = keys[:8] if pairs else ["pysecure_probe"]
                    if len(keys) > 8:
                        result.incomplete = True
                        result.warnings.append("Active parameter limit reached; additional query parameters were not probed.")
                    for key in candidates:
                        if requests_made >= max_requests:
                            result.incomplete = True
                            result.warnings.append("Active reflection checks stopped at the request budget.")
                            break
                        marker = CANARY if not pairs else "wv-canary-" + secrets.token_hex(8)
                        # A pre-existing marker must not become reflection evidence.
                        if _response_contains_canary(response, marker):
                            continue
                        changed = [(k, marker if k == key else v) for k, v in pairs] if pairs else [(key, marker)]
                        canary_url = urlunparse(parsed_page._replace(query=urlencode(changed)))
                        canary_response, canary_warning, used = _request_limited(
                            anonymous, canary_url, timeout, delay, last_request,
                            max_requests - requests_made, base_origin=origin,
                        )
                        requests_made += used
                        if canary_warning:
                            result.incomplete = True
                            result.warnings.append(f"Active reflection check failed: {canary_warning}")
                        elif (canary_response is not None and
                              "html" in canary_response.headers.get("Content-Type", "").lower() and
                              _response_contains_canary(canary_response, marker)):
                            findings.append(_remote_finding(
                                VulnerabilityType.XSS, Severity.MEDIUM, url, "PYSEC-DAST-001", "CWE-79",
                                "A harmless marker absent from the baseline was reflected in an HTML response. This is potential output-encoding evidence, not executable XSS.",
                                f"Reflected query parameter: {key}",
                                "Contextually encode untrusted data and review the response context.",
                                status="potential",
                                subtype="discovered-query-parameter-reflection",
                            ))

        if queue and requests_made >= max_requests:
            result.incomplete = True
            result.warnings.append("Crawl stopped at the request budget with queued pages remaining.")
        result.routes_scanned = len(visited)
        result.forms_discovered = forms

        anonymous.cookies.clear()
        requests_made += _run_authorization_checks(
            target_url, auth_config, authenticated, timeout, delay, last_request,
            max_requests - requests_made, findings, result,
            anonymous=anonymous, base_origin=origin,
        )

        if browser:
            requests_made += _run_browser_crawl(
                root, timeout, delay, max_requests - requests_made, max_pages, max_depth, result,
                findings, authenticated,
            )

        result.requests_attempted = requests_made
        result.findings = _deduplicate(findings)
        result.scan_duration_seconds = time.monotonic() - started
        logger.debug(
            "Remote scan completed: %d pages, %d forms, %d/%d requests, %d findings, %.3fs",
            result.routes_scanned,
            len(result.forms_discovered),
            requests_made,
            max_requests,
            len(result.findings),
            result.scan_duration_seconds,
        )
        return result
    finally:
        anonymous.close()
        if authenticated is not None:
            authenticated.close()


def _run_authorization_checks(
    base_url: str,
    config: dict,
    authenticated: Optional[requests.Session],
    timeout: float,
    delay: float,
    last_request: List[float],
    budget: int,
    findings: List[Finding],
    result: ScanResult,
    anonymous: Optional[requests.Session] = None,
    base_origin: Optional[Tuple[str, str, int]] = None,
) -> int:
    rules = config.get("authorization", [])
    if not rules:
        return 0
    if authenticated is None:
        result.incomplete = True
        result.warnings.append("Authorization rules configured but no authenticated login workflow was provided.")
        return 0

    identity_verified = getattr(authenticated, "webvenom_identity_verified", False)
    if not identity_verified:
        result.warnings.append("Independent session identity marker not verified; authorization results are potential only.")
    owns_anon = anonymous is None
    if anonymous is None:
        anonymous = _get_requests().Session()
        anonymous.trust_env = False

    requests_used = 0
    try:
        for rule in rules:
            if budget <= 0:
                result.incomplete = True
                result.warnings.append("Authorization checks stopped at the request budget.")
                return requests_used
            path = str(rule.get("path", ""))
            url = _safe_join(base_url, path, base_origin=base_origin)
            if not url:
                result.incomplete = True
                result.warnings.append(f"Skipped out-of-scope authorization path: {path}")
                continue
            blocked = set(rule.get("unauthenticated_statuses", [401, 403, 302]))
            expected = set(rule.get("authenticated_statuses", [200]))
            anonymous.cookies.clear()
            anon_response, warning, used = _request_limited(
                anonymous, url, timeout, delay, last_request, budget,
                base_origin=base_origin, follow_redirects=False,
            )
            budget -= used
            requests_used += used
            if warning or anon_response is None:
                result.incomplete = True
                result.warnings.append(f"Authorization check failed for {path}: {warning}")
                continue
            auth_response, warning, used = _request_limited(
                authenticated, url, timeout, delay, last_request, budget,
                base_origin=base_origin, follow_redirects=False,
            )
            budget -= used
            requests_used += used
            if warning or auth_response is None:
                result.incomplete = True
                result.warnings.append(f"Authenticated authorization check failed for {path}: {warning}")
                continue
            if (anon_response.status_code not in blocked and anon_response.status_code in expected
                    and auth_response.status_code in expected):
                marker = rule.get("protected_marker")
                if marker is not None and (not isinstance(marker, str) or not marker):
                    raise ValueError("Authorization protected_marker must be a nonempty string.")
                if marker and (marker.encode("utf-8") not in anon_response.content or marker.encode("utf-8") not in auth_response.content):
                    continue
                findings.append(_remote_finding(
                    VulnerabilityType.BROKEN_ACCESS_CONTROL,
                    Severity.HIGH,
                    url,
                    "PYSEC-AUTHZ-001",
                    "CWE-862",
                    ("Configured session identity was independently distinguished, and both responses contained the declared protected marker; review its sensitivity."
                     if identity_verified and marker else
                     "Anonymous and authenticated responses both matched configured success statuses; verify protected content and identity before confirming access control failure."),
                    f"anonymous={anon_response.status_code}, authenticated={auth_response.status_code}",
                    "Enforce authorization on the server for this resource and verify the user's role before returning data.",
                    status="potential",
                ))
        return requests_used
    finally:
        if owns_anon:
            anonymous.close()


def _run_browser_crawl(
    root: str,
    timeout: float,
    delay: float,
    budget: int,
    page_limit: int,
    max_depth: int,
    result: ScanResult,
    findings: List[Finding],
    authenticated: Optional[requests.Session],
) -> int:
    if budget <= 0:
        result.incomplete = True
        result.warnings.append("Browser scan skipped: request budget exhausted.")
        return 0
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        result.incomplete = True
        result.warnings.append("Browser scan requested but Playwright is not installed; install webvenom[browser].")
        return 0
    visited = set()
    request_count = 0
    root_origin = _origin(root)
    root_host = urlparse(root).hostname
    with sync_playwright() as playwright:
        browser = None
        transport = _get_requests().Session()
        transport.trust_env = False
        try:
            browser = playwright.chromium.launch(headless=True, args=["--disable-background-networking"])
            context = browser.new_context(service_workers="block")
            page = context.new_page()
            last_request = [0.0]
            context = page.context
            if authenticated is not None:
                cookies = []
                for cookie in authenticated.cookies:
                    browser_cookie = {
                        "name": cookie.name,
                        "value": cookie.value,
                        "domain": cookie.domain or root_host,
                        "path": cookie.path or "/",
                        "secure": bool(cookie.secure),
                        "httpOnly": bool(cookie.has_nonstandard_attr("HttpOnly")),
                    }
                    if cookie.expires is not None:
                        browser_cookie["expires"] = cookie.expires
                    cookies.append(browser_cookie)
                if cookies:
                    context.add_cookies(cookies)

            marker = "wv-browser-" + secrets.token_hex(16)
            page.add_init_script(
                """(() => {
                    const marker = __WV_MARKER__;
                    window.__pysecureSinkHits = [];
                    const record = (value, sink) => {
                        if (String(value).includes(marker)) window.__pysecureSinkHits.push(sink);
                    };
                    for (const sink of ['innerHTML', 'outerHTML']) {
                        const descriptor = Object.getOwnPropertyDescriptor(Element.prototype, sink);
                        if (descriptor && descriptor.set && descriptor.configurable) {
                            Object.defineProperty(Element.prototype, sink, {
                                ...descriptor,
                                set(value) { record(value, sink); return descriptor.set.call(this, value); }
                            });
                        }
                    }
                    const fragment = Range.prototype.createContextualFragment;
                    Range.prototype.createContextualFragment = function(value) {
                        record(value, 'createContextualFragment');
                        return fragment.call(this, value);
                    };
                    const parse = DOMParser.prototype.parseFromString;
                    DOMParser.prototype.parseFromString = function(value, mime) {
                        if (mime === 'text/html') record(value, 'DOMParser.parseFromString');
                        return parse.call(this, value, mime);
                    };
                    const adjacent = Element.prototype.insertAdjacentHTML;
                    Element.prototype.insertAdjacentHTML = function(position, value) {
                        record(value, 'insertAdjacentHTML');
                        return adjacent.call(this, position, value);
                    };
                    for (const sink of ['write', 'writeln']) {
                        const original = document[sink].bind(document);
                        document[sink] = (...values) => { values.forEach(value => record(value, 'document.' + sink)); return original(...values); };
                    }
                })();""".replace("__WV_MARKER__", json.dumps(marker))
            )

            def restrict_route(route) -> None:
                nonlocal request_count
                try:
                    if request_count >= budget:
                        route.abort()
                    elif route.request.method in ("GET", "HEAD") and _origin(route.request.url) == root_origin:
                        request_count += 1
                        wait = delay - (time.monotonic() - last_request[0])
                        if wait > 0:
                            time.sleep(wait)
                        last_request[0] = time.monotonic()
                        # Stream and bound decoded bytes before handing any body
                        # to Chromium. Browser cookies are a read-only snapshot;
                        # response cookie updates are deliberately not replayed.
                        excluded_request = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}
                        headers = {k: v for k, v in route.request.all_headers().items()
                                   if k.lower() not in excluded_request}
                        transport.cookies.clear()
                        with transport.request(route.request.method, route.request.url,
                                               headers=headers, timeout=timeout,
                                               allow_redirects=False, stream=True) as response:
                            if 300 <= response.status_code < 400:
                                route.abort()
                                return
                            body = _read_bounded_bytes(response, MAX_BODY_BYTES)
                            if body is None:
                                result.incomplete = True
                                result.warnings.append("Browser resource exceeded the 1 MB inspection limit; blocked.")
                                route.abort()
                                return
                            excluded_response = {"content-encoding", "content-length", "transfer-encoding",
                                                 "connection", "set-cookie"}
                            safe_headers = {k: v for k, v in response.headers.items()
                                            if k.lower() not in excluded_response}
                            route.fulfill(status=response.status_code, headers=safe_headers, body=body)
                    else:
                        route.abort()
                except Exception as exc:
                    result.incomplete = True
                    result.warnings.append(f"Browser transport failed: {type(exc).__name__}")
                    route.abort()

            context.route("**/*", restrict_route)
            if not hasattr(context, "route_web_socket"):
                result.incomplete = True
                result.warnings.append("Browser scan skipped: WebSocket scope enforcement unavailable.")
                return 0
            context.route_web_socket("**/*", lambda ws: ws.close())
            root_probe = root + ("&" if "?" in root else "?") + "pysecure_browser=" + marker
            page.goto(root_probe, wait_until="domcontentloaded", timeout=int(timeout * 1000))
            visited.add(urlunparse((*urlparse(root)[:4], "", "")))
            seen_forms = {
                (form.get("page"), form.get("action"), form.get("method"), tuple(form.get("fields", [])))
                for form in result.forms_discovered
            }
            _collect_browser_forms(page, root, result, seen_forms)
            _collect_dom_sink_hits(page, root, findings)
            initial_links = page.locator("a[href]").evaluate_all(
                "(nodes) => nodes.map(node => node.href)"
            )
            queue = deque((link, 1) for link in initial_links) if max_depth > 0 else deque()
            while queue and len(visited) < page_limit and request_count < budget:
                link, depth = queue.popleft()
                safe_link = _safe_join(root, link, base_origin=root_origin)
                page_url = urlunparse((*urlparse(safe_link)[:4], "", "")) if safe_link else ""
                if not safe_link or page_url in visited:
                    continue
                try:
                    probe_url = safe_link + ("&" if "?" in safe_link else "?") + "pysecure_browser=" + marker
                    page.goto(probe_url, wait_until="domcontentloaded", timeout=int(timeout * 1000))
                    visited.add(page_url)
                    _collect_browser_forms(page, safe_link, result, seen_forms)
                    _collect_dom_sink_hits(page, safe_link, findings)
                    if depth < max_depth and len(queue) + len(visited) < page_limit:
                        child_links = page.locator("a[href]").evaluate_all(
                            "(nodes) => nodes.map(node => node.href)"
                        )
                        queue.extend((child, depth + 1) for child in child_links)
                except Exception as exc:
                    result.incomplete = True
                    result.warnings.append(f"Browser navigation failed for {safe_link}: {exc}")
            result.browser_pages_tested = len(visited)
            if request_count >= budget:
                result.incomplete = True
                result.warnings.append("Browser request budget reached; additional browser requests were blocked.")
        except Exception as exc:
            result.incomplete = True
            result.warnings.append(f"Browser scan failed: {type(exc).__name__}")
        finally:
            if browser is not None:
                browser.close()
            transport.close()
    return request_count


def _collect_browser_forms(
    page, page_url: str, result: ScanResult, existing: Optional[set] = None
) -> None:
    discovered = page.locator("form").evaluate_all(
        """forms => forms.map(form => ({
            action: form.action,
            method: (form.method || 'get').toLowerCase(),
            fields: Array.from(form.querySelectorAll('input,textarea,select'))
                .map(field => field.name).filter(Boolean)
        }))"""
    )
    if existing is None:
        existing = {
            (form.get("page"), form.get("action"), form.get("method"), tuple(form.get("fields", [])))
            for form in result.forms_discovered
        }
    for form in discovered:
        key = (page_url, form["action"], form["method"], tuple(form["fields"]))
        if key not in existing:
            result.forms_discovered.append({"page": page_url, **form})
            existing.add(key)


def _collect_dom_sink_hits(page, page_url: str, findings: List[Finding]) -> None:
    sinks = page.evaluate("window.__pysecureSinkHits || []")
    for sink in sinks:
        findings.append(_remote_finding(
            VulnerabilityType.XSS,
            Severity.MEDIUM,
            page_url,
            "PYSEC-DAST-003",
            "CWE-79",
            "The browser observed a query canary passed into a DOM HTML sink. This is a potential DOM XSS issue and was not tested with executable markup.",
            f"Canary reached {sink}",
            "Avoid HTML parsing sinks for untrusted data; use textContent and context-appropriate output encoding.",
            status="potential",
        ))


def _deduplicate(findings: List[Finding]) -> List[Finding]:
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.rule_id, finding.endpoint, finding.code_snippet)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique
