"""Best-effort export redaction, preserving raw objects for local analysis.

Never interpret redaction as a guarantee that arbitrary application data is
non-sensitive. External AI receives only validated category metadata.
"""
from dataclasses import fields, replace
import re
from typing import Iterable

MASK = "[REDACTED]"
_NAME = r"(?:password|passwd|pwd|secret(?:[_-]key)?|(?:api|access|refresh|auth|session|private|client)[_-]?(?:key|token|secret)|authorization|token)"
_ASSIGNMENT = re.compile(
    rf"(?i)(?<![\w-])(?:{_NAME})\b[\"']?\s*[:=]\s*(?:"
    r"(?P<quote>['\"])(?P<quoted>[^'\"\r\n]+)(?P=quote)|(?P<bare>[^ \t\r\n&;,\"'<>\[\]{}()]+))"
)
_BEARER = re.compile(r"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/-]{6,}={0,2})")
_USERINFO = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s@]+)@")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_TOKEN = re.compile(r"\b(?:AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:live-|proj-)?[A-Za-z0-9_-]{20,})\b")
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_COOKIE = re.compile(r"(?im)(?<![\w-])(?:Cookie|Set-Cookie):[ \t]*([^\r\n]+)")


def _texts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _texts(item)


def _secret_candidates(text):
    for match in _ASSIGNMENT.finditer(text):
        value = match.group("quoted") or match.group("bare")
        if value and value not in ("[REDACTED]", "Bearer", "Basic"):
            yield value
    for pattern in (_BEARER, _USERINFO, _COOKIE):
        for match in pattern.finditer(text):
            yield match.group(1)
    for pattern in (_JWT, _TOKEN, _PEM):
        yield from (match.group(0) for match in pattern.finditer(text))


def redact_text(text: str, known_values: Iterable[str] = ()) -> str:
    """Redact recognized secret shapes and exact known values (length >= 4)."""
    # Replace values rather than variable names, preserving useful diagnostic context.
    candidates = set(_secret_candidates(text))
    candidates.update(known_values)
    for value in sorted(candidates, key=lambda item: (-len(item), item)):
        if len(value) >= 4 and value != MASK:
            text = text.replace(value, MASK)
    # Short quoted or explicit credential assignments still require masking
    # at their exact location, without replacing ubiquitous short strings.
    def mask_assignment(match):
        value = match.group("quoted") or match.group("bare")
        if value in ("Bearer", "Basic"):
            return match.group(0)
        if value:
            start = match.start("quoted" if match.group("quoted") is not None else "bare") - match.start()
            return match.group(0)[:start] + MASK + match.group(0)[start + len(value):]
        return match.group(0)
    return _ASSIGNMENT.sub(mask_assignment, text)


def redacted_result(result, known_values: Iterable[str] = ()):
    """Return an export-safe copy with consistent masking across text fields."""
    values = set(known_values)
    metadata = [result.app_name, result.warnings, result.forms_discovered, result.dependency_inventory]
    for finding in result.findings:
        metadata.extend(getattr(finding, field.name) for field in fields(finding)
                        if isinstance(getattr(finding, field.name), str))
    for text in _texts(metadata):
        values.update(_secret_candidates(text))

    # Avoid replacing a common word such as 'true' everywhere, while masking
    # it in its credential-assignment context.
    known = tuple(value for value in values if len(value) >= 6 and value != MASK)
    def clean(value):
        if isinstance(value, str):
            return redact_text(value, known)
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, tuple):
            return tuple(clean(item) for item in value)
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()}
        return value

    return replace(
        result, app_name=clean(result.app_name), warnings=clean(result.warnings),
        forms_discovered=clean(result.forms_discovered), dependency_inventory=clean(result.dependency_inventory),
        findings=[replace(finding, **{
            field.name: clean(getattr(finding, field.name)) for field in fields(finding)
            if isinstance(getattr(finding, field.name), str)
        }) for finding in result.findings],
    )
