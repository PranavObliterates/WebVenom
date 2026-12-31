"""Versioned finding correlation within a project, after export redaction."""

from hashlib import sha256
import json

from ..models.owasp import finding_subtype


def finding_fingerprint(finding):
    """Stable across report order, grading, status, message and edition changes.

    Call on an export copy. No source snippets, response data, request query
    strings, fragment values or advice enter the location key. Location changes
    can change the key. Repeated observations at one location can share a key.
    """
    endpoint = (finding.endpoint or "").partition("?")[0].partition("#")[0]
    fields = [
        "webvenom:finding:v1",
        finding.rule_id or finding.vuln_type.value,
        finding.source,
        finding.cwe,
        finding_subtype(finding),
        (finding.file or "").replace("\\", "/"),
        finding.line,
        endpoint,
    ]
    payload = json.dumps(fields, ensure_ascii=True, separators=(",", ":"))
    return "wv1-" + sha256(payload.encode("ascii")).hexdigest()[:32]
