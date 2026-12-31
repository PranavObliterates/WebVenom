"""Opt-in checks for independent observations. No raw identifiers are returned."""


def booking_snapshot(*, capacity, expected, committed, checkpoint_reached):
    """Compare one settled store with the expected logical bookings after retries.

    expected is a dict of unique synthetic request IDs to quantities. committed
    is a list of (request ID, quantity) tuples from a fresh reader. Call once
    per store after the agreed replication checkpoint. None means incomplete.
    """
    if type(capacity) is not int or capacity < 0 or type(checkpoint_reached) is not bool:
        raise ValueError("Invalid checkpoint or capacity")
    if type(expected) is not dict or type(committed) is not list:
        raise ValueError("Invalid snapshot")

    def valid(row):
        return (
            type(row) is tuple and len(row) == 2 and type(row[0]) is str
            and bool(row[0]) and row[0].strip() == row[0]
            and type(row[1]) is int and row[1] > 0
        )

    if not all(map(valid, expected.items())) or not all(map(valid, committed)):
        raise ValueError("Invalid booking row")
    if not checkpoint_reached:
        return None
    return (
        len(committed) == len(expected) == len(dict(committed))
        and dict(committed) == expected
        and sum(expected.values()) <= capacity
    )


def verify_release(*, artifact, signature, trusted_public_key):
    """Verify an exact byte string against a separately pinned Ed25519 public key.

    Requires the signing extra. Callers must install the very same verified
    bytes and separately enforce release version and trust policy.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not all(type(item) is bytes and item for item in (artifact, signature, trusted_public_key)):
        raise ValueError("Missing or invalid release evidence")
    key = Ed25519PublicKey.from_public_bytes(trusted_public_key)
    try:
        key.verify(signature, artifact)
    except InvalidSignature:
        return False
    return True


def review_message(*, release_sha256, cwe, evidence_sha256, decision, issued_at, expires_at):
    """Canonical v1 bytes to sign externally. Times are integer UTC epoch seconds."""
    import json
    import re
    from security_scanner.verification.review import SPECIALIST

    if any(type(v) is not str or not re.fullmatch("[0-9a-f]{64}", v)
           for v in (release_sha256, evidence_sha256)):
        raise ValueError("Expected lowercase SHA-256 digests")
    if type(cwe) is not str or cwe not in {f"CWE-{n}" for n in SPECIALIST}:
        raise ValueError("Unknown specialist review")
    if type(decision) is not str or decision not in ("approved", "rejected"):
        raise ValueError("Invalid review decision")
    if type(issued_at) is not int or type(expires_at) is not int or not 0 <= issued_at < expires_at:
        raise ValueError("Invalid validity window")
    return json.dumps(
        ["webvenom:review:v1", release_sha256, cwe, evidence_sha256, decision, issued_at, expires_at],
        separators=(",", ":"),
    ).encode("ascii")


_DOCUMENT_PREFIX = b"webvenom:documents:v1\n"


def review_evidence(cwe, documents):
    """Build deterministic evidence bytes for the existing review_message API.

    The reviewer signs a role-specific manifest. The verifier recreates it
    from the actual supporting records without parsing or exporting them.
    """
    import hashlib
    import json
    from security_scanner.verification.review import DOCUMENT_ROLES

    expected = {f"CWE-{n}": roles for n, roles in DOCUMENT_ROLES.items()}
    if type(cwe) is not str or cwe not in expected:
        raise ValueError("Expected a specialist CWE")
    if type(documents) is not dict or set(documents) != set(expected[cwe]):
        raise ValueError("Expected exactly the document roles listed by review_plan")
    digests = {}
    for role in expected[cwe]:
        data = documents[role]
        if type(data) is not bytes or not data.strip():
            raise ValueError("Supply nonempty document bytes")
        digests[role] = hashlib.sha256(data).hexdigest()
    if len(set(digests.values())) != len(digests):
        raise ValueError("Supply distinct records for separate roles")
    return _DOCUMENT_PREFIX + json.dumps(
        [cwe, digests], sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def _review_status(cwe, receipt, key, release_sha256, as_of, documents, runner_key):
    import hashlib

    if receipt is None:
        return "missing"
    if key is None:
        return "untrusted"
    fields = {"evidence", "decision", "issued_at", "expires_at", "signature"}
    if type(receipt) is not dict or receipt.keys() != fields:
        return "invalid"
    evidence = receipt["evidence"]
    if type(evidence) is not bytes or not evidence:
        return "invalid"
    try:
        message = review_message(
            release_sha256=release_sha256, cwe=cwe,
            evidence_sha256=hashlib.sha256(evidence).hexdigest(), decision=receipt["decision"],
            issued_at=receipt["issued_at"], expires_at=receipt["expires_at"],
        )
        if not verify_release(artifact=message, signature=receipt["signature"], trusted_public_key=key):
            return "invalid"
    except ValueError:
        return "invalid"
    if not receipt["issued_at"] <= as_of < receipt["expires_at"]:
        return "out-of-window"
    # A signed rejection remains a rejection even if evidence files are missing.
    if receipt["decision"] == "rejected":
        return "rejected"
    if not evidence.strip():
        return "invalid"
    if documents is not None or evidence.startswith(_DOCUMENT_PREFIX):
        if documents is None or cwe not in documents:
            return "documents-required"
        try:
            expected = review_evidence(cwe, documents[cwe])
        except ValueError:
            return "invalid-documents"
        if evidence != expected:
            return "document-mismatch"
    if key == runner_key:
        return "runner-key-reused"
    return "approved"


def verify_suite(app_name, observations, *, release: bytes, as_of: int,
                 reviews=None, trusted_keys=None, review_documents=None,
                 observation_receipt=None, observation_key=None,
                 require_signed_observations=False):
    """Require every offline policy and four release-specific independent reviews.

    Supply keys from a separately maintained trust store, keyed by CWE. No
    trust is inferred from evidence. Omitted policies remain incomplete.
    Passing review_documents (even an empty mapping) requires manifest-backed
    approval for all four specialist reviews. Never supply a key from a review.
    Require signed observations to reject a missing test-runner receipt.
    Either signing argument also enables verification without a fallback.
    A verified runner key cannot independently approve the same release.
    """
    import hashlib
    from .attestation import check_observations
    from security_scanner.verification import control_catalog, verify_controls
    from security_scanner.verification.review import SPECIALIST

    if type(release) is not bytes or not release or type(as_of) is not int or as_of < 0:
        raise ValueError("Expected release bytes and an integer UTC timestamp")
    reviews = {} if reviews is None else reviews
    trusted_keys = {} if trusted_keys is None else trusted_keys
    required = [f"CWE-{n}" for n in sorted(SPECIALIST)]
    for entries in (reviews, trusted_keys, {} if review_documents is None else review_documents):
        if type(entries) is not dict or set(entries).difference(required):
            raise ValueError("Supply specialist entries keyed by CWE")
    digest = hashlib.sha256(release).hexdigest()
    snapshot, status = check_observations(
        observations, digest, as_of, observation_receipt, observation_key,
        require_signed_observations,
    )
    result = verify_controls(app_name, snapshot, required=[c["name"] for c in control_catalog()])
    result.release_sha256 = digest
    result.observation_signature = status
    if status not in ("verified", "unsigned"):
        result.incomplete = True
        result.warnings.append(f"Observation signature required ({status})")
    result.review_documents_required = review_documents is not None
    result.specialist_reviews = tuple(
        (cwe, _review_status(cwe, reviews.get(cwe), trusted_keys.get(cwe),
                             result.release_sha256, as_of, review_documents,
                             observation_key if status == "verified" else None))
        for cwe in required
    )
    for cwe, state in result.specialist_reviews:
        if state != "approved":
            result.incomplete = True
            result.warnings.append(f"{cwe} independent approval required ({state})")
    return result
