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


def _review_status(cwe, receipt, key, release_sha256, as_of):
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
    return receipt["decision"]


def verify_suite(app_name, observations, *, release: bytes, as_of: int, reviews=None, trusted_keys=None):
    """Require every offline policy and four release-specific independent reviews.

    Supply keys from a separately maintained trust store, keyed by CWE. No
    trust is inferred from evidence. Omitted policies remain incomplete.
    """
    import hashlib
    from security_scanner.verification import control_catalog, verify_controls
    from security_scanner.verification.review import SPECIALIST

    if type(release) is not bytes or not release or type(as_of) is not int or as_of < 0:
        raise ValueError("Expected release bytes and an integer UTC timestamp")
    reviews = {} if reviews is None else reviews
    trusted_keys = {} if trusted_keys is None else trusted_keys
    required = [f"CWE-{n}" for n in sorted(SPECIALIST)]
    for entries in (reviews, trusted_keys):
        if type(entries) is not dict or set(entries).difference(required):
            raise ValueError("Supply specialist entries keyed by CWE")
    result = verify_controls(app_name, observations, required=[c["name"] for c in control_catalog()])
    result.release_sha256 = hashlib.sha256(release).hexdigest()
    result.specialist_reviews = tuple(
        (cwe, _review_status(cwe, reviews.get(cwe), trusted_keys.get(cwe), result.release_sha256, as_of))
        for cwe in required
    )
    for cwe, state in result.specialist_reviews:
        if state != "approved":
            result.incomplete = True
            result.warnings.append(f"{cwe} independent approval required ({state})")
    return result
