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
