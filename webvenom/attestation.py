"""Bind a private offline test run to a release and the public policy catalogue."""

from hashlib import sha256
import json

from security_scanner.verification import control_catalog


def _json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _snapshot(value):
    try:
        return _copy_json(value)
    except RecursionError:
        raise ValueError("Expected a finite JSON tree within the recursion limit") from None


def _copy_json(value):
    # Reject implicit key conversion, tuples, floats and custom objects. The
    # signed tree must be the same plain JSON data that the policies evaluate.
    if type(value) is dict and all(type(key) is str for key in value):
        return {key: _copy_json(item) for key, item in value.items()}
    if type(value) is list:
        return [_copy_json(item) for item in value]
    if type(value) in (str, int, bool) or value is None:
        return value
    raise ValueError("Signed observations require plain JSON values and string keys")


def _message(release_digest, snapshot, issued_at, expires_at):
    if (
        type(issued_at) is not int
        or type(expires_at) is not int
        or not 0 <= issued_at < expires_at
    ):
        raise ValueError("Invalid observation validity window")
    return _json(
        [
            "webvenom:observations:v1",
            release_digest,
            sha256(_json(control_catalog())).hexdigest(),
            sha256(_json(snapshot)).hexdigest(),
            issued_at,
            expires_at,
        ]
    )


def observation_message(
    *, release: bytes, observations: dict, issued_at: int, expires_at: int
) -> bytes:
    """Build the exact message for an external test runner to sign with Ed25519."""
    if type(release) is not bytes or not release or type(observations) is not dict:
        raise ValueError("Expected nonempty release bytes and a policy object")
    return _message(
        sha256(release).hexdigest(), _snapshot(observations), issued_at, expires_at
    )


def check_observations(observations, release_digest, as_of, receipt, key, required):
    """Return the checked input tree and an independent signature decision."""
    from .assurance import verify_release

    if type(required) is not bool:
        raise ValueError("Expected a Boolean signing requirement")
    if not required and receipt is None and key is None:
        return observations, "unsigned"
    if type(observations) is not dict:
        raise ValueError("Expected a policy object")
    snapshot = _snapshot(observations)
    if receipt is None:
        return snapshot, "missing"
    if key is None:
        return snapshot, "untrusted"
    if type(receipt) is not dict or receipt.keys() != {
        "issued_at",
        "expires_at",
        "signature",
    }:
        return snapshot, "invalid"
    start, end, signature = (
        receipt["issued_at"],
        receipt["expires_at"],
        receipt["signature"],
    )
    try:
        message = _message(release_digest, snapshot, start, end)
        if not verify_release(
            artifact=message, signature=signature, trusted_public_key=key
        ):
            return snapshot, "invalid"
    except ValueError:
        return snapshot, "invalid"
    if not start <= as_of < end:
        return snapshot, "out-of-window"
    return snapshot, "verified"
