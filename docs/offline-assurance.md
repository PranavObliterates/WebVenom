# Offline evidence guide

Use synthetic observations in application tests. Keep keys, nonces, salts, passwords and raw records out of control inputs. The library checks supplied facts. Collect policy approvals independently from the application under test.

```python
from webvenom import verify_controls

samples = {
    "nonce_accounting": [dict(operations=4, unique_key_nonce_pairs=4, complete=True)],
    "encryption_approval": [dict(approved_profile="A", effective_profile="A",
                                 valid_from=10, expires_at=20, observed_at=10, revoked=False)],
    "salt_management": [dict(records=4, provider_managed=4, overrides=0)],
    "generator_approval": [dict(approved_provider="example", approved_version="1",
                                active_provider="example", active_version="1", fallback_used=False)],
    "handler_scope": [dict(caught_types=["builtins.ValueError"],
                           approved_types=["builtins.ValueError"])],
    "java_throws": [dict(declared_types=["java.io.IOException"], inventory_complete=True)],
}
result = verify_controls("example", samples)
assert len(result.control_results) == 6 and not result.incomplete and not result.findings
```

| CWE | Contract and remaining responsibility |
|---|---|
| 323 | Compare provider counts across the full key lifetime, including restarts. Equal counts require a complete inventory. The caller must establish its integrity. |
| 326 | Check the approved profile at a caller-supplied time in the half-open window [valid_from, expires_at). Use the same clock and units. A reviewer must assess the strength of the approved profile. |
| 760 | Require provider management of every record with zero overrides. This cannot measure salt randomness. |
| 1241 | Match the approved provider and version, rejecting reported fallback. The caller verifies the actual loaded provider. |
| 396 | Supply resolved Python class names for one handler and its allowed types. Broad built-in handlers fail even when listed. No source parsing occurs here. |
| 397 | Supply Java method declarations from reflection, including empty declarations. See tests/ThrowsReceipt.java. Inventory completeness is caller supplied. |

## Application assurance helpers

Use `webvenom.assurance.booking_snapshot` once per independent store. Supply a capacity, expected mapping from logical request ID to quantity, and a list of committed (ID, quantity) tuples. Preserve duplicate rows. A pending checkpoint returns None. After the checkpoint, True requires one exact row per expected ID within capacity. Use an independent replication watermark or agreed deadline. An early empty read cannot establish rollback.

Install `pip install ".[signing]"` for `webvenom.assurance.verify_release`. Supply artifact bytes, detached signature bytes and an independently pinned raw Ed25519 public key as keyword arguments. Require True before consuming those same bytes. Reject missing evidence or errors. Verify release identity, freshness and publisher trust separately. These helpers add no automatic scanner credit.
