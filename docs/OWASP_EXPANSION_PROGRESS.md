# Sequential OWASP expansion

Order: A01 → A10. Do not advance until all entries in the current category have a tested bounded detector or a specific documented manual/unsupported disposition. Manual checks never count as automated detection.

## A01 — active, not complete
Baseline d7001dbf0bd52de4d27048edaa36f868d198e383: 7 of 40 listed CWEs have candidate checks. This batch adds CWE-219, 377, 548, 732 with explicit static patterns, positive/negative/shadowing and JSON integration controls. Expected registry count 11/40, subject to CI. No claim of exhaustive detection or deployment exposure. Review CI at the exact code revision before crediting this batch. Next: resolve remaining A01 entries; prioritize object-level authorization, resource ownership, symlink/temporary directory and explicit exposure controls. Keep all unsupported entries visible.

No new branches or PRs. Only fast-forward main. No autonomous subagent execution is claimed.

## A01 — second batch

Verified predecessor `4292713fe1fae9e4b9f6a8e0f56535f1aa5a2a95`: [CI 52386843619](https://github.com/PranavObliterates/WebVenom/actions/runs/52386843619), six jobs passed, Python 3.12 271 passed / 4 optional browser skips (dedicated browser job passed). Baseline 11/40.

Added bounded SAST candidates for CWE-59 (explicit unrestricted tar extraction with a resolved context manager), CWE-552 (literal sensitive-named file sent through Flask), CWE-615 (credential-shaped source comments, without exporting matched values). Positive, negative, ambiguous/shadowed bindings and cross-format reporting controls added. Expected 14/40, **pending exact-commit CI**. No real archive extraction, files served, or credential validation. References: https://cwe.mitre.org/data/definitions/59.html, https://cwe.mitre.org/data/definitions/552.html, https://cwe.mitre.org/data/definitions/615.html.

### Manual verification dispositions (not automated coverage)

All tests below use disposable synthetic accounts, local fixtures and read-only observations; record expected policy, actual result, role/tenant, resource identifier and build revision. Never use real customer data or credentials.

| CWE | Manual verification protocol and remaining gap |
|---|---|
| 639 | Create two equal-role users with distinct owned synthetic objects. Verify each can read its own object, cannot read the other's object via a known fixture identifier, and anonymous access is denied. Capture response content markers rather than status alone. No generic ownership oracle exists. |
| 863 | For an explicit role/action/resource policy, compare permitted and denied fixture cases using distinct verified identities. Inspect server-side decisions for mismatched role, resource and tenant. Existing anonymous-content checks do not establish correctness of authorization logic. |
| 285 | Inventory routes and service operations against a deny-by-default access matrix; verify each expected allow and deny using synthetic identities and resources. Application policy cannot be inferred reliably from missing decorators. |
| 284 | Review trust boundaries and resource inventory; verify each documented access restriction with an authorized and an unauthorized fixture actor. Broad access-control weakness; avoid double counting child findings. |
| 281 | Record initial resource permissions; apply a permitted permission change to a disposable resource via the documented workflow; independently inspect effective permissions and verify denied actor remains denied. No generic mutation protocol or ACL semantics. |
| 282 | Create a disposable resource with known owner, perform an authorized transfer, verify effective owner and old/new actor access; compare to declared policy. Ownership state and intended semantics are application-specific. |
| 283 | Compare expected owner/role semantics against effective permissions for synthetic resources, including separate same-role users; inspect ownership metadata, not only HTTP success. No universal ownership oracle. |

Next: verify this batch's CI, then continue A01 with remaining file exposure, path-specific and authorization checks where justified. These seven manual dispositions remain reviewable and never enter CWE_MODES. Do not advance to A02 yet.

### Second batch — verified

Code revision `afb4c993c1223e3b330ac04fc460ca287c016b02`: [CI 52387555420](https://github.com/PranavObliterates/WebVenom/actions/runs/52387555420), all six jobs passed; Python 3.12: 276 passed, 4 optional browser skips; dedicated Chromium: 14 passed, loopback-only namespace repeat: 4 passed. A01 now has 14/40 bounded candidate checks, 7 explicit manual dispositions, 19 not yet dispositioned. All 26 without candidate checks remain unsupported in automated reports. No complete-category claim. Next iteration: replace the second-batch test's exact historical registry count with a subset/monotonic assertion before adding further CWE candidates; then assess remaining A01 path and file exposure weaknesses. Review any overlapping updates before writing. This checkpoint-only commit uses [skip ci]; the exact tested implementation is the revision above.

### Third batch — CWE-379 (pending exact-commit CI)

Adds `WV-A01-TEMPDIR-001` for an adjacent resolved `os.chmod` and `tempfile.mkstemp` or `NamedTemporaryFile` call using the same literal absolute directory, other-user write/search permissions, and no sticky bit. Static candidate only: no filesystem operations, deployment reachability, ACL or ownership claims. Excludes ambiguous bindings, nonliteral paths/modes, nonadjacent statements, mkdir/umask inference and sticky directories. Synthetic source tests cover three positives, thirteen negative/ambiguous controls, both editions and PDF/HTML/JSON/SARIF via the existing integration test. Historical registry test now asserts the required subset instead of freezing the total. Expected registry: 15/40; **validated count remains 14/40 until exact code CI passes**. Seven manual dispositions unchanged. Reference: https://cwe.mitre.org/data/definitions/379.html.

Remaining CWE-379 limitations: review actual owner, ACL, mount and namespace; inspect effective directory permissions without creating files outside the disposable fixture; do not infer safety from absence of this pattern. Next: inspect CI at the exact new revision, repair any failures, record validated count, then assess CWE-276 and remaining file/path exposure. Do not begin A02.

### Third batch — verified

Code revision `3fe751c0673020665af6e9d27744bd5f8ca74226`: [CI 52446147820](https://github.com/PranavObliterates/WebVenom/actions/runs/52446147820), all six jobs passed. Python 3.12 logs: 292 passed, 4 skipped in 9.19s; all sixteen new CWE-379 source controls and four-format reporting test passed. Dedicated browser job: 14 passed, loopback-only repeat: 4 passed. Validated 15/40 candidate CWEs, seven manual dispositions, 18 undispositioned.

### Fourth batch — CWE-276 (pending exact-commit CI)

Adds `WV-A01-DEFAULTPERM-001` for exclusive creation of a literal sensitive-named file using recognized Python open helpers immediately after a resolved `os.umask` leaves other-user read or write available under ordinary POSIX defaults. No target execution, process umask changes or filesystem access. Three positive and seventeen negative/ambiguous source controls; both edition assertions and four-format reporting integration. Excludes custom openers, nonliteral masks/paths, inherited masks, nonadjacent calls, and nonexclusive creation. Actual owner, ACL, OS, mount, file content and permissions are unverified; review these in a disposable fixture with effective permissions inspected under the service identity. Candidate only, not proof of disclosure. Reference: https://cwe.mitre.org/data/definitions/276.html. Expected 16/40, validated still 15/40 until CI. Seven manual dispositions unchanged. Next: verify exact revision, repair failures, then assess remaining CWE-23/36/61/65 and exposure gaps. No A02 advancement.
