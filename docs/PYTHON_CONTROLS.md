# Checking application policies with Python

Use these functions inside an existing Python test suite. A scanner can see a permission check without knowing which tenants should have access. The application team supplies that policy and the decisions observed during a test. WebVenom compares the two locally. It never calls the application, sends requests, evaluates source or launches another runtime through this API.

Install the checkout with `python -m pip install .`. The following example uses a synthetic denied object decision and a response from a Flask test client.

```python
from flask import Flask
from webvenom import control_catalog, review_plan, verify_controls, save_pdf_report

app = Flask(__name__)

@app.get("/label")
def label():
    return {"city": "sample"}, 200, {"Cache-Control": "private, no-store"}

response = app.test_client().get("/label")
assert response.status_code == 200
result = verify_controls(
    "local fixture",
    {
        "object_access": [
            {"permitted_objects": ["own"], "object_id": "other", "granted": False}
        ],
        "private_fields": [
            {"allowed_fields": ["city"], "disclosed_fields": list(response.get_json())}
        ],
        "sensitive_cache": [{"cache_control": response.headers["Cache-Control"]}],
    },
    required=["object_access", "private_fields", "sensitive_cache"],
)
save_pdf_report(result, "controls.pdf", offline=True)
assert not result.incomplete and not result.findings
print([task["cwe"] for task in review_plan("A01") if not task["control"]])
print({item["name"]: item["fields"] for item in control_catalog()})
```

## Check protection before a write

Use `verify_protection_events` when you have an ordered history of protection and storage decisions. Declare the attempts independently, including attempts with missing events. Give each retry a fresh opaque ID. Keep keys, payloads, tokens and signatures out of the observations.

```python
from webvenom import verify_protection_events

events = [
    {"attempt": attempt, "sequence": i, "event": event}
    for attempt, decision, effect in [
        ("first", "timeout", "aborted"),
        ("retry", "protected", "committed"),
        ("other", "failed", "committed"),
    ]
    for i, event in enumerate(["started", decision, effect])
]
result = verify_protection_events(
    "fixture", expected=["first", "retry", "other", "missing"], events=events
)
outcome, = result.control_results
assert outcome.evaluated == 3
assert outcome.failed == (3,) and outcome.invalid == (4,)
assert result.incomplete and len(result.findings) == 1
```

Each record has exactly three fields. Sequence numbers are consecutive nonnegative integers within the attempt. Events can arrive in any order. Row numbers refer to the one-based order in `expected`.

| Recorded history after `started` | Result |
|---|---|
| `protected` followed by `committed` or `aborted` | Matched |
| `failed` or `timeout` followed by `aborted` | Matched |
| `failed` or `timeout` followed by `committed` | Mismatch |
| One start, one provider decision and one storage decision in the wrong order | Mismatch |
| Missing, duplicate, malformed, conflicting or nonconsecutive records | Incomplete |

Invalid inventories and unassignable events raise an exception. An incomplete result can also contain failed rows. The adapter uses `WV-CTRL-325`, the same check as `protection_commit`. The aggregate version compares unique IDs only and cannot establish event order. Both paths rely on trustworthy application observations. Neither enforces rollback.

For `signature_admission`, record the expected and observed signer and profile, the immutable version checked by the validator, the version submitted for admission, and both decisions. An admission requires successful verification of that version by the required signer under the approved profile. A refusal is permitted. Pair a permitted case with refused and mismatched cases. Use an established validator outside WebVenom. This check compares its recorded decision.

### Compare decisions with persisted writes

An application can report an abort while a second store retains a write. For a test that requires the **same fresh marker** on every store after a commit and on none after an abort, declare the stores in advance. Use a new marker for each attempt, including retries. Wait for the agreed consistency point, then use independent readers to check for that marker. Record a Boolean for each store. If a read fails, omit it and preserve the error in the test log. A failed read cannot establish absence.

```python
from webvenom import verify_protection_events

trace = [
    {"attempt": "one", "sequence": i, "event": event}
    for i, event in enumerate(["started", "failed", "aborted"])
]
# Synthetic example of the two observations after reopening the stores.
result = verify_protection_events(
    "fixture", expected=["one"], events=trace, stores=["primary", "mirror"],
    readbacks=[
        {"attempt": "one", "store": "primary", "sequence": 3, "present": False},
        {"attempt": "one", "store": "mirror", "sequence": 3, "present": True},
    ],
)
outcome, = result.control_results
assert outcome.state == "mismatch" and outcome.failed == (1,)
assert outcome.storage.usable == 2 and outcome.storage.disagreed == (1,)
assert len(result.findings) == 1 and result.findings[0].status == "potential"
```

- Supply both optional lists together. Use opaque, distinct store IDs. An undeclared store or attempt raises an error. Each observation needs an integer sequence later than the final event for that attempt. Different stores may share a checkpoint.
- Missing, stale, malformed and repeated observations leave a gap. A repeated pair invalidates every observation for that pair. A broken event history cannot be repaired by a readback.
- A usable contradiction in another store or a policy violation in the event history still counts as one failed attempt. Otherwise an unresolved attempt leaves the evaluated denominator. Any gap marks the result incomplete. JSON and SARIF include `storage_readback` counts and one-based attempt positions. The disagreement and incomplete lists can overlap. Neither list adds a new rule or CWE.
- The caller supplies the observations. WebVenom cannot establish reader independence, event authenticity, marker freshness or completeness of the declared inventory. This contract does not fit selective replication, compensating writes or a checkpoint taken before replication settles.

The [SQLite regression](../tests/test_storage_readback.py) reopens two temporary databases after a local SSL input error. It checks the persisted markers without using an external service.

## Run one category at a time

Choose the category before collecting observations. Freeze the inventory of application fixtures and expected outcomes separately from the software that records decisions. The following example deliberately supplies one of the 17 A01 policy checks. It demonstrates why a matching decision can still leave the review incomplete.

```python
import json
from webvenom import generate_json_report, review_plan, verify_category

observations = {
    "access_matrix": [{
        "operations": ["read", "edit"], "allowed": ["read"],
        "granted": ["read"], "denied": ["edit"],
    }]
}
review = verify_category("synthetic", "A01", observations)
summary, = json.loads(generate_json_report(review))["control_summary"]
assert review.incomplete and not review.findings
assert summary["matched"] == 1 and summary["incomplete"] == 16
assert summary["scanner_only"] == 23
remaining = [task for task in review_plan("A01") if not task["control"]]
assert len(remaining) == 23
```

Use `verify_category` for every available policy check within a single category. A foreign check name raises an error. A full selection includes optional companion technologies. If these do not apply, use `verify_controls` for the explicitly scoped subset and document the exclusions separately. Do not fill gaps with invented records. Results cannot establish whether every required application case was supplied.

JSON `control_summary` and SARIF `runs[0].properties.controlSummary` list selected categories using 2025 identifiers even when findings use the 2021 edition. HTML and PDF show the same denominators. Each row satisfies the following identities.

- `listed = available + scanner_only + manual + outside_python + reference_only`. A check available in both modes counts once under policy availability.
- `selected = matched + mismatch + incomplete`. The selected count can be smaller than the available count.
- `with_failed_rows` includes incomplete checks that also had mismatches. Never add this overlapping count to the denominator.
- `scanner_only` counts available candidates without a policy check. It provides no evidence that a scanner ran.

For independent review, retain the revision, policy version, case IDs, environment, raw evidence reference, reviewer, failed attempts and rerun results outside the report. Compare allowed and denied cases for each subject and resource. Record the justification and owner for exclusions. Inspect the scanner output and remaining review tasks even if all policy comparisons match.

## What the result means

- Freeze expected grants, limits and rendering contracts independently of the observations. Supply one list of distinct dictionaries for each named check. The catalog gives the exact fields and types. Use integer counts, seconds and synthetic identifiers. Never pass passwords, tokens, production records or private personal data. The application name appears in reports.
- Use `required` to require specific checks even if observations are missing. The selection also includes every supplied check. Unselected checks receive no credit. A typo or an empty selection raises an exception. Missing required data, an empty list, an unexpected field, a type mismatch, an exact duplicate or an unsupported case leads to an incomplete result. A missing list has zero evaluated rows. A boolean does not substitute for an integer. Input completeness and provenance remain the caller's responsibility.
- `result.control_results` contains one outcome per selected check. Its `state` is `matched`, `mismatch` or `incomplete`. Failed and invalid row numbers start at one. Invalid rows never enter the evaluated denominator. Incomplete takes precedence while preserving any mismatches. One or more mismatches create a single potential CONTROL finding per check. Always check both `incomplete` and `findings`.
- JSON exposes `control_results` and SARIF exposes `runs[0].properties.controlResults`. Both preserve the row indices. HTML and PDF summarize counts and states. Reports omit observation values. A partial mapping to a requirement does not verify the entire requirement. A matched policy can still be insufficient.
- `scan_app` and `scan_remote_url` do not run these checks. Their candidate catalogue remains separate. The 2025 CWE rows distinguish scanner state and `control_state`. A scanner-unsupported entry can have control evidence. Legacy reports retain family-based 2021 classification via `owasp_edition="2021"`. The review plan itself always uses 2025.

## Scope by category

Each column counts distinct identifiers. The union removes overlaps. Companion platform observations are supplied to Python by the caller.

| 2025 | Listed | Scanner | Policy | Both | Union | Specialist | Reference only |
|---|---:|---:|---:|---:|---:|---:|---:|
| A01 | 40 | 23 | 17 | 0 | 40 | 0 | 0 |
| A02 | 16 | 12 | 6 | 3 | 15 | 0 | 1 |
| A03 | 6 | 2 | 4 | 1 | 5 | 0 | 1 |
| A04 | 32 | 3 | 27 | 1 | 29 | 2 | 1 |
| A05 | 37 | 3 | 36 | 2 | 37 | 0 | 0 |
| A06 | 39 | 2 | 38 | 1 | 39 | 0 | 0 |
| A07 | 36 | 3 | 34 | 1 | 36 | 0 | 0 |
| A08 | 14 | 1 | 11 | 0 | 12 | 2 | 0 |
| A09 | 5 | 2 | 3 | 0 | 5 | 0 | 0 |
| A10 | 24 | 3 | 20 | 0 | 23 | 0 | 1 |
| Total | 249 | 54 | 196 | 9 | 241 | 4 | 4 |

The union means partial support, including comparisons of caller-supplied metadata. A full row does not establish the quality or completeness of any detector. The scanner runs separately from the policy suite. The [offline guide](offline-assurance.md) documents policy inputs and external approvals. [Development cases](../tests/control_cases.py) and [regression cases](../tests/test_controls.py) demonstrate the expected results.

### Review tasks outside the union

| Category | CWEs | Disposition |
|---|---|---|
| A02, A03, A04 | 16, 1035, 320 | Groupings. Review their applicable members without duplicating credit. |
| A04 | 331, 342 | Obtain independent platform assurance of entropy and generator state management. |
| A08 | 506, 509 | Require independent source, provenance and endpoint reviews. |
| A10 | 391 | Deprecated identifier. Trace it to a current, concrete condition. |

The `scope` values in `review_plan()` now distinguish `reference-only` from `manual`. The summary retains `outside_python` for compatibility. A zero in that column means an observation schema is available for every previously external item. It does not mean that Python collected platform evidence. The `companion_evidence` flag marks the nine entries originally routed to external reviewers. Each control must still be assessed for applicability.

### Missing observations and observed failures

Each policy result has separate `failed_rows` and `invalid_rows` lists. When an internally consistent subset already demonstrates a failure, the row is evaluated once and also appears in `partial_failure_rows`. The overall state stays `incomplete`. A missing item alone never establishes a violation. Every listed positive subset must be exhaustive for the items actually observed. If it is unknown whether an item succeeded, leave it out of the observed set as well.

For example, the application below was inspected on one of two components. It reported debug mode on the inspected component.

```python
from webvenom import verify_controls

result = verify_controls("local fixture", {
    "production_debug": [{
        "components": ["web", "worker"],
        "inspected": ["web"],
        "debug_enabled": ["web"],
    }],
})
item, = result.control_results
assert result.incomplete and item.partial_failures == item.failed == (1,)
assert len(result.findings) == 1
```

| 2025 category | Comparisons retaining an observed failure during partial review |
|---|---|
| A01 | `alternate_routes`, `access_matrix` |
| A02 | `production_debug` |
| A03 | `advertised_actions`, `upgrade_path`, `component_sources` |
| A04 | `transfer_protection`, `nonce_accounting` |
| A06 | `protected_assets` |
| A07 | `critical_operations`, `blocked_samples` |
| A08 | `integrity_channels` |
| A10 | `exception_detection`, `java_throws` |

Supply distinct identifiers without surrounding whitespace for the observed subsets. Repeated IDs, contradictory decisions and outcomes for unobserved items invalidate these rows. An unexpected installed component is a mismatch under the closed `component_sources` policy. The route, operation, debug, advertised action and upgrade tests require a declared scope. In the other set comparisons, unrelated observed items do not satisfy a missing requirement.

For all ten categories, supply UTF-8 representable text. An unpaired surrogate in an unsigned policy row invalidates that row, including inside a string list. Nested JSON log values are checked for UTF-8 and finite numeric values. A malformed signed snapshot cannot establish a verified signature. The CLI returns 2 for incomplete reviews even when some observations already indicate mismatches.

### Interpreting contracts

- **A01** requires a disjoint and complete allow/deny partition for an access matrix. Use the descriptor identity of an opened file for POSIX and the file ID plus volume for a Windows hard link. Reader lists must come from the fixture. These comparisons cannot establish race freedom or full ACL behavior. The original checks compare exact role actions, permitted objects, disclosed fields, delegated rights, alternate entry points and affected tenants. Supply all observed routes, including denials. The permission copy check uses POSIX bits from 0 to 0o777. It cannot establish ownership, ACLs or link safety.
- **A05** assumes a fixed media type without parameters, ASCII LDAP filter values, a single unquoted XPath variable and simple field and element schemas. The library does not execute supplied expressions. The original profile checks individual HTML text and quoted attribute components, UTF-8 percent encoding, numeric and index ranges, argument vectors, a simple qmark database contract and single-line headers. Supply meaningful special characters for rendering tests. Use a plain single-statement DB-API template with anonymous `?` markers. Quoting, comments, numbered or named parameters and other dialect syntax need driver-specific review. Bind values separately in order. Values may repeat. Equivalent alternative encodings may differ. No browser execution or complete SQL parsing is implied.
- **Companion components** can supply a PHP include inventory or Java reflection flags. Use canonical file names obtained independently of the approval list. The PHP check compares file membership only. Java checks are for a designated critical public instance field or a public static field. A final reference can still reference mutable data. Two JVM controls have no asserted ASVS link. The Python library has no Java or PHP dependency.
- **A06** uses ordered snapshots and integer minor currency units where relevant. Capture final state after the transaction. The frame policy covers a single enforced ASCII CSP with a single frame-ancestors value of self or none. It also compares allowlists, capacity, exact committed step order, independently measured upload types, cache directives, decoded query names and completion quotas. Use one documented time window and subject per sample. An aggregate capacity check cannot establish the cause of overbooking. Use a single bare `no-store` directive for the sensitive-cache policy. Quoted extensions, duplicate directives and malformed tokens need review. Supply one normalized value per distinct layer ID.
- **A07** uses exact ASCII DNS names without wildcards, inclusive certificate validity bounds and a strict current-good revocation policy. Observed timestamps must share one clock. These comparisons never validate a certificate chain directly. The other checks use session generation numbers, absolute age in seconds, single-use counts, password length metadata, current proof, distinct factor classes, recovery requirements, throttling and default accounts. No credential values are accepted as required inputs. The MFA profile requires two distinct classes from knowledge, possession and inherence. Use this profile where that policy applies. Session expiry is exclusive. A documented password minimum below eight is outside this profile.
- **A02** compares a configurable limit across distinct positive settings. For `production_debug` list every production component exactly once in both the inventory and the inspection record. For `secure_cookie` and `private_cookie` supply attribute fragments from one cookie, omitting its name and value. An observed empty attribute list means flags are absent. If no response was observed, omit the entire row. Cookie prefixes, client access and delivery paths need separate review. The XML check expects acceptance of a plain record and rejection of its inert DTD counterpart under an explicit no-DTD policy.
- **A03** uses calendar dates in YYYY-MM-DD format with an inclusive maintenance end date. For `component_sources` supply unique versioned component IDs including transitive packages. Pair each list of component IDs with its own parallel list of approved or observed repository IDs. Order between lists may differ. A missing observation is incomplete. A swapped source or an unapproved addition to a complete inventory is a mismatch. Verify provenance independently. For `upgrade_path` declare one release window, record every attempt and give each component at most one final disposition. For `advertised_actions` exercise exactly the advertised operations.
- **A04** compares metadata to independently approved provider, transport and lifecycle requirements. Output length cannot establish entropy. Provider labels alone cannot demonstrate cryptographic strength. Never supply key material or password records.
- **A08** compares a SHA-256 receipt to an independently trusted manifest and requires verification before activation. Supply strictly ordered event indices if both events share a coarse timestamp. Matching bytes do not authenticate the manifest. Use distinct record versions, cookie instances and field names for their respective receipts. Tied verification and activation times are incomplete.
- **A09** assumes one physical JSON record per line, without its terminator, and exact recovery of a multiline fixture message. Delivery reconciliation uses a closed window of unique expected event IDs.
- **A10** uses observed failures, status codes, resource inventories and persistent state snapshots. Include evidence that an interrupted operation actually changed intermediate state. The 2021 edition has no corresponding exceptional-conditions category, so this family stays unmapped.
- Some contracts enforce one direction only. For example, an upload rejected for a separate reason is allowed. A single compliant denial cannot demonstrate availability. Pair positive and negative cases and test boundary values independently.

## Mapping notes and sources

Scanner rule IDs remain unchanged. Report subtypes now distinguish SQL construction, execution and cross-file SQL. Dependency reporting uses the emitted names for unpinned versions and known advisories. Remote query reflection carries its own subtype and mode. HTTP errors and the server and CORS header observations have explicit labels. Stored, blind, mutation, self and combined stored/DOM XSS and JavaScript source flow are explicit gaps. CWE-1336 keeps its own identity and a family-based category. It adds no identifier to the published list. When comparing older exports, a changed subtype can appear as a removal and an addition.

- [OWASP Top 10:2025](https://top10.owasp.org/2025/) category lists, including [A01](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/), [A05](https://top10.owasp.org/2025/A05_2025-Injection/), [A06](https://top10.owasp.org/2025/A06_2025-Insecure_Design/) and [A07](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/). The [repository catalogue](../security_scanner/models/owasp2025_cwes.py) fixes all ten lists.
- [OWASP ASVS 5.0.0 English requirements](https://github.com/OWASP/ASVS/tree/c0930bfdda1bfca01b3a4b248667e6a95a8a25ae/5.0/en). The 138 links to 85 distinct requirements are WebVenom's review aids. No ASVS level or certification is claimed.
- MITRE definitions distinguish [certificate expiry](https://cwe.mitre.org/data/definitions/298.html) and [revocation](https://cwe.mitre.org/data/definitions/299.html). The review tasks use the definitions for these identifiers.

Review [individual MITRE CWE definitions](https://cwe.mitre.org/data/definitions/), including the [historical grouping](https://cwe.mitre.org/data/definitions/1035.html) and [deprecated 391](https://cwe.mitre.org/data/definitions/391.html). A listed ID is preserved even when a separate detection score would double count it.

## Current verification

Run `python -m pytest -q tests/test_controls.py tests/test_control_runtimes.py tests/test_policy_observations.py tests/test_protection_events.py tests/test_storage_readback.py tests/test_installed_package.py tests/test_policy_boundaries.py tests/test_policy_advice.py tests/test_offline_suite.py tests/test_companion_receipts.py tests/test_assurance.py`. The signature integration fixture uses the optional `cryptography` package and skips if unavailable. The fixtures include Flask, Django and FastAPI clients, POSIX links, SQLite transactions, inert CSV, HTML, XML and JSON, and a temporary artifact.

Run the installation check from a clean checkout and a separate environment after installing this trusted build. Use `python -I scripts/verify_installed_controls.py` after `python -m pip install .`. If you installed a local wheel, append `--wheel path/to/the-installed.whl` with the exact file used for installation. The command checks the installer’s local origin record, project name and version, imported package locations, and the file list and bytes of Python sources in both packages. It requires a non-editable local install. It also runs all ten category selections and a local file identity check.

This is a build consistency check. The installer record is unsigned. It cannot authenticate a publisher, transitive dependency, build environment or wheel archive. The script imports WebVenom and is intended for trusted builds only. The Windows path checks a hard link and the fixture process only. See the [qualification history](OWASP_EXPANSION_PROGRESS.md) for measurements.

## Historical four-category qualification

Base `ca32d7bf1439e3a8f1145a1455dc487b912e7238` passed [all ten CI jobs](https://github.com/PranavObliterates/WebVenom/actions/runs/52772488998). Check the successor's own Actions run before transferring any qualification.

Run `python -m pytest -q` after installing the constrained development dependencies. Repeat the coverage job in [ci.yml](../.github/workflows/ci.yml). To reproduce optional runtime observations install Java with a source launcher (tested on OpenJDK 21) and PHP CLI (tested on 8.4.27). The tests execute only the fixed local fixtures under tests/fixtures/controls. Missing runtimes result in explicit skips. The included file and field modifiers are observed, while the comparison policies are synthetic. Flask and FastAPI use test clients. Django uses a response object and its HTML encoder. No deployed service or external dataset was tested.

Local CPython 3.12.16 measured 551 passed, five optional browser skips and four passing subtests. The separate coverage run measured 531 passed, five skipped and four passing subtests. Statements rose from 4748/5692 to 5030/5970 and branches from 2156/2902 to 2264/3006. The original focused run failed three cases because Django returned a string subclass and the template fixture also emitted server HTML construction in both editions. After normalizing string subclasses and independently asserting both findings, 79 focused tests passed. Runtime tests and policy fixtures are development regressions. Keep the frozen pilot in [VALIDATION.md](VALIDATION.md) separate. No new detection accuracy has been established.
