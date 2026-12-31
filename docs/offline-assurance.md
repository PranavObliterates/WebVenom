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

## Run the full policy suite

Use a trusted release file, application test observations and separate independent approvals. The suite does not import the application, run SAST or DAST, or contact a model. It requires every supported policy, including those for companion platforms. For a smaller scope, use [verify_controls or verify_category](PYTHON_CONTROLS.md) and document what you excluded. Never fill in fabricated records for absent platforms.

```bash
python -m pip install ".[signing]"
python -m webvenom.review --catalog > catalog.json
python -m webvenom.review --release release.whl --observations observations.json \
  --reviews reviews.json --trusted-keys trust.json \
  --json report.json --html report.html --pdf report.pdf --sarif report.sarif
```

The observations file is the same object passed to `verify_controls`. Its keys are control names, each with a list of distinct rows. See the Python example above for the row shape. Separate allowed, denied and boundary cases. The catalog lists all 196 schemas and the 249 review dispositions. Only a new path may be used for an output file. If a later export fails, earlier files may already exist.

| Exit | Interpretation |
|---|---|
| 0 | All supplied comparisons matched, every required control had evidence and four independent approvals verified. |
| 1 | The complete evidence contains at least one policy mismatch. |
| 2 | Missing or invalid evidence, missing approval, rejected approval, invalid input or report error. Inspect findings even when evidence is incomplete. |

A matched result says nothing about untested cases. The suite relies on the caller to bind observations to the same build and to obtain accurate policy values, test inputs and a trustworthy clock. Never use an untrusted release to choose its own trust store.

## Independent review format

The four required approvals cover CWE-331 and CWE-342 for provider assurance, and CWE-506 and CWE-509 for source, provenance and endpoint review. An approval verifies a signature and the associated metadata. A specialist must still establish the truth of the review. No approvals turn into scanner credit.

- `trust.json` maps each of the four string IDs, such as `CWE-331`, to a standard base64 encoding of the separately pinned 32-byte Ed25519 public key. Use organization-approved keys and manage revocation outside this tool.
- `reviews.json` maps the same IDs to records containing exactly `evidence`, `signature`, `decision`, `issued_at` and `expires_at`. Evidence and detached signature are standard base64 strings. Evidence is the exact nonempty review document. Keep supporting records private. The CLI rejects duplicate JSON keys.
- Reviewers sign the bytes returned by `webvenom.review_message` outside the tool. Supply lowercase SHA-256 hex digests in `release_sha256` and `evidence_sha256`, a `cwe` string, `decision` of `approved` or `rejected`, and integer UTC epoch seconds `issued_at` and `expires_at`. The start is inclusive and expiry is exclusive. A current, independently distributed trust store and current review records are required. The tool cannot detect superseded reviews within their validity window.
- For the Python API, call `verify_suite(app_name, observations, release=release_bytes, as_of=epoch_seconds, reviews=reviews, trusted_keys=trusted_keys)`. Use raw bytes instead of base64 for evidence, signatures and public keys. Check both `result.incomplete` and `result.findings`. Only review states and the release digest are included in the report. Missing approval cannot be satisfied by an unsigned statement.
- [The CLI regression fixture](../tests/test_controls.py) creates a complete synthetic example using short-lived test keys. Do not trust those keys or reuse the sample decisions in production.

## Additional observation contracts

| CWE | Inputs to collect independently | Limits |
|---|---|---|
| 1174 | ASP.NET invalid field inventory, validation errors, admission and write count | Only the exercised invalid model |
| 329 | Approved legacy IV profile, active profile and provider override state | No test of generated values |
| 332 | Strict event order of generator readiness and first issuance | Readiness cannot establish entropy |
| 335 | Approved and active initialization owner and manual call count | Assumes complete instrumentation |
| 336 | Distinct instance labels and opaque initialization receipt IDs across restarts | A receipt ID is not proof of a unique seed |
| 337 | Approved and observed source IDs and fallback use | A source name does not attest to source quality |
| 340 | ID service approval and both owner and non-owner decisions | Restricted to an owner-only policy |
| 103, 104 | Required and validated Struts fields and actual superclass inventory | Reflection cannot prove validators are effective |
| 564 | Approved and executed Hibernate template identities and bound parameter names | No query parsing or value inspection |
| 316 | Buffer acquisition and clearing times, permitted lifetime and dump flag | No memory inspection or guarantee of erasure |
| 382 | Handled requests, exit requests and instance survival | Requires container instrumentation |
| 656, 657 | Access decisions before and after disclosure, and owned, executed and passed invariant IDs | Only the declared threat model |
| 926 | Resolved Android export policy, observed exposure and enforced permissions | Requires the actual platform build |
| 476, 484 | Null-case handling and ordered switch traces including permitted continuations | Only exercised paths, no native code analysis |
| 703 | Expected and observed faults, completed recoveries and unexpected writes | Requires independent state checks after recovery |

Never supply provider secrets or raw random values. The Java and C fixtures validate how test observations enter the policies. They do not qualify a real Struts deployment, Android package, .NET application or production native component.

## Check supporting documents for each specialist review

WebVenom can check that the exact supporting documents supplied locally match a signed manifest. This optional policy uses two distinct records per review. It cannot judge the contents, confirm the reviewer's independence, or establish that a component is safe. Keep the source records private. Supply review documents only. Never submit executable samples, private keys, seed material or passwords.

| Review | Required record names in `review_documents` |
|---|---|
| CWE-331 | `platform-inventory`, `entropy-assurance-report` |
| CWE-342 | `provider-version-record`, `state-management-review` |
| CWE-506 | `build-provenance`, `independent-source-review` |
| CWE-509 | `release-inventory`, `endpoint-review` |

These are WebVenom's record names. Inspect `python -m webvenom.review --catalog` for the current list under `document_roles`.

1. Have the reviewer inspect the release and records. Use the exact record bytes in a dictionary keyed by role. Call `review_evidence(cwe, documents)` to create the manifest. It includes the ID and the SHA-256 digest for each role.
2. Use the manifest bytes as the receipt's `evidence`. Sign the message described above using the manifest digest as `evidence_sha256`. The release digest, decision and validity window are also bound to that signature.
3. Supply the original records to the verifier. In Python pass `review_documents` to `verify_suite` as a dictionary keyed by the four CWE IDs, each value a dictionary of role names to raw bytes. On the CLI add `--review-documents records.json` to the full command above. Use standard base64 strings in place of raw bytes. JSON fields contain data, never paths. Use access-controlled local storage because base64 provides no confidentiality.

For example, this prepares one manifest from records the reviewer already holds.

```python
from pathlib import Path
from webvenom import review_evidence

documents = {
    "build-provenance": Path("provenance.json").read_bytes(),
    "independent-source-review": Path("review.pdf").read_bytes(),
}
manifest = review_evidence("CWE-506", documents)
```

With the option enabled, all four approvals must match their records. A missing set, malformed roles or changed bytes produce `documents-required`, `invalid-documents` or `document-mismatch`. A signed rejection stays rejected. Manifest-backed approvals always require the actual records, even if the option is omitted. Earlier opaque signed approvals remain compatible only when the option is omitted. Require the option in your release process to exclude older approvals.

### Reference entries

The 2025 reports provide related check states for the following four entries. The links are navigation aids selected by WebVenom. They do not imply an exhaustive MITRE hierarchy, a pass or an additional finding.

| Reference | Related WebVenom checks |
|---|---|
| [CWE-16](https://cwe.mitre.org/data/definitions/16.html) | Configuration examples 489 and 942 |
| [CWE-320](https://cwe.mitre.org/data/definitions/320.html) | Key management and credential checks 322, 323, 324 and 798 |
| [CWE-1035](https://cwe.mitre.org/data/definitions/1035.html) | Component support and advisories 1104 and 1395 |
| [CWE-391](https://cwe.mitre.org/data/definitions/391.html) | Error handling checks 252, 248, 754 and 755 |

JSON and SARIF include these links in each applicable 2025 catalogue row under `related_checks`. Specialist rows include `document_roles`, `documents_required` and `specialist_review`. Reports omit the signed evidence, document contents and document digests.

## Bind policy observations to a release

The specialist signatures cover their own records. They do not establish which build produced the application test results. For release decisions, require a separate signature from the trusted test runner.

1. Collect policy observations against the exact release. Hold the expected policy and catalogue under independent version control. Make the runner and verifier use the same WebVenom revision.
2. In the trusted runner call `webvenom.observation_message(release=release_bytes, observations=samples, issued_at=start, expires_at=end)`. Sign the returned bytes externally with the runner's Ed25519 signing key. Keep private keys outside WebVenom.
3. For the CLI write exactly `issued_at`, `expires_at` and `signature` to the receipt JSON. Encode the signature using standard base64. Distribute the raw 32-byte public key separately and pin it in the verifier. Do not take it from the release or the observation file.
4. Keep `--require-signed-observations` fixed in the release gate. Also require the independent records with `--review-documents` when the review calls for them.

```bash
python -m webvenom.review --release release.whl --observations observations.json \
  --require-signed-observations --observation-receipt runner.json \
  --observation-key trusted-runner.pub --trusted-keys trust.json \
  --reviews reviews.json --review-documents records.json --json result.json
```

In Python, pass `require_signed_observations=True`, `observation_key=public_key_bytes` and `observation_receipt=receipt` to `verify_suite`. Use signature bytes in that dictionary. Accept only a verified signature, complete evidence and zero mismatches. See the [end-to-end tests](../tests/test_observation_signature.py).

| State | Interpretation |
|---|---|
| `verified` | Signature valid for this release, catalogue, observations and time window. Check all policy and specialist results separately. |
| `unsigned` | Backward-compatible review without a runner signature requirement or either signing input. |
| `missing`, `untrusted`, `invalid`, `out-of-window` | Evidence incomplete. CLI exit 2 takes precedence. Any observed mismatches remain visible for diagnosis. |

Supplying either signing input enables verification. The explicit flag prevents an unsigned fallback if both inputs go missing. A malformed file or key encoding can stop the command before export. JSON uses `observation_signature` and SARIF uses `observationSignature`. Console, HTML and PDF show the state. Reports omit the runner key, signature and input digest.

The v1 message is a JSON array containing the domain string `webvenom:observations:v1`, then three lowercase SHA-256 hex digests of the release bytes, `control_catalog()` and the observation object, followed by integer UTC issuance and expiry times. The validity window includes the start and excludes the end. JSON serialization uses sorted object keys, UTF-8, no ASCII escaping and compact separators. List order is significant. Use string keys and plain JSON values without floats. The verifier evaluates the same private snapshot it checks. A signature establishes binding to the pinned key. It cannot establish the truth or completeness of what the runner measured, prevent replay inside the window or replace revocation controls. The catalogue digest covers public schemas and guidance, not implementation bytes.

## Preserve incomplete inventory findings

For `nonce_accounting`, both aggregate counts must refer to the same observed subset. Set `complete=False` when any required scope is missing. For `java_throws`, use `inventory_complete=False` if any declared method was omitted. A known mismatch remains one evaluated failure even when the inventory is incomplete. JSON and SARIF expose these positions as `partial_failure_rows`, a subset of `failed_rows`. An incomplete inventory with no demonstrated mismatch stays unevaluated.

The Python helpers only translate observations. They never load an application or start an external runtime.

- `handler_scope_row(caught, approved_types)` accepts a resolved exception class or tuple and independently approved qualified names. Pass `BaseException` for a bare handler. Unresolved or malformed types do not earn credit.
- `java_throws_row(methods, declarations)` compares an independent method inventory with rows containing a `method` ID and a `throws` list of qualified class names. Use distinct IDs including owner and parameter types for overloads. Include empty declarations. Use a batch only when the same broad-type restriction applies across methods. Duplicate method IDs or unknown methods raise a validation error. The resulting policy has one decision per batch.
- `php_includes_row(approved_files, captured_json)` takes the independently approved paths and a JSON array of actual include paths. The PHP test must canonicalize paths before passing them to Python. See the [real include fixture](../tests/fixtures/controls/includes.php).

## Release review procedure

1. Fix the release bytes, policy catalogue, trusted runner key and separate reviewer keys before collecting observations. Ask each owner to record expected case IDs and supported platforms. Keep this inventory outside the observation batch so an omitted case is detectable.
2. Exercise each applicable policy with a matching decision, a conflicting decision and an unavailable record. Reconcile the receipts against independent readback where available. Check the case identities even when counts agree. For integrations, collect observations from the actual component runtime and record its version.
3. Use the role pairs below for the remaining specialist work. Record the assessed release, reviewer, coverage, omissions, decision and expiry. Keep underlying materials private. Have the reviewer sign the manifest described above, then require both signed observations and review documents for the release decision.
4. Treat missing, stale, untrusted or inconsistent evidence as incomplete. A valid signature over whitespace alone cannot approve a review. A signed rejection still blocks approval. A well-formed signature authenticates the bytes under the supplied trust key. The owner must establish reviewer independence and adequacy of the records.
5. Reconcile all four reference entries through their listed related checks. Leave each reference unscored. Reassess affected evidence whenever the release, configuration, platform or trust policy changes.

| Review | Independent action and evidence to retain |
|---|---|
| CWE-331 | Match every deployed platform and provider version to its applicable independent assurance report. Record uncovered environments and escalate exceptions to the provider. |
| CWE-342 | Reconcile the provider version record with an independent lifecycle review covering initialization, process restarts and state management on each declared platform. Retain the decision without recording generated values. |
| CWE-506 | Match the build record to the approved source revision and release digest. Require a second reviewer to account for generated files, build steps and bundled dependencies. Record unexplained differences. |
| CWE-509 | Compare the release inventory with the endpoint team's independent records for each approved installation environment. Obtain a disposition for each unexplained artifact and record gaps in endpoint visibility. |

The review CLI checks all destinations and renders all requested reports before creating the first file. Use new output paths. Exclusive creation prevents overwrites. A later disk failure or concurrent writer can still leave a partial set of files, so verify the exit code and the expected output inventory.

### Separating signers

When the test observations have a verified signature, the same public key cannot approve a specialist review. Such an approval produces `runner-key-reused` and makes the assessment incomplete. A signed rejection remains a rejection. Pin the reviewer keys through a channel separate from the test runner and the supplied documents. Require signed observations and review manifests for a release decision. Distinct public keys alone cannot establish that the reviewers are independent people or competent to assess the evidence.

## Checking a release bundle

The manually dispatched packaging workflow checks a fresh wheel installation against the checkout. It requires the local wheel to match the SHA-256 recorded by the installer. When both the legacy and current digest fields are present, both must agree. Installing a project directory continues to use directory-origin and Python source comparisons.

From a trusted checkout with dependencies installed, this command compares the downloaded files offline without running code from the bundle.

```sh
python -m scripts.verify_release_bundle /path/to/unpacked-artifact
```

The root must contain `SHA256SUMS` and `dist/`. The latter must contain exactly the wheel, source distribution, `runtime.json` and `runtime.cdx.json`. The verifier checks each recorded checksum, reconciles package names and exact versions in pip and CycloneDX, and compares the wheel with the installer's archive receipt. This verifies the stated inventory. It cannot independently authenticate a publisher, validate file contents beyond those comparisons or identify omitted software outside that Python environment.

The manual workflow also signs the manifest and distribution files and checks every subject before uploading the evidence with `provenance.jsonl`. For a release, obtain the expected full commit from a separately trusted record. Use a [GitHub CLI supporting artifact verification](https://cli.github.com/manual/gh_attestation_verify) and run the following in the extracted artifact directory. This step may need network access for trust material. Use the intended repository and workflow identity even if the archive suggests different values.

```sh
set -eu
: "${EXPECTED_COMMIT:?Set the independently approved full commit}"
repo=PranavObliterates/WebVenom
for subject in dist/* SHA256SUMS; do
  gh attestation verify "$subject" --bundle provenance.jsonl \
    --repo "$repo" --source-digest "$EXPECTED_COMMIT" \
    --source-ref refs/heads/main --deny-self-hosted-runners \
    --signer-workflow "$repo/.github/workflows/package.yml"
done
```

Require successful verification of every subject. Record the run ID, revision, bundle digest and outcomes with the review decision. Missing provenance, untrusted credentials or an unsupported verifier leave provenance unconfirmed. The normal push CI run does not dispatch this packaging workflow.
