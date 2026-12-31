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

### Fourth batch — verified

Code revision `21ef196eac9b49da68e26f881a5caec4b3fb842d`: [CI 52446731154](https://github.com/PranavObliterates/WebVenom/actions/runs/52446731154), all six jobs passed. Python 3.12 logs: 312 passed, 4 skipped in 11.30s; all twenty new CWE-276 controls and four-format reporting passed. Browser: 14 passed; loopback repeat: 4 passed. Validated 16/40 candidates, seven manual dispositions, 17 undispositioned.

### Fifth batch — CWE-23 and CWE-36 (pending exact-commit CI)

Adds `WV-A01-RELATIVE-001` and `WV-A01-ABSOLUTE-001` for explicit insufficient guards on directly request-derived filenames immediately before a read joined to a literal non-root POSIX-style base. The existing generic CWE-22 finding is replaced at the same matched call only; generic rule behavior otherwise remains unchanged. Three positives, fifteen negative/ambiguous controls, no duplicate parent finding, both editions and four-format reporting integration. No filesystem operations or live requests. Candidate only; actual platform, path policy, filesystem and runtime reachability not established. Other guard shapes and unrecognized bindings are not specialized. References: https://cwe.mitre.org/data/definitions/23.html and https://cwe.mitre.org/data/definitions/36.html. Expected 18/40; validated remains 16/40 pending CI.

### Additional manual dispositions (not automated coverage)

| CWE | Manual verification protocol and remaining gap |
|---|---|
| 61 | On a disposable POSIX fixture with a declared private/public boundary, create distinct synthetic marker files and a test-owned symbolic link inside the permitted fixture directory pointing to the separate protected fixture marker. Under the service identity, verify a normal permitted read succeeds and a read through the link is denied; inspect canonical path and access policy, including intermediate directory components. Do not access actual private files or mutate them. Existing generic tar/link candidate does not prove UNIX symlink containment; static source without deployment and link-control evidence is insufficient. |
| 65 | On an isolated Windows NTFS fixture, use two distinct disposable directories on the same volume, a protected synthetic marker and a test-owned hard-link entry where fixture policy permits. Confirm file identity/link count and intended access policy; verify normal permitted reads and denial of the protected marker through the link using the service identity. Never link to real protected files. Record an explicit environment limitation if NTFS/permissions prevent the fixture. Path canonicalization alone cannot establish hard-link identity or policy; no generic web-only detector. |

Manual entries remain unsupported in automated reports. Next: verify exact-commit CI, repair failures, then assess remaining exposure and authorization entries. Do not begin A02.

### Fifth batch — verified

Code revision `552fcbab4b6134b9b1d35ae42600371d1ba7826e`: [CI 52447192581](https://github.com/PranavObliterates/WebVenom/actions/runs/52447192581), all six jobs passed. Python 3.12: 330 passed, 4 skipped in 9.41s; eighteen new path guard cases and four-format integration passed. Browser: 14 passed; loopback repeat: 4 passed. Validated 18/40 candidates, nine manual dispositions, thirteen undispositioned.

### Sixth batch — CWE-201 and CWE-538 (pending exact-commit CI)

Adds `WV-A01-RESPSECRET-001` for direct sensitive-named environment values in a returned Flask JSON response and `WV-A01-PUBLICSECRET-001` for direct writes of such values through a resolved Python open context into conventional public directories. Explicit small key catalogue only; no environment reads, target execution, real secrets, or filesystem operations. Excludes unknown bindings, transformed values, ambiguous dict entries, custom openers, nonpublic directory names and CWE-219 sensitive filename overlap. Four positives, nineteen negative/ambiguous controls, both editions, four-format reporting. Actual secret existence, recipient policy and external file access not established. References: https://cwe.mitre.org/data/definitions/201.html and https://cwe.mitre.org/data/definitions/538.html. Expected 20/40; validated remains 18/40 until exact-commit CI passes.

Additional manual dispositions (not automated coverage):

| CWE | Protocol and remaining gap |
|---|---|
| 359 | Define a privacy field/recipient matrix; use two synthetic subjects with distinct markers and a separate reviewer identity. Inspect each authorized export/response against the matrix; confirm unrelated subjects' markers are absent, including nested fields. No real personal data. Legal and contextual privacy policy is not inferable from names alone. |
| 540 | Inventory source and build artifacts intended for distribution, using synthetic confidential markers representing noncredential business information. Inspect local fixture source bundles and their authorized access matrix; verify the marker is absent from unintended distributions. Existing credential and comment checks do not establish confidential business content or source distribution rights. |
| 402 | Define which resources may cross a trust boundary; use synthetic resource markers and a local controlled recipient. Verify only approved fields/resources arrive, including metadata and attachments; compare both sending and receiving identities to declared policy. No external services or actual private resources. Trust-boundary and recipient policies cannot be inferred reliably from generic transport calls. |

Next: verify exact revision, repair failures, then assess remaining A01 CWE-424/425/441/497/566/668/749/922. Manual entries remain unsupported in automated reports. Do not advance to A02.

### Sixth batch — verified

Code revision `dd66118c00b81591c17a0c756c21c6ba960a4bb9`: [CI 52450655878](https://github.com/PranavObliterates/WebVenom/actions/runs/52450655878), all six jobs passed. Python 3.12: 353 passed, 4 skipped in 10.93s; all 23 exposure controls and four-format report passed. Browser: 14 passed; loopback repeat: 4 passed. Validated 20/40 candidates, 12 manual dispositions, eight undispositioned.

### Seventh batch — consolidated remaining A01 entries (pending CI)

CWE-497: direct host/system metadata in returned Flask JSON. CWE-749: standard XML-RPC server directly registering resolved filesystem deletion methods; no server instantiation or method execution. CWE-922: direct sensitive environment value written to a nonpublic, nonsensitive-named file followed by explicit other-user read/write chmod, without duplicate credit for CWE-538/219/732. All are bounded source candidates; actual policy, identities, network reachability, data and permissions unverified. Six positive and 27 negative/ambiguity controls, four-format integration, both editions; also correct CWE-379 NUL rejection with a regression case. No real secrets, network or filesystem operations. References: https://cwe.mitre.org/data/definitions/497.html, https://cwe.mitre.org/data/definitions/749.html, https://cwe.mitre.org/data/definitions/922.html. Expected 23/40 candidate registry; validated still 20/40 until CI.

### Remaining manual dispositions (not automated coverage)

| CWE | Protocol and remaining gap |
|---|---|
| 424 | Inventory alternative routes, methods, aliases and equivalent service operations for each protected synthetic resource. With permitted and denied identities, compare every documented equivalent route against the same access matrix and content markers. Inspect backend authorization decisions. Equivalent resource mapping and actual intended policy are not inferable from route names. |
| 425 | In a local fixture with a known protected operation, confirm the permitted account can access it and an anonymous or explicitly denied account cannot access the same known fixture route directly; compare semantic content, not just status or UI visibility. Do not enumerate external endpoints. Existing CWE-862 candidate is narrower than direct-request workflow qualification; no duplicate automated credit. |
| 441 | Use a local two-service fixture, two callers and distinct synthetic resource markers; define upstream/downstream caller identity and allowed delegation. Verify the downstream service receives the proper authorized identity and denies the unentitled caller through the intermediary. No external requests. Confused-deputy policy, service authority and identity propagation require deployment evidence; generic SSRF checks are not sufficient. |
| 566 | In a disposable database fixture, create two same-role owners with separate primary keys. Verify each can access only its own record through the intended application operation, including a known other-owner fixture key; inspect parameterized query and effective ownership predicate. SQL parameterization alone does not enforce ownership; generic SQL injection or identifier patterns cannot establish object authorization. |
| 668 | Define an explicit resource-to-control-sphere matrix (tenant, role, host, storage and recipient); create distinct synthetic resources and verify allowed and denied access at each boundary with separate fixture identities. Broad parent weakness; do not count child-specific exposure checks twice or infer access policy from names. |

After CI, A01 has 23 bounded automated candidates and 17 documented manual dispositions (40/40 dispositioned, not 40/40 detected). Manual checks unexecuted and unsupported in automated reports. Do not advance until exact code revision CI succeeds; then process A02 as a consolidated category-wide batch. Revisit A01 limitations in subsequent qualification. No OWASP certification or full detection claim.


### A01 — closure verified

Code revision `fe0153213cd1cfbc149ae1e85f15430578a5ee39`: [CI 52452793635](https://github.com/PranavObliterates/WebVenom/actions/runs/52452793635), all six jobs passed. Python 3.12: 387 passed, 4 skipped in 10.33s. A01: 23 bounded candidate CWEs, 17 manual dispositions, zero undispositioned; no complete detection or executed manual claim. A02 admission authorized by the successful exact revision.

## A02 — consolidated category batch (pending exact-commit CI)

Baseline five existing candidates (489, 611, 614, 942, 1004). Adds seven bounded candidates:

| CWE | Narrow detection and limitation |
|---|---|
| 5 | Single Java web.xml role-constrained resource with explicit NONE transport guarantee; deployment proxy/container TLS policy not established. |
| 11 | Direct ASP.NET web.config compilation debug=true; no effective build or override claim. |
| 13 | Literal password in simple ASP.NET connectionStrings add entry; value withheld, no credential validation. |
| 15 | Direct Flask request field assignment to resolved current_app.config DEBUG; actual authorization and runtime semantics not established. |
| 260 | Literal password in database.ini database/db section; no effective config or credential validity claim. |
| 315 | Raw password field or sensitive environment value written to a locally constructed Flask Response cookie and returned; no actual session, browser or recipient observation. |
| 526 | Literal sensitive-named value or direct password field assigned to resolved os.environ; no process environment read, mutation or secret value export. |

New nonexecuting config-files scan mode, selected exact basenames only, existing size/symlink gates preserved, DTD/entity declarations rejected before XML parsing. Configuration files are not Python SAST; unsupported descriptors and complex override patterns do not receive detection credit. Source-only synthetic tests exercise nine positive cases, 32 negative/ambiguous cases, three rejected XML cases, config admission, all four report formats, both edition mappings and redaction. No real secrets, target execution or live scanning. References: https://cwe.mitre.org/data/definitions/1437.html and individual CWE definitions.

### A02 manual/unsupported dispositions (not automated)

| CWE | Protocol and remaining gap |
|---|---|
| 16 | Configuration grouping, not a mappable individual weakness. Inventory effective deployment configuration and map concrete findings to appropriate member CWEs; do not assign automated credit to the grouping. |
| 547 | Inventory security-relevant constants (timeouts, attempt limits, trust anchors and policy thresholds), trace each to its requirement and verify boundary cases with a disposable test account. Hardcoded values may be intentionally safe; absent policy and semantics, arbitrary constant matching is unjustified. Existing specific crypto/auth rules do not establish this general weakness. |
| 776 | Review exact XML parser/library version, DTD and entity policy, effective expansion limits and untrusted input path. Use a small bounded synthetic document with a low, known expansion ratio in an isolated local fixture and verify rejection or documented limits; no resource-exhaustion payloads. Existing external-entity candidate does not establish recursive expansion limits. |
| 1174 | In a disposable ASP.NET application, inspect model binding and validation configuration, then exercise allowed and invalid synthetic model fields through an intended route; verify invalid models are rejected before any operation. Custom validation filters and application requirements need runtime evidence; no C# analysis or ASP.NET execution support. |

Expected A02: 12/16 bounded candidate registry, four manual/unsupported dispositions, zero unassessed after CI. Validated baseline remains five until exact revision passes; manual protocols unexecuted and unsupported in reports. Next: inspect exact CI, repair any failure, publish closure, then assess A03. Revisit config override limitations and policy-dependent gaps; no OWASP certification.


### A02 exact-revision closure (2026-12-29)

Application b451ec3995cd37aa49a5b3c9269f8da30d3f198d; CI https://github.com/PranavObliterates/WebVenom/actions/runs/52456355140 completed successfully (6/6 jobs). Python 3.12 job 162274422321: 433 passed, 4 skipped in 9.83s. A02 bounded candidates 12/16, four manual/unsupported dispositions (not executed), no unassessed identifiers. This evidence does not transfer to successor revisions.

### Reliability workstream — shared CLI exit policy

The source review identified inconsistent default thresholds and local scan exceptions returning the same status as policy findings. This successor intentionally adopts the stricter existing remote HIGH default for both commands, with explicit CRITICAL migration documented. Both commands accept --fail-on; invalid configuration, incomplete scans and reporting/scan failures yield 2. Display-only severity filtering cannot suppress local failure status. No changes to detector logic, rule identities or report schemas. Synthetic regression controls added; successor CI pending. No new CWE coverage credited. Next OWASP work remains A03 (2/6 candidates; four identifiers require assessment). Reliability next: measure branch/line coverage on exact revision before setting a non-inflated enforcement floor; independently freeze held-out benchmark protocol and preserve existing development results.

### 2026-12-31 — Python policy verification across all categories

Base `7e1e90183f64940e76eef9157efe303295271309` passed [10 CI jobs](https://github.com/PranavObliterates/WebVenom/actions/runs/52842015789). This is a separate, opt-in test interface. Existing scanner candidates and historical gaps above remain in force. The scanner workstream still needs its own A03 assessment. The automation and frozen benchmarks were left unchanged.

The [control guide](PYTHON_CONTROLS.md) gives the exact categories, all remaining exclusions, input conventions, installed examples and denominator rules. Review tasks now cover 249 IDs instead of 152. Policy checks increased from 34 to 167. The scanner covers 54 candidate IDs, with four in common. Across the entire catalogue the union grew from 84 to 217 partial entries. There are 23 manual and nine platform-specific entries without a check. Never treat the union as a detection score or a completed application assessment.

Implementation order and local checkpoints follow. Focused selections vary and overlap. Do not sum their pass counts.

| Step | Added policy checks | Local focused passes | Main evidence |
|---|---:|---:|---|
| A01 | 10 | 218 | Permission partitions, file identities, ownership and row access |
| A05 | 22 | 143 | Inert serialization and binding records |
| A07 | 25 | 180 | Identity, session and validation decisions |
| A06 | 27 | 237 | Workflow, transaction and isolation records |
| A02 | 2 | 278 | Configuration variation and XML policy |
| A03 | 3 | 247 | Support dates, feature availability and upgrade history |
| A04 | 16 | 276 | Provider and lifecycle metadata |
| A08 | 10 | 294 | Artifact receipts and change boundaries |
| A09 | 3 | 301 | Event delivery and structured log contents |
| A10 | 15 | 338 | Failure handling, cleanup and rollback |

All checks have matching, mismatching, missing, duplicate and unexpected-field cases. Dedicated ambiguous-input tests cover contracts that require additional context. The category runner requires all in-category controls, rejects out-of-category observations, and preserves incomplete controls with mismatches. Scanner states are independent. Both reporting editions were checked across four formats. The 129 ASVS references point to 79 distinct IDs verified against the pinned ASVS 5.0.0 English source. The links are advisory.

An isolated new Django client test initially failed because settings were unconfigured (one failed, ten passed). The test now supplies local settings when needed and scopes URL configuration to the fixture. The first integrated coverage pass exposed untested error handling in file, CSP and log records. Additional cases include invalid JSON and ambiguous directives.

Final local CPython 3.12.16 results on the candidate implementation

- 366 focused passes across the control, runtime and observation suites. Full suite 841 passed, five optional browser skips and four passing subtests.
- Non-performance suite 821 passed, five skipped and four passing subtests. Line coverage 5030/5970 → 5628/6567. Branch coverage 2264/3006 → 2531/3272. The verification package exercised 836/836 statements and 356/356 branches. Existing independent line and branch gates passed unchanged.
- Ruff, compileall, three Node tests, the Flask, Django and FastAPI evaluation scripts, a minimal offline wheel install, dependency checks, four offline report formats and both guide examples passed. The Linux wheel exercise verified the POSIX path. Inspect the Windows job for the native hard-link result.
- Two additional invocations of the frozen pilot reproduced all nine SAST and seven DAST observations, pins and scores from the prior revision. These observations are development evidence. They do not score the new policy checks.

To resume, identify the commit introducing this entry with `git log -1 -S "Python policy verification across all categories" -- docs/OWASP_EXPANSION_PROGRESS.md` and inspect that SHA's own push CI and validation artifact. Do not transfer the base CI result. Next independent task is a separate frozen set of application decisions, including multi-user access and transaction rollback. Lock expectations and scope before observing results. Keep withheld cases separate from this public test suite.

## 31 December 2026 — Protection failures and policy evidence

Base `90f94494625b21cc24d4e68bea62da9b7697bbcd` passed [all ten CI jobs](https://github.com/PranavObliterates/WebVenom/actions/runs/52846731843). This entry records local results for its successor. Check the successor's own push run for the browser and platform results.

The previous aggregate comparison accepted two commits against one completion ID. A required but missing observation also produced a summary reporting zero vulnerabilities. The [Python guide](PYTHON_CONTROLS.md#check-protection-before-a-write) now includes an executable example with a safe abort, a retry, an unsafe commit and missing evidence.

| Priority | Change | Evidence limit |
|---|---|---|
| A04 | Compare ordered start, provider and storage events by attempt. Check signer, profile, version and validator decision on admission. | These checks rely on recorded decisions. A real local SSL error rolled back a SQLite write. An ephemeral Ed25519 key supplied valid and rejected verification results for synthetic records. |
| A06 | Reject duplicate layer and invocation IDs, ambiguous cache directives and invalid validation receipts. | The transaction test reopened the database to check persisted state. Other business invariants require application-specific cases. |
| A08 | Reject ambiguous record, field and cookie receipts, and tied verification and activation times. | A trusted manifest and the evidence collection path need independent review. |
| A02 | Check effective debug settings and Secure and HttpOnly attributes. Require distinct configuration settings. | The Flask fixture inspected response attributes. Browser and deployment policy remain separate. |
| A05 | Restrict the qmark comparison to a plain template and preserve ordered values with duplicates. | An initial pattern rejected valid bindings and failed six tests. After correction all 409 focused cases passed, including SQLite binding tests. Complex templates need driver-specific review. |
| A03 | Reconcile each versioned component with its own approved source. Reject duplicate, foreign and contradictory upgrade records. | Synthetic distribution metadata exercised the comparison. No dependency was downloaded or evaluated for trust. |

The optional advisor uses fixed review guidance for the six categories. Provider calls in prompt tests were replaced by a local recorder. Missing evidence and control summaries stay deterministic. Mismatches remain visible when other observations are incomplete.

Five new policy checks bring the total to 172. All five overlap scanner entries. The scanner registry remains at 54 with nine overlaps, so 217 of 249 identifiers have some support. The remaining 23 manual and nine platform-specific entries have no automated check. These counts do not measure detection accuracy or certify an application. All 134 advisory references resolve to 83 distinct requirements in ASVS 5.0.0 at `c0930bfdda1bfca01b3a4b248667e6a95a8a25ae`.

Local CPython 3.12.16 verification

- 490 focused tests passed. The full suite passed 965 tests and four subtests. Five optional browser tests skipped locally because Playwright was unavailable in the test environment.
- The non-performance suite passed 945 tests and four subtests with the same five skips. Both existing gates passed with 5812/6747 statements and 2617/3356 branches. The verification package exercised 981/981 statements and 416/416 branches.
- Ruff, syntax compilation, three Node tests, the Flask, Django and FastAPI evaluations, Java and PHP fixtures, a minimal offline wheel install, all three guide examples and JSON, SARIF, HTML and PDF generation passed.
- Two local pilot runs reproduced the previous nine static and seven dynamic observations and scores. This pilot does not score the policy checks. Keep independent held-out evaluation separate.

Next review should start with the exact push CI and any changes to the policy guide. Additional application evidence is needed for broader claims about deployment behavior, rollback across services and dependency provenance.

## 31 December 2026 — Persisted writes and installed package checks

The scheduled update moved main from `90f94494625b21cc24d4e68bea62da9b7697bbcd` to [`17a3709dec07ae9ddaab9f0fbeed3afe362abdb4`](https://github.com/PranavObliterates/WebVenom/commit/17a3709dec07ae9ddaab9f0fbeed3afe362abdb4). Its [ten CI jobs passed](https://github.com/PranavObliterates/WebVenom/actions/runs/52888052335), including the 15 Chromium job tests and four repeated tests in the isolated network namespace.

**A04 and A06.** A local SSL input error rolled back a SQLite transaction after a second database had independently committed. Reopening both files showed the marker absent in the primary and present in the mirror. The original event check matched the reported abort. [Optional store observations](PYTHON_CONTROLS.md#compare-decisions-with-persisted-writes) now expose one potential mismatch for that attempt. Event-only calls still work and disclose their scope. Missing observations never earn a match or suppress an independently observed contradiction. The regression suite includes all 54 combinations of six provider and storage decisions with two stores each present, absent or unobserved. These are public development controls.

**A03 and A08.** The existing portable installation check now compares the installer's recorded local source, package identity and version to the requested build. It compares the imported package roots and installed Python files with the checkout. The first isolated offline wheel build lacked cached build tools. The retry used installed setuptools 84.2.1 and wheel 0.48.0 with build isolation disabled. Both a separate local pip install and a minimal wheel installation matched all 64 Python files. The unsigned installer record cannot establish who built the distribution or authenticate its dependencies.

| Measurement | Scheduled commit, Python 3.12 CI | Follow-up, local CPython 3.12.16 |
|---|---:|---:|
| Full suite passed | 965 | 1009 |
| Non-performance tests passed | 945 | 989 |
| Covered statements | 5812/6747 | 5884/6819 |
| Covered branches | 2617/3356 | 2656/3394 |

Both suite counts exclude four passing subtests and five optional browser skips in each run. An independent local run from the scheduled commit archive reproduced its 945 non-performance passes and both coverage fractions exactly. The existing coverage gates passed unchanged. Local verification package coverage was 1045/1045 statements and 454/454 branches. Other checks passed for 455 focused tests, three Node tests, Ruff, syntax compilation, Flask, Django, FastAPI and all four guide examples. The examples used the installed wheel. JSON, SARIF, HTML and PDF tests exercised both reporting editions.

Two local benchmark runs per revision used the same pinned inputs and expectations. All nine static and seven dynamic observation sets and scores matched an archive of `17a3709`. Follow-up SAST times were 0.084 and 0.080 seconds with 21760 KiB peak RSS each. DAST times were 0.476 and 0.471 seconds with 50968 and 50844 KiB peaks. These small pilot measurements do not score the new policy evidence or establish a performance change. The 217 partially addressed identifiers, 23 manual reviews and nine platform-specific entries are unchanged.

For the exact successor and its CI artifact, use `git log -1 -S "Persisted writes and installed package checks" -- docs/OWASP_EXPANSION_PROGRESS.md` and check that commit's push run. Next, independently freeze application-level tests for concurrent retries and delayed replication, including a defined read checkpoint, before comparing outcomes. The current check relies on the caller to supply complete, independent observations for fresh markers.

## Offline policy and application evidence follow-up

The [evidence guide](offline-assurance.md) covers six additional policy contracts. The current union is 223 of 249 identifiers, from 178 policies and 54 scanner candidates with nine overlaps. Eighteen require manual review and eight remain outside Python. A04 has 21 policies and two additional scanner-only entries. A10 has 17 policies and three additional scanner-only entries. Java declarations require a supplied inventory.

Local checks used 178 matching and changed policy fixtures, 136 ambiguous cases, ten category summaries and both report editions. Temporary SQLite tests exercise concurrent duplicate writes, a manually delayed copy and a secondary write surviving a primary rollback. The Java source fixture uses reflection on its own three methods. Signature tests use ephemeral keys. No scanner benchmark was reproduced for this revision. These fixtures cannot establish production replication guarantees or independent detection rates.

## Consolidated offline release review

Building on 32583fb, this change adds 18 receipt comparisons and a release-bound review workflow. The [current table](PYTHON_CONTROLS.md#scope-by-category) separates 54 scanner candidates, 196 offline policies, nine overlaps, four independent reviews and four reference-only entries. This is 241 partially addressed IDs and 249 documented dispositions. The scanner count is unchanged.

The [release review](offline-assurance.md#run-the-full-policy-suite) requires all policies and separate approvals for four specialist reviews. Control fixtures include one matching and one changed outcome per policy. The installed-wheel tests cover mismatches, missing evidence, signature substitution, expiry, both report editions, and Java and C test observations. No independent scanner accuracy, full framework qualification or compliance result is claimed.

## 31 December 2026 — Signed application test results and independent measurement

Starting commit [148a5282139df70f94f271c3845fb3724ae028e0](https://github.com/PranavObliterates/WebVenom/commit/148a5282139df70f94f271c3845fb3724ae028e0) passed [all ten jobs in run 51](https://github.com/PranavObliterates/WebVenom/actions/runs/52908378107). This work preserves the provider, retry and Java checks from 32583fb, the suite from aa78ac5 and the document manifests from 148a528. It does not add scanner credit for those policies.

**Reproduced gaps and decisions**

- All four specialist approvals and all 196 policy comparisons still passed after substituting a different matching set of test observations. The [optional test-runner signature](offline-assurance.md#bind-policy-observations-to-a-release) now binds the private observation snapshot, release, public policy catalogue and time window. The installed wheel returned 0 with fixture signatures and all eight supporting records. Changing an otherwise matching observation produced exit 2 with four specialist approvals and zero mismatched checks. Deployment must require the flag and distribute a separate trusted public key.
- A partial provider ledger could be marked complete despite reported reuse. A partial Java inventory could hide a known generic declaration. Both retain one failure per affected row with incomplete status. Optional Python, Java and PHP observation helpers feed existing contracts. All 138 advisory references resolve to 85 requirements at ASVS 5.0.0 revision `c0930bfdda1bfca01b3a4b248667e6a95a8a25ae`.
- The Flask and Django development checks now require all nine and six planned GETs respectively. They award no detection credit for successful passive requests. Historical results stay in [the validation record](VALIDATION.md).
- The [new frozen benchmark](VALIDATION.md#second-synthetic-benchmark) reproduced the first recorded observations on an archive of 148a528 with only the benchmark harness and data added, and again on the candidate. Both static false positives remain visible. No detector was tuned against these cases. The original v1 scores and observations were also reproduced.

| Measurement | Starting CI on Python 3.12 | Local follow-up on CPython 3.12.16 |
|---|---:|---:|
| Full suite passed | 1079 | 1124 |
| Non-performance passed | 1059 | 1104 |
| Covered statements | 6226/7179 | 6354/7289 |
| Covered branches | 2809/3558 | 2875/3612 |
| Installed Python files compared | 67 | 69 |

Both runs had 12 passing subtests and five optional browser skips in the standard suite. Check the new commit's own browser and cross-platform jobs. Local validation passed both unchanged ratio gates, Ruff, syntax compilation, three Node tests, the three framework scripts, temporary Java, PHP and C fixtures, an offline wheel build and a minimal install without the signing extra. The verification package covered 1202/1202 statements and 520/520 branches. Worker observations used Flask 3.1.3, Django 6.1.4 and FastAPI 0.170.3.

The catalogue still has 241 partially addressed IDs, four specialist reviews and four reference-only IDs. The 196 comparisons need trustworthy application evidence. The next independent assignment should freeze a new, unseen HTML text and attribute corpus before assessing any change in escaping behavior. Do not reuse the two known false positives as blind evidence. Identify this commit with `git log -1 -S "Signed application test results and independent measurement" -- docs/OWASP_EXPANSION_PROGRESS.md` and verify its own CI run.

## 31 December 2026 — HTML context and partial inventory evidence

Started at [0289825edaf09fb3a6828e7ee58a5de990a74abd](https://github.com/PranavObliterates/WebVenom/commit/0289825edaf09fb3a6828e7ee58a5de990a74abd) with [10 successful jobs](https://github.com/PranavObliterates/WebVenom/actions/runs/52933179586). Confirm the successor separately with `git log -1 -S "HTML context and partial inventory evidence" -- docs/OWASP_EXPANSION_PROGRESS.md` and its own push run.

**A05.** The earlier concatenation path treated every escaped value as raw. The formatting paths now share an output context check. Each substitution must have evidence of suitable encoding. Unknown or shadowed helpers, unsupported formatting, unquoted attributes and URL or script contexts keep a potential finding. The shared tracker follows the child of a starred argument. The static rule ID, subtype, potential status and both report editions are unchanged. See the [paired benchmark and original observations](VALIDATION.md#html-construction-benchmark). The 48 scored v3 cases went from 27 TP, 18 FP, 3 TN, 0 FN to 27 TP, 0 FP, 21 TN, 0 FN. Six ambiguous cases were excluded. The first v2 result remains intact.

**All ten categories.** The mixed-input tests exercise 576 schema fields across 196 offline policies. For each field they omit it, supply null and supply a wrong type alongside one matching and one mismatched record. Both report editions preserve the mismatch without granting credit for invalid rows. Across 394 text substitutions in 163 policies, a lone high surrogate originally yielded 65 matches, 200 mismatches and 129 incomplete cases. All 394 are now incomplete. The low-surrogate variation also passed. A09 checks nested log values, and event inventories reject identifiers that cannot be represented in UTF-8.

**Incomplete inventories.** Twelve more policies in A01, A02, A03, A04, A06, A07, A08 and A10 retain a known mismatch on the observed subset. Missing observations still make the overall result incomplete. See [the interpretation and API example](PYTHON_CONTROLS.md#missing-observations-and-observed-failures). Receipts must accurately describe every observed outcome. A missing outcome is not evidence of a decision.

**Development failures retained in the record.** Before correction, 22 of the first 57 HTML controls failed, three of four admission tests failed and 15 of 16 partial inventory tests failed. A subsequent nested log test exposed escaped invalid Unicode. Two further formatting cases exposed dropped starred arguments. The final runs include those controls. These are development test counts, outside the frozen measurement.

| CPython 3.12 measurement | Starting CI | Candidate locally on 3.12.16 |
|---|---:|---:|
| Standard suite | 1124 | 1235 |
| Non-performance suite | 1104 | 1215 |
| Covered statements | 6354/7289 | 6512/7421 |
| Covered branches | 2875/3612 | 2989/3690 |
| Installed Python files compared | 69 | 70 |

Each local suite also recorded 12 passing subtests and five optional browser skips. Both existing coverage gates passed. The verification package covered all 1203 statements and 504 branches. The HTML context helper covered 164/167 statements and 108/108 branches. Ruff, compilation, Python 3.10 grammar, three Node tests, all three framework development scripts, all three benchmark cohorts and the isolated wheel comparison passed. The installed CLI returned 0 for the signed synthetic review and 2 after swapping a matching observation. The existing validation job now retains all three benchmark reports.

The catalogue still has 54 scanner candidates by CWE and 196 offline comparisons with nine overlaps. That is 241 partially supported identifiers, four specialist reviews and four reference-only entries. No additional CWE credit is claimed. The next validation priority is a separately authored set of rendering cases spanning real framework response types, restored or overridden encoders, and mixed output contexts. Keep this cohort as public regression data and measure unsupported and ambiguous cases separately.

## 31 December 2026 — Response context, release evidence and remediation tracking

Starting revision [dd1e006](https://github.com/PranavObliterates/WebVenom/commit/dd1e006fe05b142a48503432fa03206d2a15a6e4) passed all ten jobs in [CI 52935744452](https://github.com/PranavObliterates/WebVenom/actions/runs/52935744452). The measurements below are local. Check the successor's own push run for hosted results.

### Validation

[The new v4 cohort](VALIDATION.md#response-context-benchmark) has 36 static and 24 in-process cases. Six static classifications were false positives under the final media-type labels. All were plain text or JSON. The first and last measurements agreed on every outcome. We retained the errors and excluded twelve ambiguous observations from scoring. The unchanged v1, v2 and v3 cohorts reproduced their current regression outcomes. The new response tests exercise actual response constructors with inert text. No release claim extends these results to a deployed application.

### Catalogue reconciliation

Run `python -m scripts.reconcile_catalog > catalogue.json` from the checkout with development dependencies. The validation job retains this output and the four observation files. Every row lists the review procedure, available modes, policy link if applicable, source references, literal test references and applicable specialist or reference-only information. Each policy is compared four ways across the Python result and the JSON and SARIF exports. The matching case must match, the conflicting case must differ, the omission must stay incomplete and the mixed case must retain both the disagreement and the missing row. All 784 comparisons passed. Separate exporter tests cover the HTML and PDF policy tables and finding keys.

| Category | Listed | Scanner modes available | Offline policy | Both | Specialist | Reference | Owner evidence to reconcile |
|---|---:|---:|---:|---:|---:|---:|---|
| A01 | 40 | 23 | 17 | 0 | 0 | 0 | Match permitted objects and actions to decisions across tenant and role boundaries. |
| A02 | 16 | 12 | 6 | 3 | 0 | 1 | Account for every production configuration and inspect deployed response settings. |
| A03 | 6 | 2 | 4 | 1 | 0 | 1 | Match installed files and origins to an approved component inventory and release record. |
| A04 | 32 | 3 | 27 | 1 | 2 | 1 | Reconcile provider and storage decisions with independent readback and platform review. |
| A05 | 37 | 3 | 36 | 2 | 0 | 0 | Review final media types, output contexts and the actual binding contracts. |
| A06 | 39 | 2 | 38 | 1 | 0 | 0 | Compare retry and rollback outcomes with independently observed persistent state. |
| A07 | 36 | 3 | 34 | 1 | 0 | 0 | Map sensitive operations to required identity assurance and session lifecycle decisions. |
| A08 | 14 | 1 | 11 | 0 | 2 | 0 | Match approved artifacts, independent source reviews and runtime inventory. |
| A09 | 5 | 2 | 3 | 0 | 0 | 0 | Reconcile synthetic event IDs across destinations and verify escalation and redaction. |
| A10 | 24 | 3 | 20 | 0 | 0 | 1 | Match planned fault cases to actual responses, cleanup and rollback outcomes. |
| Total | 249 | 54 | 196 | 9 | 4 | 4 | 241 distinct identifiers with partial support. |

All 54 scanner IDs had a literal source reference outside the catalogue, verification and reporting modules. Only 21 also had an exact string literal in Python tests. This is a navigation index. The other 33 may have tests based on rule IDs or behavior. Neither count measures tested detector accuracy. The nine companion-platform policies require the corresponding application's native evidence. See the [independent review procedure](offline-assurance.md#release-review-procedure) for the eight remaining dispositions.

### Reproduced corrections

- A signed whitespace-only record previously counted as approval. It is now invalid. Rejections remain binding. Cyclic signed inputs now raise a validation error. Java and PHP receipt helpers reject malformed Unicode before summarizing records.
- Output collisions or a failed renderer could leave earlier reports behind. The review CLI now preflights destinations and renders all requested formats before writing. Concurrent changes and disk errors can still interrupt the final writes.
- A different policy selection previously made an omitted test appear resolved. The [offline comparison](evaluation.md#offline-comparison) now checks selection and evidence counts, preserves duplicates and distinguishes changed grades. All four exports share versioned finding keys.
- With a mocked provider, a limit of minus one selected 19 out of 20 eligible findings. The advisor now rejects invalid limits before key lookup, stops reading at the requested limit and keeps invalid scan counts local. The REST fallback refuses redirects and an SDK response error no longer causes a second REST request. Tests made no provider calls.

### Local engineering evidence

| Linux, CPython 3.12.16 | Baseline | Updated |
|---|---:|---:|
| Full suite | 1,234 passed | 1,264 passed |
| Subtests | 12 passed | 12 passed |
| Optional skips | 6 | 6 |
| Non-performance statements | 6,512 / 7,421 in baseline CI | 6,567 / 7,463 locally |
| Non-performance branches | 2,989 / 3,690 in baseline CI | 3,006 / 3,706 locally |

Verification covered 1,203 of 1,203 statements and 504 of 504 branches. Seven Node tests passed including a 10,000-entry duplicate comparison. Ruff, compilation, dependency consistency, the three framework smoke scripts and both coverage gates passed. Local skips were PHP and five browser tests. The Chromium download returned HTTP 403. Consult the separate hosted browser job. The earlier Python 3.10 warnings originate in the telemetry and test client dependencies. No warnings were suppressed.

Two wheel builds with the same toolchain and `SOURCE_DATE_EPOCH=1798675200` matched byte for byte. The clean target installation matched all 71 Python files and its local wheel origin. This checks one environment only. The separate manual packaging workflow remains responsible for the runtime SBOM, checksums and provenance attestation. No release was dispatched.

Next, obtain independently authored, sealed framework response cases. Define how to treat media types, middleware overrides and unresolved wrappers before observation. Keep v4 available as regression evidence and report mismatches before changing any classification policy.

## 31 December 2026 — Media types, executable test links and release checks

Base [e65ca48](https://github.com/PranavObliterates/WebVenom/commit/e65ca48825c308a828e1715abeb260f0f1b04380) passed all ten jobs in [CI 52938701604](https://github.com/PranavObliterates/WebVenom/actions/runs/52938701604). The evidence below comes from the new local checkout. See the successor's push run for its own platform results.

### What changed

- **Response classification.** The [unchanged v4 cohort](VALIDATION.md#response-media-correction) moved from 15 TP, 6 FP, 9 TN and 0 FN to 15 TP, 0 FP, 15 TN and 0 FN. All six changes were plain-text or JSON responses. The same 18 header cases remained correct. All twelve ambiguous observations remained outside the ratios. The first 50 new development cases produced 32 failures and 18 passes before correction. The final 54 media-type cases passed. The original v4 labels, fixtures and first observation remain intact.
- **Test evidence.** The [candidate contracts](../tests/candidate_contracts.json) cover all 54 scanner identifiers across the ten categories. The baseline trace informed the contract selection. All 73 selected invocations across 28 named tests passed in a separate local run. The CI observer requires the expected CWE, exported rule and originating module within a passing named test. It excludes synthetic findings made by test code and control policy comparisons. Counts measure observed construction, without claiming final report accuracy or full subtype coverage.
- **Evidence quality.** The same signing key previously signed both a test receipt and a specialist approval successfully in a local reproduction. The reviewer now receives `runner-key-reused` when the verified runner attempts to approve its own evidence. The result stays incomplete. A signed rejection remains a rejection. JSON, SARIF, PDF and HTML preserve this distinction.
- **Installation and release.** The original installation check accepted a mismatched archive digest at the expected path. The new check compares the wheel bytes with both digest fields when supplied. The [bundle verifier](offline-assurance.md#checking-a-release-bundle) checks all four distribution files, their manifest, installed package versions, the wheel receipt and CycloneDX components. The manual packaging workflow now verifies its signed subjects against the expected repository, workflow, branch and commit before upload. It was not dispatched during this change.
- **Dependencies.** The developer extra now declares the HTTPX2 client used by Starlette. The Python 3.10 resolution check selected HTTPX2 2.14.0 and FastAPI 0.162.5. That FastAPI version still imports the legacy OpenTelemetry logging module. Retain the upstream warning without downgrading telemetry or suppressing warnings.

### Boundaries

The [holdout scorer](VALIDATION.md#external-holdout-protocol) verifies two separately committed files, refuses exact public fixture reuse and withholds ratios when observations disagree. Its protocol tests use artificial counters. They supply no independent validation score. The next assignment is a separately authored synthetic cohort with an external custodian and a predeclared scoring protocol. Independent specialist decisions and authenticated evidence for an actual release still require the corresponding reviewers and release process.

The catalogue remains at 249 entries, with 54 candidate IDs, 196 policies, nine overlaps, four specialist entries and four reference-only entries. All 784 policy trials reconciled. The v1–v3 regression outcomes did not change.

### Local checks on CPython 3.12.16

- Full suite increased from 1,264 to 1,377 passing tests with 12 passing subtests and six optional skips in both runs. The five browser tests and PHP check require their respective runtimes. The 1,357 non-performance tests passed under coverage.
- Both coverage gates passed with 6,627 of 7,522 statements and 3,053 of 3,752 branches. The verification package retained 1,203 of 1,203 statements and 504 of 504 branches.
- The full emission check passed for 54 identifiers. A separate run deliberately selecting just 12 passing invocations of one test exited with failure and reported 53 missing IDs. Seven dashboard tests, static checks and all three framework smoke scripts passed.
- Two local wheel builds with a fixed build timestamp matched byte for byte. All 71 installed Python files matched the checkout. The bundle checks reconciled 17 installed components and four release files. The manual attestation commands have not been exercised against a new signed release.
