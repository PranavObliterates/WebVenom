# Security correctness workstream handoff

Base: 7103822d162efb357b8f616c3c51a4f9cea6d2ec. Branch: fix/security-correctness-owasp. PR #1 closed without merging at the owner's request. Continue directly on this branch; validate push-triggered CI. No new pull requests.

## Scope and coordination
The changes were developed in sequential specialist workstreams with a common integration branch. No independent subagents were launched. The scope is the original audit issues and initial OWASP 2021 category representation, not expansion to unrelated features.

| Workstream | Implemented | Remaining qualification |
| --- | --- | --- |
| SAST | Non-executing file/directory scan; route offsets; sink-specific taint; SQL construction/execution distinction; subprocess executable taint; qualified SSTI severity | Full interprocedural and cross-file call resolution, sanitizer identity/shadowing, context-sensitive encodings, SQL receiver resolution |
| DAST | One baseline per GET route; potential canary; attempts counter; response warnings; malformed URL handling; explicit origin and redirect checks; optional login and protected-resource markers | Browser egress isolation, bounded browser response transport, independent identity/authorization evidence, more browser controls |
| Reporting | Known hardcoded secret/cookie masking; no synthetic SARIF location; AI prompts limited to category metadata; incomplete scan flag; display filter separated from failure policy | General-purpose secret redaction for arbitrary snippets and all metadata, validated AI remediation |
| OWASP | New explicit A04 rate-limit disablement and A09 logging disablement checks; A01 authorization mapping; lockfile advisory inputs | No exhaustive category claim; installed dependency graph, business-logic design and monitoring effectiveness require separate evidence |
| CI | Pin runner and Ruff; support Python 3.10–3.13; regression tests | Validate exact final head, optional browser execution, benchmark methodology and quality gates |

## Acceptance
Do not merge until the latest commit passes the required CI jobs. Existing evaluation scores measure controlled cases, not real-world accuracy. The selected Ruff baseline is E4/E7/E9/F; this intentionally narrows the previous uncontrolled lint policy and does not imply the hundreds of broader lint findings were individually fixed.

A clean report never establishes application security. All static and marker-based observations remain potential unless evidence establishes stronger claims. Preserve tests for safe and unsafe cases.

## Follow-up qualification (direct branch pushes)

Validated implementation: `a9c1627baa598cf026c5c8a0d43fee6d090a9923`.

- [CI run 52365776774](https://github.com/PranavObliterates/WebVenom/actions/runs/52365776774): all six jobs passed, including Python 3.10–3.13, Ruff, compile checks and real Chromium. Python 3.12: 230 passed, 3 optional browser tests skipped in the ordinary job; the dedicated browser job requires actual execution.
- [Browser and identity run 52365364105](https://github.com/PranavObliterates/WebVenom/actions/runs/52365364105): 12 browser/remote tests passed; 2 browser controls repeated successfully inside a loopback-only Linux network namespace. Confirmed decoded resource size bound, attempted-request budget, cross-origin/redirect and POST restrictions on controlled local fixtures. This is not production network isolation for arbitrary deployments. Authentication is qualified only against explicitly configured identity and protected-content markers; authorization findings remain potential.
- [SAST flow run 52364964808](https://github.com/PranavObliterates/WebVenom/actions/runs/52364964808): three-file SQL flow, safe parameters, constant inputs, shadowed imports and branch-flow controls passed. The new direct-call flow engine supports a bounded subset of Python; it is not full interprocedural analysis. Sanitizer import and shadowing controls remain conservative; route-only snippets can omit binding evidence.
- [Privacy run 52364618953](https://github.com/PranavObliterates/WebVenom/actions/runs/52364618953) and final run: synthetic secret masking across console, JSON, HTML, SARIF and extracted PDF text passed. AI transport metadata was tested with mocked calls; no live AI request was needed. Generated code is parsed only, malformed code withheld, and no semantic correctness or security guarantee is made.
- Installed metadata inventory records explicit versions, edges, missing dependencies, conditional dependencies, version mismatches and ambiguous distributions. Synthetic metadata and CLI export controls passed; actual runtime dependency reachability, supply-chain integrity and live advisory freshness are separate concerns.

Remaining: complete call graph/control-flow semantics and cross-file support for non-SQL sinks; full sanitizer provenance and output-context modeling; secret detection cannot guarantee absence of arbitrary sensitive data; production sandbox/egress deployment and non-GET application side effects require separate controls; application-specific authentication/authorization and AI fix correctness require review. OWASP 2021 category representation remains 10/10, not exhaustive detection. Benchmark methodology and quality gates remain separate work; fixture scores are not real-world accuracy. Continue directly on the named branch; do not reopen PR #1 or modify main without owner direction.
