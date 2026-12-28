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
