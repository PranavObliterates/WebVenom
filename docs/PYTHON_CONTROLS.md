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
print([task for task in review_plan("A01") if task["scope"] == "manual"])
print({item["name"]: item["fields"] for item in control_catalog()})
```

## What the result means

- Freeze expected grants, limits and rendering contracts independently of the observations. Supply one list of distinct dictionaries for each named check. The catalog gives the exact fields and types. Use integer counts, seconds and synthetic identifiers. Never pass passwords, tokens, production records or private personal data. The application name appears in reports.
- Select the policy checks in advance with `required`. Unselected checks receive no credit. A typo or an empty selection raises an exception. Missing required data, an empty list, an unexpected field, a type mismatch, an exact duplicate or an unsupported case leads to an incomplete result. A missing list has zero evaluated rows. A boolean does not substitute for an integer. Input completeness and provenance remain the caller's responsibility.
- `result.control_results` contains one outcome per selected check. Its `state` is `matched`, `mismatch` or `incomplete`. Failed and invalid row numbers start at one. Invalid rows never enter the evaluated denominator. Incomplete takes precedence while preserving any mismatches. One or more mismatches create a single potential CONTROL finding per check. Always check both `incomplete` and `findings`.
- JSON exposes `control_results` and SARIF exposes `runs[0].properties.controlResults`. Both preserve the row indices. HTML and PDF summarize counts and states. Reports omit observation values. A partial mapping to a requirement does not verify the entire requirement. A matched policy can still be insufficient.
- `scan_app` and `scan_remote_url` do not run these checks. Their candidate catalogue remains separate. The 2025 CWE rows distinguish scanner state and `control_state`. A scanner-unsupported entry can have control evidence. Legacy reports retain family-based 2021 classification via `owasp_edition="2021"`. The review plan itself always uses 2025.

## Scope by category

Counts are distinct identifiers within each column. The union removes overlap between scanner candidates and policy checks. The last two columns have neither.

| 2025 | Listed | Scanner | Policy | Both | Union | Manual | Outside Python |
|---|---:|---:|---:|---:|---:|---:|---:|
| A01 | 40 | 23 | 7 | 0 | 30 | 10 | 0 |
| A05 | 37 | 3 | 11 | 2 | 12 | 22 | 3 |
| A06 | 39 | 2 | 7 | 1 | 8 | 30 | 1 |
| A07 | 36 | 3 | 9 | 1 | 11 | 25 | 0 |
| Total | 152 | 31 | 34 | 4 | 61 | 87 | 4 |

Use `review_plan()` for every identifier and the remaining review task, including partial entries. No row is fully verified. The four technology-specific exclusions are Struts 103 and 104, Hibernate 564 and Java EE 382. A mixed system still needs those reviews where applicable. Manual tasks have not been executed on an application. For each applicable task, record revision, expected behavior, permitted and denied synthetic cases, observed decision, evidence reference, reviewer and unresolved limitations. Document a reason for any exclusion.

### Interpreting contracts

- **A01** compares exact role actions, permitted objects, disclosed fields, delegated rights, alternate entry points and affected tenants. Supply all observed routes, including denials. The permission copy check uses POSIX bits from 0 to 0o777. It cannot establish ownership, ACLs or link safety.
- **A05** checks individual HTML text and quoted attribute components, UTF-8 percent encoding, numeric and index ranges, argument vectors, a simple qmark database contract and single-line headers. Supply meaningful special characters for rendering tests. Use qmark statements without literal question marks. Equivalent alternative encodings may differ. No browser execution or complete SQL parsing is implied.
- **Companion components** can supply a PHP include inventory or Java reflection flags. Use canonical file names obtained independently of the approval list. The PHP check compares file membership only. Java checks are for a designated critical public instance field or a public static field. A final reference can still reference mutable data. Two JVM controls have no asserted ASVS link. The Python library has no Java or PHP dependency.
- **A06** compares allowlists, capacity, exact committed step order, independently measured upload types, cache directives, decoded query names and completion quotas. Use one documented time window and subject per sample. An aggregate capacity check cannot establish the cause of overbooking. Quoted Cache-Control extensions require review.
- **A07** uses session generation numbers, absolute age in seconds, single-use counts, password length metadata, current proof, distinct factor classes, recovery requirements, throttling and default accounts. No credential values are accepted as required inputs. The MFA profile requires two distinct classes from knowledge, possession and inherence. Use this profile where that policy applies. Session expiry is exclusive. A documented password minimum below eight is outside this profile.
- Some contracts enforce one direction only. For example, an upload rejected for a separate reason is allowed. A single compliant denial cannot demonstrate availability. Pair positive and negative cases and test boundary values independently.

## Mapping notes and sources

Scanner rule IDs remain unchanged. Report subtypes now distinguish SQL construction, execution and cross-file SQL. Dependency reporting uses the emitted names for unpinned versions and known advisories. Remote query reflection carries its own subtype and mode. HTTP errors and the server and CORS header observations have explicit labels. Stored, blind, mutation, self and combined stored/DOM XSS and JavaScript source flow are explicit gaps. CWE-1336 keeps its own identity and a family-based category. It adds no identifier to the published list. When comparing older exports, a changed subtype can appear as a removal and an addition.

- [OWASP Top 10:2025](https://top10.owasp.org/2025/) category lists [A01](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/), [A05](https://top10.owasp.org/2025/A05_2025-Injection/), [A06](https://top10.owasp.org/2025/A06_2025-Insecure_Design/) and [A07](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/). Selection uses list length, not risk priority.
- [OWASP ASVS 5.0.0 English requirements](https://github.com/OWASP/ASVS/tree/c0930bfdda1bfca01b3a4b248667e6a95a8a25ae/5.0/en). The 32 links to 27 distinct requirements are WebVenom's review aids. No ASVS level or certification is claimed.
- MITRE definitions distinguish [certificate expiry](https://cwe.mitre.org/data/definitions/298.html) and [revocation](https://cwe.mitre.org/data/definitions/299.html). The review tasks use the definitions for these identifiers.

## Local qualification

Base `ca32d7bf1439e3a8f1145a1455dc487b912e7238` passed [all ten CI jobs](https://github.com/PranavObliterates/WebVenom/actions/runs/52772488998). Check the successor's own Actions run before transferring any qualification.

Run `python -m pytest -q` after installing the constrained development dependencies. Repeat the coverage job in [ci.yml](../.github/workflows/ci.yml). To reproduce optional runtime observations install Java with a source launcher (tested on OpenJDK 21) and PHP CLI (tested on 8.4.27). The tests execute only the fixed local fixtures under tests/fixtures/controls. Missing runtimes result in explicit skips. The included file and field modifiers are observed, while the comparison policies are synthetic. Flask and FastAPI use test clients. Django uses a response object and its HTML encoder. No deployed service or external dataset was tested.

Local CPython 3.12.16 measured 551 passed, five optional browser skips and four passing subtests. The separate coverage run measured 531 passed, five skipped and four passing subtests. Statements rose from 4748/5692 to 5030/5970 and branches from 2156/2902 to 2264/3006. The original focused run failed three cases because Django returned a string subclass and the template fixture also emitted server HTML construction in both editions. After normalizing string subclasses and independently asserting both findings, 79 focused tests passed. Runtime tests and policy fixtures are development regressions. Keep the frozen pilot in [VALIDATION.md](VALIDATION.md) separate. No new detection accuracy has been established.
