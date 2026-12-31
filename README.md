# WebVenom

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%20(2025)-orange.svg)](https://owasp.org/Top10/)

**WebVenom** is a static (SAST) and bounded dynamic (DAST) security scanner for Python web applications built with **Flask, Django, and FastAPI**.

It outputs ANSI color-coded terminal summaries, JSON, OASIS SARIF v2.1.0 reports for GitHub Code Scanning, self-contained HTML reports with severity filtering, and PDF audit reports with optional Google Gemini remediation summaries.

WebVenom classifies findings using [OWASP Top 10:2025](https://owasp.org/Top10/2025/) by default. Use `--owasp-edition 2021` for legacy reports. Each of the ten categories has some mapped checks. A mapping describes the scope of a check. It cannot establish exhaustive detection or certify compliance.

In-process DAST runs benign baseline requests by default, and `scan-url` restricts crawling to `localhost` and private IP targets with strict request, depth, size, and rate limits.

[Installation](docs/install.md) · [Architecture](docs/architecture.md) · [Evaluation and limitations](docs/evaluation.md) · [Offline dashboard](docs/review.html) · [Changelog](CHANGELOG.md)

Open `docs/review.html` from a local checkout to compare two JSON exports without uploading them. [Finding fingerprints and comparison limits](docs/evaluation.md#offline-comparison) explain how to track changes across formats and compare policy scope.

**Contents:** [OWASP Coverage](#owasp-coverage) · [Installation](#installation) · [Architecture](#architecture) · [Usage](#usage) · [Optional AI Remediation](#optional-ai-remediation) · [Remote DAST](#remote-dast) · [Tests & Evaluation](#tests--evaluation) · [Repository Layout](#repository-layout) · [License](#license)

---

## OWASP Coverage

### Default 2025 edition

| OWASP category | Examples from the check manifest |
|---|---|
| A01 Broken Access Control | File access, redirects and access policy checks |
| A02 Security Misconfiguration | Framework debug settings and cookie attributes |
| A03 Software Supply Chain Failures | Dependency inventory, version pinning and optional advisory matching |
| A04 Cryptographic Failures | Hash selection and token generation patterns |
| A05 Injection | Query handling and HTML output |
| A06 Insecure Design | Explicitly disabled rate limits and response hardening |
| A07 Authentication Failures | Embedded credentials and session expiration |
| A08 Software or Data Integrity Failures | Deserialization patterns |
| A09 Security Logging and Alerting Failures | Disabled logging and sensitive request data in logs |
| A10 Mishandling of Exceptional Conditions | Error responses and exception handling |

Use `category_summary(result)` to review each category's finding count, check counts and suggested manual review. JSON exposes the same data in `category_summary` and SARIF in `runs[0].properties.categorySummary`. PDF and HTML include the table and checklist. Items without a mapping for the selected edition appear separately.

| Report column | Check state | Meaning |
|---|---|---|
| Selected | `attempted` | The scan recorded the corresponding mode. |
| Partial | `attempted-incomplete` | The mode was selected and the scan was incomplete. |
| Skipped | `skipped` | The report has no record of the corresponding mode. |
| Unsupported | `unsupported` | The manifest lists a gap without an automated check. |

These counts describe check definitions. They cannot confirm execution of an individual rule. The separate CWE catalogue tracks weakness identifiers, which can map to multiple checks. Review warnings and scope before interpreting zero findings.

### Test application policies in Python

Use `review_plan("A01")` to list the work for one 2025 category. `verify_category` requires every Python policy check for the chosen category and reports missing evidence as incomplete. `verify_controls` accepts a selected subset. Both run offline on test observations supplied by the caller. See the [Python control guide](docs/PYTHON_CONTROLS.md) for examples and limitations.

Use [`verify_protection_events`](docs/PYTHON_CONTROLS.md#check-protection-before-a-write) to check what the application did after a provider succeeded, failed or timed out. By default, the check evaluates reported decisions. Pass `stores` and `readbacks` to [compare those decisions with persisted writes](docs/PYTHON_CONTROLS.md#compare-decisions-with-persisted-writes). A mismatch remains visible even if another store has missing evidence. Each retry needs its own attempt ID.

The 2025 catalogue tracks **249 identifiers**. There are 54 scanner candidates by CWE and 196 offline policies, with nine overlapping IDs. That leaves four specialist reviews and four reference-only IDs. The 241 IDs with partial support measure catalogue scope, not detection accuracy. Some policies require observations from companion platforms.

### Offline release review

For release gates, [require signed observations](docs/offline-assurance.md#bind-policy-observations-to-a-release) to bind the application test results to the exact release, policy catalogue and validity window. The default remains compatible with unsigned observations.

Use [document verification](docs/offline-assurance.md#check-supporting-documents-for-each-specialist-review) to compare each specialist approval with the exact records the reviewer signed. The four reference-only entries link to related check results without duplicating findings.

Run `python -m webvenom.review --catalog` to see the policy schemas. [The offline evidence guide](docs/offline-assurance.md) explains how to run all policies against supplied observations, verify specialist approvals for an exact release, and write PDF, HTML, JSON and SARIF reports. Install the `signing` extra for signature verification.


### Legacy 2021 edition

| OWASP Category | Vulnerability Type | Detection Method |
|---|---|---|
| **A01: Broken Access Control** | Path Traversal / Arbitrary File Read | SAST (taint tracking to file system sinks) |
| **A01: Broken Access Control** | Open Redirects | SAST (taint tracking to redirect calls) |
| **A01: Broken Access Control** | Missing CSRF Protection | SAST (framework configuration check) |
| **A02: Cryptographic Failures** | Hardcoded Secrets & API Keys | SAST (AST assignment and pattern checks) |
| **A02: Cryptographic Failures** | Broken Hashing (`md4`, `md5`, `sha1`, `sha`) | SAST (hashlib / Crypto / hmac call checks) |
| **A02: Cryptographic Failures** | Sensitive Data Exposure (5xx errors, authz gaps) | DAST (baseline response and explicit authz checks) |
| **A03: Injection** | SQL Injection (SQLi) | SAST (source-to-sink AST taint analysis) |
| **A03: Injection** | Cross-Site Scripting (Reflected XSS) | SAST (unescaped HTML flows); opt-in active canary |
| **A03: Injection** | Command Injection | SAST (shell and `subprocess` execution sinks) |
| **A03: Injection** | Server-Side Template Injection (SSTI) | SAST (dynamic template string sinks) |
| **A04: Insecure Design** | Explicit rate-limit disablement | SAST (configuration evidence; review compensating controls) |
| **A09: Security Logging and Monitoring Failures** | Explicit logging disablement | SAST (logging.disable at critical level or above) |
| **A05: Security Misconfiguration** | Debug Mode Enabled | SAST (Flask, Django, FastAPI configuration) |
| **A05: Security Misconfiguration** | CORS Wildcard with Credentials | SAST (FastAPI/Starlette `CORSMiddleware`) |
| **A05: Security Misconfiguration** | Missing Security Headers (CSP, HSTS, X-Frame, XCTO) | DAST (response headers) |
| **A05: Security Misconfiguration** | Insecure Cookie Attributes (`Secure`, `HttpOnly`, `SameSite`) | DAST (`Set-Cookie` header audit) |
| **A06: Vulnerable & Outdated Components** | Unpinned Dependencies & Known Advisories (OSV.dev) | SAST (`--dependencies` manifest scan, opt-in `--osv`) |
| **A07: Identification & Authentication Failures** | JWT signature verification, `none` algorithm, hardcoded keys | SAST (JWT encode/decode call checks) |
| **A08: Software & Data Integrity Failures** | Insecure Deserialization (`pickle`, unsafe PyYAML) | SAST (deserialization call checks) |
| **A10: Server-Side Request Forgery** | Unvalidated Outbound HTTP Requests (SSRF) | SAST (tainted URLs in HTTP client calls) |

---

## Installation

### Install from GitHub

```bash
pip install git+https://github.com/PranavObliterates/WebVenom.git
```

### Clone and install locally

```bash
git clone https://github.com/PranavObliterates/WebVenom.git
cd WebVenom
pip install -e .
```

Include development, framework test, and linting dependencies (`pytest`, `coverage`, `django`, `fastapi`, `httpx`, `ruff`):

```bash
pip install -e ".[dev]"
```

For JavaScript-rendered link discovery in `scan-url --browser`, install the optional browser extra:

```bash
pip install "webvenom[browser] @ git+https://github.com/PranavObliterates/WebVenom.git"
playwright install chromium
```

---

## Architecture

```
                      +----------------------------------------+
                      |   Target Flask / Django / FastAPI App  |
                      +-------------------+--------------------+
                                          |
                 +------------------------+------------------------+
                 |                                                 |
                 v                                                 v
     +-----------------------+                         +-----------------------+
     |     Static (SAST)     |                         |    Dynamic (DAST)     |
     |   Shared AST Engine   |                         |   Test Client Checks  |
     +-----------------------+                         +-----------------------+
     | - Route discovery     |                         | - Baseline requests   |
     | - Single-pass AST     |                         | - Header/cookie audit |
     | - Taint propagation   |                         | - Opt-in reflection   |
     | - Config/manifest chk |                         |   canary              |
     +-----------+-----------+                         +-----------+-----------+
                 |                                                 |
                 +------------------------+------------------------+
                                          v
                              +-----------------------+
                              |      ScanResult       |
                              +-----------+-----------+
                                          |
       +------------------+---------------+---------------+------------------+
       v                  v               v               v                  v
+-------------+    +-------------+ +-------------+ +-------------+    +-------------+
| Terminal    |    | JSON Report | | SARIF 2.1.0 | | HTML Report |    | PDF Report  |
| Output      |    |             | | (GitHub)    | | (Filtered)  |    | (+ Gemini)  |
+-------------+    +-------------+ +-------------+ +-------------+    +-------------+
```

1. **Static Analysis (SAST)**:
   - **Shared AST Engine**: Parses each discovered route once (`security_scanner/analyzers/base.py`) and dispatches 11 route-level analyzers via bitmask filtering, skipping third-party packages under `site-packages` or `dist-packages`.
   - **Taint Tracking**: Tracks untrusted inputs from Flask (`request.args`, `request.form`, `request.json`, `request.values`, `request.data`, `request.get_json`, `request.cookies`, `request.headers`, `request.query_string`, `request.files`, `request.view_args`), Django (`request.GET`, `request.POST`, `request.FILES`, `request.body`, `request.META`, `request.COOKIES`), and FastAPI (`request.query_params`, `request.path_params`, and route handler parameters) across assignments, string formatting (f-strings, `.format()`, `%`, `+`), and collections.
   - **Sanitizer Awareness**: Recognizes `int()`, `float()`, `escape()`, `html_escape()`, `secure_filename()`, `url_for()`, `reverse()`, `reverse_lazy()`, `resolve_url()`, `quote()`, `shlex.quote()`, and `subprocess` calls with `shell=False`.
   - **Configuration & Manifest Checks**: Audits Flask, Django, and FastAPI global configuration (`DEBUG`, weak or missing `SECRET_KEY`, missing CSRF or security middleware, wildcard CORS with credentials) and, with `--dependencies`, checks `requirements.txt`, `requirements-dev.txt`, `Pipfile`, and `pyproject.toml`.

2. **Dynamic Analysis (DAST)**:
   - **Passive Baseline Checks**: Exercises routes through the framework's in-process test client using benign requests to check `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`, cookie flags (`Secure`, `HttpOnly`, `SameSite`), and unexpected 5xx error responses.
   - **Opt-In Reflection Canary**: `--active-dast` (for `scan`) and `--active` (for `scan-url`) send a non-executable canary token to detect unescaped HTML reflection.

3. **Reporting**:
   - **Console**: ANSI color-coded summary grouped by severity with `-` / `+` diff lines.
   - **JSON**: Structured report with summary counts, warnings, discovered forms, and findings.
   - **SARIF v2.1.0**: OASIS SARIF output via `--github-report` or `--sarif` for GitHub Code Scanning and compatible tools.
   - **HTML**: Self-contained report with severity count toggles (`filterSeverity`).
   - **PDF**: ReportLab audit document with XML-escaped code blocks and optional Gemini remediation analysis.

---

## Usage

### 1. Python API

```python
from webvenom import category_summary, scan_app, save_pdf_report

# Scan a Flask, Django, or FastAPI application
result = scan_app(app, dynamic=True)

# Generate the report locally, even when GEMINI_API_KEY is set
save_pdf_report(result, "security_report.pdf", offline=True)
for row in category_summary(result):
    print(row["category"], row["findings"], row["checks"])
```

### 2. Command Line Interface (CLI)

Check the installed version:

```bash
webvenom --version
```

Scan a local application (`file.py`, `file.py:app_var`, a project directory containing `app.py`, `wsgi.py`, `manage.py`, `main.py`, or `application.py`, or an importable `module:attr` string):

```bash
# Scan a Flask application by file or directory
webvenom scan demos/vulnerable-flask/app.py --html report.html --pdf report.pdf
webvenom scan demos/vulnerable-flask/ --static-only

# Scan a Django project by directory, manage.py, or wsgi.py
webvenom scan demos/vulnerable-django/
webvenom scan demos/vulnerable-django/manage.py
webvenom scan demos/vulnerable-django/vuln_django/wsgi.py --pdf django_audit.pdf

# Export SARIF v2.1.0 for GitHub Code Scanning (--sarif and --github-report are aliases)
webvenom scan app.py --github-report results.sarif
webvenom scan app.py --sarif results.sarif

# Fast static-only scan with JSON output
webvenom scan app.py --static-only --json report.json

# Audit dependency manifests (and optionally query OSV.dev for exact pins)
webvenom scan app.py --static-only --dependencies
webvenom scan app.py --static-only --dependencies --osv

# Include opt-in reflection canary checks and suppress the interactive Gemini key prompt
webvenom scan app.py --active-dast --no-ai-prompt

# Keep PDF generation local, independent of scan settings
webvenom scan app.py --pdf audit.pdf --pdf-offline

# Filter findings, ignore specific rule names, and set the CI exit threshold (default: HIGH)
webvenom scan app.py --severity MEDIUM --ignore DEBUG_MODE,WEAK_CRYPTO --fail-on HIGH

# Enable debug logging
webvenom scan app.py --debug
```

Both `scan` and `scan-url` use the same exit policy: `0` for a completed scan below the failure threshold, `1` for findings at or above the threshold (default HIGH), and `2` for incomplete scans, invalid arguments, scan failures or report-generation failures. Explicit `--fail-on` overrides configuration; remote scans read the working-directory configuration's `fail_on`. Local `--severity` only changes display, while explicitly ignored local rules are excluded from failure evaluation. Migration: use `--fail-on CRITICAL` to retain the previous local default.

Crawl and scan a running local development server:

```bash
# Bounded passive crawl on localhost or a private IP
webvenom scan-url http://127.0.0.1:5000/ --max-pages 40 --max-depth 3 --max-requests 100 --delay 0.25 --json dast.json

# Discover JavaScript-rendered links and DOM HTML sinks via Playwright
webvenom scan-url http://127.0.0.1:5000/ --browser

# Combine URL scan with local dependency manifest audit and debug diagnostics
webvenom scan-url http://127.0.0.1:5000/ --dependencies . --debug
```

### 3. Configuration Files (`pyproject.toml` or `.webvenomrc`)

`webvenom scan` automatically looks for `.webvenomrc` or `[tool.webvenom]` in `pyproject.toml` (checking the current working directory first, then the target directory):

**`pyproject.toml`:**

```toml
[tool.webvenom]
severity = "MEDIUM"
fail_on = "HIGH"
ignore = ["DEBUG_MODE"]
```

**`.webvenomrc`:**

```json
{
  "severity": "MEDIUM",
  "fail_on": "HIGH",
  "ignore": ["DEBUG_MODE"]
}
```

Legacy `.pysecurerc` and `[tool.pysecure]` sections remain supported for backward compatibility.

---

## Optional AI Remediation

The PDF summary, priority order, finding counts and checklist are generated locally. No model download or key is required. Use `save_pdf_report(result, "audit.pdf", offline=True)` or `--pdf-offline` on either CLI command to bypass key lookup, prompting and Gemini requests. This option applies only to report generation. It does not change network use by the scan itself.

For optional Gemini advice, install the SDK with `python -m pip install ".[ai]"` or use the built-in REST fallback. With offline mode disabled, the library accepts an explicit `api_key`, then checks `GEMINI_API_KEY`. Passing `prompt_for_key=True` also enables an interactive prompt if needed. The CLI accepts `--api-key` but using an environment variable avoids exposing the key in shell history. The CLI never prompts.

Control summaries stay local, including when evidence is incomplete. Optional advice uses fixed review questions about provider failures, design assumptions, integrity, configuration, input handling and dependency sources, selected from the reported categories. The PDF advisor sends classification metadata for up to 20 medium, high or critical findings. It excludes source snippets, filenames, endpoint names and credentials from prompts. Generated advice is labeled unverified and appears alongside local recommendations. A failed or empty response leaves local guidance in place. Review reports for sensitive content before sharing.

---

## Remote DAST

### Safety limits

`scan-url` accepts only `http://` or `https://` localhost/private IP targets; DNS hostnames other than `localhost` are rejected. It blocks cross-origin links and redirects (max 4 redirects), caps response bodies at 1 MB, and applies a minimum 0.1-second delay (default 0.25s) plus a hard request budget (default 150 requests, 50 pages, depth 3, 5s timeout). Public IP targets are rejected. The crawler discovers HTML links and forms but **does not submit forms**. Active canaries are optional (`--active`) and only add a unique query marker to HTML GET pages. Browser mode (`--browser`) applies the same private-origin restriction and request budget.

### Authentication and authorization

Authentication is supplied as a JSON workflow file via `--auth-config`. Put secret values in environment variables; the file contains only references:

```json
{
  "login": {
    "method": "POST",
    "path": "/login",
    "csrf": {"path": "/login", "field": "csrf_token"},
    "form": {
      "username": {"env": "WEBVENOM_TEST_USERNAME"},
      "password": {"env": "WEBVENOM_TEST_PASSWORD"}
    }
  },
  "authorization": [
    {
      "path": "/admin",
      "unauthenticated_statuses": [302, 401, 403],
      "authenticated_statuses": [200]
    }
  ]
}
```

The optional `csrf` entry fetches a page first and reads the named hidden input field into the login form. Set credentials in the shell or CI secret store, then run:

```bash
webvenom scan-url http://127.0.0.1:5000/ --auth-config dast-auth.json
```

Authorization checks run only for paths explicitly listed in the workflow. The scanner compares the expected anonymous and authenticated status codes; it does not infer a site's authorization policy. Auth sessions and credentials are held only in process memory and are not written to reports.

OSV lookups (`--osv`) send package names and exact versions to `api.osv.dev`; use `--osv` only when network access and external package metadata disclosure are acceptable. Browser support is optional. Playwright performs rendered-page discovery and limited DOM HTML-sink canary checks (`innerHTML`, `insertAdjacentHTML`, `document.write`); it is not full browser-based exploit testing.

---

## Tests & Evaluation

Install development dependencies and run the test suite from the repository root:

```bash
pip install -e ".[dev]"
pytest
```

The [response context benchmark](docs/VALIDATION.md#response-context-benchmark) contains 60 synthetic observations across Django, Flask and FastAPI. Run `python -m scripts.benchmark_v4`. The first run flagged six plain-text or JSON responses. After a media-type correction, the public regression suite matched all 30 scored static and 18 scored header cases. Twelve ambiguous cases remain outside the ratios. Independent blind accuracy is unknown.

The [validation guide](docs/VALIDATION.md#candidate-emission-evidence) explains how to verify all 54 scanner candidate identifiers during tests and how to score externally prepared holdouts. The [release guide](docs/offline-assurance.md#checking-a-release-bundle) covers wheel receipts, the software bill of materials and provenance checks.

For [HTML output validation](docs/VALIDATION.md#html-construction-benchmark), run `python -m scripts.benchmark_v3`. On the same 48 scored synthetic cases, false positives fell from 18 to zero while all 27 positive cases remained flagged. Six uncertain cases are reported separately. These results concern one static HTML construction rule. They establish neither browser execution nor application-wide accuracy.

The [earlier 30-case benchmark](docs/VALIDATION.md#second-synthetic-benchmark) runs with `python -m scripts.benchmark_v2`. Its two original escaped-text false positives remain in the historical record. Both now pass as regression cases.

Run the framework development checks separately:

```bash
python -m scripts.evaluate_flask
python -m scripts.evaluate_django
python -m scripts.evaluate_fastapi
```

---

## Repository Layout

- `webvenom/` — CLI entrypoint (`cli.py`), package version, and public exports.
- `security_scanner/` — Core scanning engine, OWASP AST analyzers (`a01`–`a10`), in-process and remote DAST modules, data models, and report generators.
- `tests/` — Automated pytest suite covering SAST analyzers, DAST checks, CLI behavior, config loading, and reporting formats.
- `examples/` — Standalone safe and intentionally vulnerable Flask, Django, and FastAPI examples plus `examples/test_suite/`.
- `demos/` — Intentionally vulnerable Flask and Django reference projects for local testing.
- `scripts/` — Evaluation scripts for Flask, Django, and FastAPI.

---

### GitHub Actions (including scheduled scans)

WebVenom runs one bounded scan per command. Point `webvenom scan` at your application entrypoint (or directory containing `app.py`/`manage.py`/`wsgi.py`):

```yaml
name: WebVenom Security Scan
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 3 * * 1"
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install WebVenom
        run: pip install .
      - name: Scan source
        run: webvenom scan app.py --static-only --dependencies --sarif webvenom.sarif --fail-on HIGH
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: webvenom.sarif
```

---

## License

Distributed under the MIT License. See [LICENSE](LICENSE) for details.

### Static source scan limitations

`--static-only` parses Python source files, supported HTML/template files or local directories without importing target code. Template analysis covers explicit escape bypass patterns; JavaScript source data-flow analysis remains unsupported. It scans module and function bodies. Directory scans additionally trace bounded, explicit request-to-SQL flows across statically resolved local function calls; dynamic dispatch, unsupported control flow and complete cross-file coverage are not established. Runtime framework configuration checks require a trusted application and dynamic mode. A scan with skipped/invalid source files returns exit code 2. A clean report does not establish that an application is secure.

### Evidence qualification

SQL-like construction is a medium-severity review candidate; tainted inputs to recognized SQL execution APIs receive a separate critical potential finding. Receiver resolution remains heuristic. No finding is a guarantee of exploitability.

Lockfile versions from Pipfile.lock, poetry.lock and uv.lock participate in opt-in OSV lookup; this does not establish the installed environment or dependency reachability. Authorization rules can specify a login `success_marker` and a `protected_marker` in both response bodies; results remain potential. No independent identity proof is implied. Browser mode should run inside an isolated, egress-restricted environment; Chromium routing is not an operating-system security boundary.

### Browser and identity qualification

Browser resources are fetched through a bounded private-origin GET/HEAD transport; redirects, POST and WebSockets are blocked. Decoded resources above 1 MiB are discarded. Browser authentication cookies are a read-only snapshot (server cookie updates are not replayed). The CI qualification uses loopback servers and repeats the browser checks in a network namespace with no default route. This is not a general production sandbox. An optional `login.identity` object (`path`, `marker`, optional `status`) checks that a declared marker appears in the authenticated response but not in a separate anonymous session; both requests count toward the budget. Authorization remains a potential finding even with marker evidence.

### Installed dependency inventory and remediation qualification

Use `webvenom scan app.py --static-only --installed-dependencies /path/to/target/site-packages --json report.json` to read installed metadata and export version/dependency edges without importing packages. Add `--osv` only if network advisory lookup is desired. Conditional dependencies and ambiguous versions remain explicit; inventory does not prove runtime reachability or integrity. AI code suggestions are syntax-checked without execution, and malformed code is withheld. Passing syntax checks is not security or application-level verification.

### OWASP taxonomy and reporting

`webvenom scan app.py --static-only --owasp-edition 2025 --json report.json --html report.html --pdf report.pdf --sarif report.sarif` selects the current Web Top 10 classification. `--owasp-edition 2021` preserves legacy classification; other historical editions are not implemented. JSON and SARIF export the full published 2025 CWE catalogue and explicit per-CWE states; PDF/HTML expose those states and category totals. The official category pages enumerate 249 distinct IDs, while the introduction says 248; see `security_scanner/models/owasp2025_cwes.py` for the exact source and discrepancy. A selected or attempted detector is not proof that its whole CWE was tested. Reports do not grade an application secure, and AI suggestions are never presented as application-specific verified code fixes. Active remote reflection checks use bounded harmless markers on existing non-sensitive query parameters (or a fallback parameter); no forms are submitted. DOM observation covers selected HTML parsing sinks, not executable-script confirmation.
