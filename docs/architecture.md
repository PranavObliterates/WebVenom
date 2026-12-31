# Architecture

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
   - **Sanitizer checks** depend on the rule. The shared tracker resolves recognized imports and aliases and treats conflicting bindings conservatively. For example, a trusted conversion to a number may remove a string formatting risk. A helper name alone cannot establish what an application function does.
   - **HTML output contexts** use [a separate check](../security_scanner/analyzers/html_context.py) after identifying a potential construction. It follows straightforward assignments of output from recognized HTML encoders. It requires balanced literal elements and a suitable encoder at every interpolation. HTML text encoding alone cannot clear a quoted attribute. Only quoted `title`, `alt` and `aria-label` values on the recognized elements are eligible. URL, script, style, event, custom element and unquoted contexts retain the candidate. Direct imports and module aliases must resolve in scope. For route excerpts that omit imports, the existing qualified `html.escape` convention applies only to text. Dynamic rebinding, runtime overrides, arbitrary objects and downstream transformations still need review. This decision is local to HTML and gives no safety credit to SQL, template source or other uses.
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
