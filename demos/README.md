# WebVenom Reference Demos

This directory contains intentionally vulnerable demonstration applications used for testing and validating WebVenom's scanning capabilities.

> **Warning:** These demo applications contain real, exploitable security vulnerabilities (SQL injection, XSS, SSTI, insecure deserialization, weak secrets, debug mode). **Do not deploy these applications to public networks or production environments.**

## Applications

- **`vulnerable-flask/`**: An intentionally vulnerable Flask application with multiple route handlers and SQLite database integration.
- **`vulnerable-django/`**: An intentionally vulnerable Django project with view functions exhibiting OWASP Top 10 flaws.

## Scanning the Demos

Scan the Flask demo with WebVenom (file or directory):
```bash
webvenom scan demos/vulnerable-flask/app.py --html flask_report.html
webvenom scan demos/vulnerable-flask/ --static-only
```

Scan the Django demo with WebVenom (directory, `manage.py`, or `wsgi.py`):
```bash
webvenom scan demos/vulnerable-django/ --html django_report.html
webvenom scan demos/vulnerable-django/manage.py --static-only
```

## How SQL Injection Works in WebVenom

- **Scanner Detection (SAST)**: WebVenom detects SQL injection via static AST taint analysis (tracing request parameters directly into raw query strings). It analyzes the source code structure, so **it never requires a live database connection or pre-existing `.sqlite3` file to detect SQL vulnerabilities**.
- **Live Interactive Demonstrations**: If you run the Flask demo locally (`python demos/vulnerable-flask/app.py`), it initializes its SQLite schema and seed users (`admin`, `alice`, `bob`) on first run so you can demonstrate SQL injection interactively (for example, logging in with `' OR '1'='1' --`).
