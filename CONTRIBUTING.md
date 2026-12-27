# Contributing to WebVenom

Contributions to WebVenom's static analyzers, DAST checks, CLI, reporting, and tests are welcome.

## Development Setup

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/PranavObliterates/WebVenom.git
   cd WebVenom
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux/macOS:
   source .venv/bin/activate
   ```

3. Install WebVenom in editable mode with development, framework, and lint dependencies:
   ```bash
   pip install -e ".[dev]"
   ```

4. (Optional) Install browser support for JavaScript-rendered crawler testing:
   ```bash
   pip install -e ".[browser]"
   playwright install chromium
   ```

## Running Checks

Run the full test suite and linter:
```bash
ruff check .
pytest
```

Run specific test modules:
```bash
pytest tests/test_new_owasp.py
pytest tests/test_cli.py
pytest tests/test_scanner.py
```

Run framework evaluation scripts:
```bash
python -m scripts.evaluate_flask
python -m scripts.evaluate_django
python -m scripts.evaluate_fastapi
```

## Adding a New Analyzer

WebVenom organizes SAST analyzers in `security_scanner/analyzers/` by OWASP Top 10 category (e.g., `a01_path_traversal.py`, `a03_sql_injection.py`):

1. **Reuse Shared AST Facts**: Add a sink bitmask constant (`_SINK_*`) and detection hook in `security_scanner/analyzers/base.py` so routes are parsed only once per scan.
2. **Implement `analyze_parsed` & `BaseAnalyzer` Subclass**: Trace user-controllable sources (`request.args`, `request.form`, `request.GET`, FastAPI route parameters, etc.) to dangerous sinks using the shared taint helpers in `base.py`.
3. **Handle Sanitizers**: Account for safe conversions and escaping functions (e.g., `int()`, `escape()`, `secure_filename()`, `url_for()`, `shlex.quote()`) to avoid false positives.
4. **Register the Analyzer**: Wire `analyze_parsed` into `analyze_route()` and export the analyzer class in `security_scanner/analyzers/__init__.py`.
5. **Add Tests**: Add both vulnerable and safe test cases under `tests/` verifying detection and zero false positives on sanitized code.

## Submitting Pull Requests

- Keep pull requests focused on a single bug fix, analyzer rule, or feature.
- Ensure `ruff check .`, `pytest`, and any affected evaluation scripts pass before opening a PR.
- Document the vulnerability pattern, CWE/OWASP mapping, and remediation guidance when adding or changing rules.
