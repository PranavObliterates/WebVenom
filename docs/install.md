# Installation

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

For Gemini support install `python -m pip install ".[ai]"` from the checkout. Development installs include the SDK.
