"""Offline dashboard smoke test using synthetic JSON."""
import json
from pathlib import Path

import pytest


def test_review_browser():
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as runtime:
        if not Path(runtime.chromium.executable_path).exists():
            pytest.skip("Chromium unavailable")
        browser = runtime.chromium.launch()
        page = browser.new_page(viewport={"width": 375, "height": 800})
        page.goto(Path("docs/review.html").resolve().as_uri())
        for field, count in [("before", 0), ("after", 1)]:
            report = dict(
                app_name="demo", scan_modes=["static"], owasp_edition=2025,
                incomplete=False, summary=dict(total_issues=count),
                findings=[dict(rule_id="test", severity="LOW", fix="<img src=x>")] * count,
            )
            page.set_input_files("#" + field, {
                "name": "demo.json", "mimeType": "application/json",
                "buffer": json.dumps(report).encode(),
            })
        page.click("button")
        assert "<img src=x>" in page.inner_text("article")
        assert page.locator("img").count() == 0
        page.select_option("select", "Unchanged")
        assert page.locator("article").count() == 0
        browser.close()
