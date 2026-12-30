# Tests & Evaluation

Install development dependencies and run the test suite from the repository root:

```bash
pip install -e ".[dev]"
pytest
```

Run the framework accuracy and safety evaluation scripts:

```bash
python -m scripts.evaluate_flask
python -m scripts.evaluate_django
python -m scripts.evaluate_fastapi
```

---

## Interpretation and limitations

The bundled framework examples are regression checks. The synthetic pilot is documented in [VALIDATION.md](VALIDATION.md). External blind validation remains pending. Freeze the package revision and evaluation criteria before an independent reviewer supplies unseen synthetic fixtures. Record the fixture hashes, reference labels, exclusions and incomplete runs. Keep the results separate by framework. No external accuracy claim follows from CI.

CI checks separate measured line and branch floors on Linux. See [the frozen pilot and coverage record](VALIDATION.md). This measures Python execution, not detection accuracy. The constraints file pins the test runner and coverage tool only.

## Offline comparison

Open review.html locally and select two JSON exports. Use identical project roots, filters and settings. Matching uses rule, source, file, line, endpoint, severity and subtype with duplicate counts preserved. Line shifts or severity changes can appear as removal and addition. Unchanged means the matching fields agree. Verify fixes separately.
