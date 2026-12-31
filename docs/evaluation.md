# Tests & Evaluation

Install development dependencies and run the test suite from the repository root:

```bash
pip install -e ".[dev]"
pytest
```

Run `python -m scripts.benchmark_v3` for the [54-case static HTML comparison](VALIDATION.md#html-construction-benchmark). CI preserves raw observations from all three cohorts in the existing validation artifact. Each worker scans only the pinned inputs, and the parent scores the results. No framework app or browser executes the v3 source samples.

Run `python -m scripts.benchmark_v2` for [30 synthetic cases and scoped metrics](VALIDATION.md#second-synthetic-benchmark). The earlier `python -m scripts.benchmark` pilot is preserved separately.

Run the framework development checks. Flask and Django return request receipts separately from their static smoke metrics:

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

Open [review.html](review.html) locally and select complete JSON exports from the same project, edition, modes, root, filters and policy scope. The comparison checks selected control identities, evaluated counts, readback totals and signature and document requirements. A scope mismatch stops the comparison. Equal counts cannot prove equal test inputs. Compare your private inventory separately.

JSON findings expose a versioned `fingerprint`. SARIF stores the same value under `partialFingerprints["webvenom/v1"]`. HTML and PDF print it. The identifier uses the first 128 bits of SHA-256 over the redacted rule, source, CWE, subtype, slash-normalized file, line and endpoint without query or fragment. It omits grades, explanations, code, advice and timestamps. It is a project-local correlation hint. A moved line or different checkout root can change it. Different requests at one location may share a key. Continue treating reports as private.

The dashboard preserves duplicate counts, matches exact grades first and labels a change in severity, confidence or status as **Changed**. It also checks location fields and uses structural matching when comparing older reports without fingerprints. **Unchanged** refers to those fields alone. **No longer reported** requires separate verification before closing a remediation task.
