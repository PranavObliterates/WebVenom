# Independent scoring and coverage record

Scanner base abf7fbbafbad765eb986324798e69682a64ac303 (shared CLI policy),
[CI 52584794841](https://github.com/PranavObliterates/WebVenom/actions/runs/52584794841)
passed all six jobs. Python 3.12 logged 458 passed and four optional skips.
Successor status must be checked independently by SHA. OWASP progress remains separate.

## Audit

Treat scripts/evaluate_{flask,django,fastapi}.py as development smoke tests.
The label selects an analyzer and any output can earn credit. Flask counts an
exception as TN on both passive negatives. Django counts passive silence on
groups as TN and exceptions as FP. FastAPI skips unknown types and pools SAST
with configuration. tests/test_evaluation.py checks thresholds and output
shape without independently verifying counts. None of those combined scores
establishes detection accuracy. Keep historical outputs separate.

## Reproduce

Use Linux CPython 3.12.16, install the checkout with
`python -m pip install -e ".[dev]" -c benchmarks/v1/constraints.txt`.
The constraints capture the local environment, not a universal lock.
Run `python -m pytest -q` then the validation commands in .github/workflows/ci.yml.
Run `python -m scripts.benchmark > observations.json` in a fresh output directory
via a unique redirection path for each attempt. Retain failed JSON and stderr.
Check valid and exit status before interpreting scores. CI retains reports per attempt.
Coverage.py 7.10.7 tracks both production packages, including unimported files,
in the pytest process. Child CLI processes and optional browsers are outside
this gate. The ordinary matrix still runs both performance modules.

| Local run | Passed | Skipped | Lines | Branches |
|---|---:|---:|---:|---:|
| Base ordinary isolated |458|4| | |
| Base without performance modules, twice |438|4|4655/5616|2116/2872|
| Candidate ordinary isolated |465|4| | |
| Candidate without performance modules |445|4|4658/5616|2117/2872|

The two equal passing base ratios are separate exact floors. A line cannot
compensate for a lost branch. No rounded aggregate threshold. Review any
rebaseline with raw counts. Full tracing measured 4695/5616 and 2158/2872
twice but failed HTML timing on run one (457 passed), then HTML, JSON/SARIF
and warm SAST timings (455 passed), four skips each. An overlapping untraced
run failed HTML at 0.570s versus 0.5s (457 passed, four skips). An early manual
gate invocation before JSON creation failed closed. Timing causation is unproven.
New controls exercise partial discovery failure and file size refusal.
Remaining gaps include source fallback resolution and dependency warning paths.

## Frozen pilot v1

Original synthetic fixtures authored after source inspection, separate from
development examples. Inputs and oracle pinned by LF-normalized SHA-256 in
scripts/benchmark.py before scoring. Same author, no external blind review.
Workers only load inputs. No detector tuning. Treat v1 as public regression
data from now on. New independent claims require a separately frozen cohort.

One unit per unique payload and kind, one named target. Static snippets
measure unescaped HTML construction or explicit template escape bypass.
Framework labels describe syntax only. No execution or browser interpretation.
Passive Flask and FastAPI test clients observe frame protection or a product
banner on one GET. Only banner presence is confirmed. Other signals are
potential. No live targets. Require exact mode, rule, CWE, location and status.
Duplicate matches count once. Unrelated findings remain visible in raw rows
and are outside these target-specific denominators. Ambiguous transform (07)
and partner policy (16) both triggered, neither scored. Errors invalidate
the run. Ratios use TP/(TP+FP), TP/(TP+FN), 2TP/(2TP+FP+FN) and FP/(FP+TN).
Undefined ratios are null. Category groups use project 2025 classifications.

| Mode | TP | FP | TN | FN | Precision / recall / F1 / FPR |
|---|---:|---:|---:|---:|---|
| SAST |4|0|4|0|1 / 1 / 1 / 0|
| DAST |2|0|4|0|1 / 1 / 1 / 0|
| Pooled disjoint observations |6|0|8|0|1 / 1 / 1 / 0|

The pool is descriptive only. No combined detection benefit was tested.
Two invocations with two fresh workers per mode reproduced identical rows.
First invocation worker wall seconds and Linux process peak RSS KiB including
imports, excluding interpreter launch, were SAST 0.225/21248 and 0.235/21240,
DAST 1.108/57536 and 0.898/50476. See first.json for all strata and observations.
No extrapolation to other applications, workloads or production accuracy.

Next priority is to make legacy passive evaluation fail closed on missing
requests and exceptions. Validate with injected failures and exact request
receipts before retiring pooled safety scores. Preserve the old results.

## Main consolidation

Integrated the review, packaging, documentation and browser tests from
PR 2 (ccdb5e6279987c09690df5443b1eb3d23d598fc1). Its CI 52612183247
failed report timing assertions under tracing on 3.10 and 3.12. Retain
all timing assertions untraced, use the measured validation job above,
and run every platform job even if another fails. Omit automatic dependency
PR creation to keep development on main. Local integration 465 passed,
five optional browser skips, Node 3/3. Both OWASP editions and all existing
scanner tests remain in the ordinary matrix. No additional CWE credit.
