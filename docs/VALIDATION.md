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

## Second synthetic benchmark

Run `python -m scripts.benchmark_v2` in the checkout with the development dependencies. Capture stdout and stderr at a fresh path and check the exit status. The [frozen inputs](../benchmarks/v2/inputs.json), [separate expectations](../benchmarks/v2/oracle.json) and [first observations](../benchmarks/v2/first.json) are retained. The first experiment ran in an unpublished working copy based on `7d47814`. The same observations were reproduced after incorporating `148a528`. No scanner rule was tuned to these results. The cases are now public regression evidence. They were authored in this project and have no external blind qualification.

The two inputs were fixed before the first run. SHA-256 is computed over file bytes with CRLF converted to LF.

| File | SHA-256 |
|---|---|
| inputs.json | `364cbc9f7f1c1d952b58efa1d786568e5f679dda5088db01c6fc090d036b694d` |
| oracle.json | `18f4ae9b7dfab0c316b01efe6c3e05abca9e1d376b2bfda014c99311e5c89d4c` |

Each mode uses two new Python workers. Workers load only the inputs. Each input is one opportunity for a predeclared rule in one synthetic source file or one isolated test-client response. A repeated hit earns one result. Unrelated findings remain in the raw observations and receive no score. Unlike v1, lines are retained for audit and the unit is the file or response, so a changed line alone cannot turn a false positive into a true negative. Missing, malformed, inconsistent or failed observations invalidate the run and suppress scores. The worker timeout is 90 seconds. Exit 2 means invalid evidence. A valid run can still have false positives and misses.

The static cases test unescaped input in HTML text construction, including direct assignment, fixed values and escaped text. The target is a source-level candidate. No executable XSS was tested. The dynamic cases exercise a named server header or missing frame protection through Flask, Django and FastAPI test clients. Classification uses the project's finding categories. Each framework contributes two positives, two negatives and one ambiguous case per mode. Unknown transforms and context-dependent partner policies triggered all six ambiguous cases. They are excluded from the 24 scored observations.

| Mode | TP | FP | TN | FN | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SAST | 6 | 2 | 4 | 0 | 75% | 100% | 85.71% | 33.33% |
| DAST | 6 | 0 | 6 | 0 | 100% | 100% | 100% | 0% |
| Descriptive pool | 12 | 2 | 10 | 0 | 85.71% | 100% | 92.31% | 16.67% |

The two static false positives were 07 (Django) and 10 (Flask). Both concatenate escaped text into HTML. The analyzer uses stricter tracking for concatenation than for simple f-string text. Future work on these examples is development work and requires a separate unseen evaluation. Static strata for Django and Flask each recorded 2 TP, 1 FP and 1 TN. FastAPI recorded 2 TP and 2 TN. Dynamic strata each recorded 2 TP and 2 TN. The raw JSON contains the rule, framework, category and CWE breakdowns.

First-run wall times in seconds and peak process RSS in KiB on Linux were 0.189 / 21888 and 0.114 / 21888 for static workers, and 0.934 / 68148 and 1.037 / 68140 for dynamic workers. Timing includes worker imports during observation and excludes interpreter launch. These are small local samples. The pool does not test a combined scanner. No policy check, whole framework, application or broader CWE population inherits these rates.

### Legacy evaluation correction

The earlier audit above describes the historical scripts. Flask and Django now verify nine and six planned in-process GETs respectively. Empty discovery, incomplete requests, unexpected paths, unexpected responses and exceptions invalidate the check. Passive request completion contributes zero cases to detection scores. The development scripts now return separate `sast` and `passive` entries, plus `config` in Django. Scripts consuming the old combined dictionary must select the appropriate section. The framework smoke scores still use development examples. Use the frozen suites for reproducible, scoped comparisons.

## HTML construction benchmark

The release question was whether a stricter check of **where** the interpolated text appears could remove false positives without dropping raw HTML construction candidates. The two old v2 failures are development evidence. They are excluded from this comparison.

Run `python -m scripts.benchmark_v3` from the checkout. Redirect stdout to a fresh JSON file and keep stderr separately. A nonzero exit or `valid: false` invalidates the scores. CI keeps v1, v2 and v3 as separate files in the existing validation artifact. The ordinary suite compares current v3 outcomes with the published first run, one case at a time.

### Provenance and labels

The [54 inputs](../benchmarks/v3/inputs.json) and [expectations](../benchmarks/v3/oracle.json) were frozen separately before the classifier change. No scanner predictions were used for labeling. Each framework contributes 18 synthetic Python files. Generation varied the element, interpolation syntax, direct versus assigned values and case order. The fixed files are the reproducible inputs. All 54 have different parsed syntax trees. They share patterns and should not be treated as independent samples of application code.

One unit is one file and one predeclared potential SAST rule, `WV-XSS-HTML-CONSTRUCTION` (CWE-79, A05:2025). Duplicate hits earn no additional credit. For plain strings, a label is positive if harmless changes in the inserted value can change the sequence of elements or attribute names. The labeling procedure compared these sequences using Python's `HTMLParser` on literal fragments with spaces, quotes, an inert italic element, and ampersands. The [independent label check](../tests/test_benchmark_v3.py) reconstructs these observations with a limited expression interpreter and different strings. It never executes fixture source. A transform whose behavior is unavailable stays ambiguous.

Only the parent reads labels. Each evaluation runs two fresh processes, checks their classifier file hashes, and requires agreement on all raw findings. A failed scan, missing unit, changed input, inconsistent finding metadata or disagreement cannot become a true negative. The framework name describes source syntax. The experiment does not render a response in a browser or establish executable XSS.

| Frozen file | SHA-256 after CRLF normalization |
|---|---|
| inputs.json | `d8d7145bdffe8258584fcb7002e28ea636721f5f67aef008a9db4bc4b4429937` |
| oracle.json | `b307cddf64e04a93f0b8109c40ad9310dd85cd36ac335c9d5c39554760c14421` |

### Paired observations

The classifier files were locked before the first v3 observation. The [starting run](../benchmarks/v3/before.json) used an archive of `0289825edaf09fb3a6828e7ee58a5de990a74abd` with only the updated benchmark scripts and the frozen v3 input files added. The [first candidate run](../benchmarks/v3/first.json) used the same harness and Python 3.12.16 environment. Each record includes classifier digests, raw observations, input digests, and framework, rule, category and context scores.

| Revision | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Starting | 27 | 18 | 3 | 0 | 60% | 100% | 75% | 85.71% |
| Candidate | 27 | 0 | 21 | 0 | 100% | 100% | 100% | 0% |

Six ambiguous cases triggered on both revisions and are excluded from all ratios. Each framework had 9 TP, 6 FP, 1 TN and 0 FN at the start and 9 TP, 0 FP, 7 TN and 0 FN after the change. The reductions were six false positives each for text, single-quoted titles and double-quoted titles. The unquoted group contained six positives and no negatives, so its false-positive rate is undefined.

| CPython on Linux | Worker seconds | Peak process RSS in KiB |
|---|---|---|
| Starting | 0.0821 and 0.0730 | 25,312 and 22,524 |
| Candidate | 0.0560 and 0.0811 | 22,528 and 22,528 |

Timing covers the observation loop after importing the package. RSS is the process high-water mark. Two short runs do not support a speed or memory improvement claim. No detector was tuned to these v3 results. The project authored both the evaluation and implementation, so external blind validation remains open. The published inputs now serve as regression data.

The v1 outcomes reproduced unchanged. On v2, cases 07 and 10 were the only changed outcomes, both FP to TN. The dynamic header observations were unchanged. Keep those regression results separate from v3.

## Response context benchmark

The [v4 inputs](../benchmarks/v4/inputs.json) and [decision key](../benchmarks/v4/oracle.json) were hashed before the first observation of the library at `dd1e006`. The [first report](../benchmarks/v4/first.json) retains the raw results, including every false positive. This is an internally authored synthetic cohort. Its results are now public regression evidence. An independently authored, blind evaluation remains outstanding.

Run `python -m scripts.benchmark_v4 > observations-v4.json` with development dependencies. Keep the file even on failure. Two separate Python processes per mode read only the fixture inputs. The parent checks normalized package source digests, framework versions, row identity, elapsed time and Linux peak RSS. Missing, malformed or inconsistent observations prevent scoring. A failed worker remains in the report. Durations cover the observation loop after package identification. RSS measures the whole worker's peak resident memory. Neither metric is an isolated cost per request.

| Mode | Scored | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Ambiguous hits / cases |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Static HTML construction | 30 | 15 | 6 | 9 | 0 | 71.43% | 100% | 83.33% | 40% | 6 / 6 |
| In-process response headers | 18 | 9 | 0 | 9 | 0 | 100% | 100% | 100% | 0% | 6 / 6 |

| First run, Linux CPython 3.12.16 | Worker seconds | Peak RSS in KiB |
|---|---|---|
| Static | 0.0505 and 0.0874 | 25,840 and 25,840 |
| In-process | 0.8631 and 0.9186 | 64,504 and 64,164 |

The two observations in each mode agreed on all units. The final local replay preserved every outcome. No classifier was changed in this phase. The three frameworks share case designs. Changing the framework or language header creates a separate integration observation without adding an independent security scenario. The 60 units exclude exact fixture duplicates from v1–v3. Do not pool the modes or infer production performance from these samples.

### What the labels mean

Each unit credits one specified rule, source, CWE and status. Ambiguous labels never enter the ratios. The static question concerns the final response media type and HTML text structure. The unchanged rule reports candidate HTML construction earlier in the code. It flagged all six plain-text or JSON examples (06, 07, 26, 27, 46, 47). These are false positives under the response-level question. A construction candidate alone cannot establish unsafe browser rendering. The two unknown transformations per framework remain unscored.

`tests/test_benchmark_v4.py` interprets only the pinned string expressions with an inert Unicode marker and examines real Django, Flask and FastAPI response objects. It checks encoding, JSON round trips, reassignment and local shadowing, without executing fixture source. This isolates response semantics. Middleware, browsers, client-side reinterpretation, templates and deployment overrides are outside the test.

Each bounded dynamic case makes exactly one in-process GET to a synthetic route. The two targets concern an enforceable frame restriction or a versioned product banner. The designated partner policy and unversioned product need owner judgment. The category labels use the current 2025 catalogue, including A06 for CWE-693. The historical v2 oracle uses A02 for that target and is retained as recorded. Neither edition mapping changes what was observed.

### Response media correction

The [original measurement](../benchmarks/v4/first.json) remains unchanged. The [follow-up measurement](../benchmarks/v4/response.json) follows a change motivated by that measurement. Treat the entire cohort as development regression evidence.

| Static outcome on v4 | At e65ca48 | After correction |
|---|---:|---:|
| True positives | 15 | 15 |
| False positives | 6 | 0 |
| True negatives | 9 | 15 |
| False negatives | 0 | 0 |
| Precision | 71.43% | 100% |
| Recall | 100% | 100% |
| Ambiguous hits, excluded | 6 | 6 |

Only units 06, 07, 26, 27, 46 and 47 changed. The in-process results stayed at nine true positives, nine true negatives, no errors and six unscored hits. The follow-up static workers took 0.0852 and 0.0707 seconds, with peak RSS of 24,064 and 24,192 KiB. The in-process workers took 1.0559 and 0.7258 seconds, with peak RSS of 64,424 and 64,492 KiB. These short runs are descriptive.

The change recognizes simple data expressions returned directly through explicitly imported Django, Flask, FastAPI and Starlette plain-text or JSON responses. It checks the precise expression identity and preserves candidates for unresolved imports, conflicting bindings, dynamic media types, header overrides and indirect wrappers. The analysis cannot infer the effects of middleware, custom providers, later client-side rendering or deployment configuration. A response-type decision applies only to this construction rule.

### Candidate emission evidence

Run from a development checkout with the test dependencies installed.

```sh
python -m pytest -q -p scripts.candidate_evidence --candidate-evidence=candidates.json \
  --ignore=tests/test_sast_perf.py --ignore=tests/test_dast_perf.py
python -m scripts.reconcile_catalog > catalogue.json
```

[The contracts](../tests/candidate_contracts.json) link each of the 54 candidate IDs to one designated test, its originating Python module and an exported rule identifier. For legacy findings without a rule ID the exported family name is used. The opt-in pytest observer temporarily wraps finding construction only in named cases and restores the constructor afterwards. It records the number of passing test invocations that constructed each expected triple. It excludes failed and skipped invocations. A missing contract observation fails the gate even if the selected test process would otherwise pass. Use a single pytest process. The published record omits parameter values, code and request data.

This is evidence of execution within an existing synthetic regression test. A candidate may still be filtered before final reporting. One observed path does not establish complete rule coverage, negative-case behavior or real-world accuracy. Use the separate report tests and labelled benchmarks for those distinct questions.

### External holdout protocol

An independent custodian prepares new authorized synthetic inputs and declares the unit, expected rule, source, status, scoring criteria and exact revision before the trial. Keep this protocol record separate from the two private files below. The scorer consumes anonymous decisions only. No source, server URL or application data is required.

1. Derive a lowercase unit digest from the UTF-8 bytes of Python `json.dumps([kind, content], sort_keys=True)`, using SHA-256, as in v1–v4. Use `py` or `http` as the kind. Use one target per distinct input. The custodian records the expected decisions in a UTF-8 JSON object with exactly `salt` and `units`. The salt is a fresh random 32-byte value in lowercase hex. The units map each digest to `[mode, framework, label]`. Modes are `SAST` or `DAST`. Frameworks are `Django`, `Flask` or `FastAPI`. Labels are `positive`, `negative` or `ambiguous`.
2. The custodian retains the key and publishes the SHA-256 of its exact file bytes in a separately controlled, dated record. A second operator receives the inputs and scoring criteria without the salt or labels. Record the package source SHA-256 using `scripts.benchmark_v4.identity()["source_sha256"]`.
3. The operator collects two independent observations. Preserve raw records and any errors separately. The observations file has exactly `labels_sha256`, `revision` (the package source SHA-256) and `runs`. Each of the two objects in the runs array maps every unit digest to a Boolean hit or miss. Use JSON null for an unsuccessful observation. Commit the observations file digest to independent custody before revealing the labels.
4. Compare both file digests and the revision with those custody records. Run the scorer with the original commitments. Preserve failed measurements and do not reuse a revealed cohort as unseen data.

```sh
python -m scripts.score_holdout labels.json observations.json \
  --labels-sha256 "$LABELS_SHA256" --observations-sha256 "$OBSERVATIONS_SHA256"
```

The scorer rejects duplicate keys, unmatched inventories, mismatched commitments and known public fixture digests. Missing, malformed or inconsistent observations cannot receive a passing score. Results separate the two modes and exclude ambiguous cases from ratios. File checks alone cannot prove the chronology, author independence, original fixture identity, sample diversity or truth of the recorded decisions. No external score has been established.
