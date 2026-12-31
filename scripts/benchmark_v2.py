"""Frozen synthetic observations. Run python -m scripts.benchmark_v2 on a clean checkout."""

from pathlib import Path
import hashlib
import json
import subprocess
import sys
import time

from .benchmark import metrics, observe

ROOT = Path(__file__).resolve().parents[1] / "benchmarks/v2"
PINS = {
    "inputs": "364cbc9f7f1c1d952b58efa1d786568e5f679dda5088db01c6fc090d036b694d",
    "oracle": "18f4ae9b7dfab0c316b01efe6c3e05abca9e1d376b2bfda014c99311e5c89d4c",
}
MODES = ("SAST", "DAST")


def unique_fields(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate key")
    return data


def frozen(name):
    return read_pinned(ROOT, PINS, name)


def read_pinned(root, pins, name):
    data = (root / (name + ".json")).read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != pins[name]:
        raise ValueError("Changed " + name)
    return json.loads(data, object_pairs_hook=unique_fields)


def mode_for(kind):
    return {"http": "DAST", "py": "SAST"}[kind]


def django_observation(headers):
    # Called only inside the isolated DAST worker. Never change user settings.
    import django
    from django.conf import settings
    from django.http import HttpResponse
    from django.urls import clear_url_caches, path
    from django.core.wsgi import get_wsgi_application
    from webvenom import scan_app

    if not settings.configured:
        settings.configure(
            ROOT_URLCONF=__name__,
            SECRET_KEY="fixture",
            ALLOWED_HOSTS=["testserver"],
            MIDDLEWARE=[],
            INSTALLED_APPS=[],
        )
        django.setup()
    visits = []

    def sample(request):
        visits.append(request.path)
        return HttpResponse("fixture", headers=headers)

    global urlpatterns
    urlpatterns = [path("sample", sample)]
    clear_url_caches()
    result = scan_app(get_wsgi_application(), framework="django", dynamic=True)
    if (
        visits != ["/sample"]
        or result.requests_attempted != 1
        or result.routes_tested != 1
        or result.incomplete
        or result.warnings
    ):
        raise RuntimeError("Incomplete Django observation")
    return sorted(
        [f.source, f.rule_id, f.cwe, f.line, f.status]
        for f in result.findings
        if f.endpoint == "/sample"
    )


def worker(mode, read=frozen):
    started = time.perf_counter()
    rows = {}
    for key, (framework, kind, payload) in read("inputs").items():
        if mode != mode_for(kind):
            continue
        try:
            if framework == "Django" and kind == "http":
                rows[key] = django_observation(payload)
            else:
                rows[key] = observe(framework, kind, payload)
        except Exception as exc:
            rows[key] = {"error": repr(exc)}
    rss = None
    if sys.platform == "linux":
        import resource

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(rows=rows, seconds=time.perf_counter() - started, peak_rss_kib=rss)


def repeat(mode, module="scripts.benchmark_v2"):
    try:
        output = subprocess.run(
            [sys.executable, "-m", module, mode],
            check=True,
            capture_output=True,
            timeout=90,
        )
        run = json.loads(output.stdout, object_pairs_hook=unique_fields)
        if type(run) is not dict or type(run.get("rows")) is not dict:
            raise ValueError("Missing rows")
        return run
    except (subprocess.SubprocessError, ValueError) as exc:
        return dict(
            rows={},
            error=repr(exc),
            stderr=(getattr(exc, "stderr", b"") or b"").decode(errors="replace"),
        )


def classify(label, mode, rule, cwe, status, observations):
    if label not in {"positive", "negative", "ambiguous"}:
        raise ValueError("Unknown label")
    if type(observations) is not list:
        return "error"
    hit = False
    for item in observations:
        if (
            type(item) is not list
            or len(item) != 5
            or type(item[3]) is not int
            or item[3] < 0
            or any(type(item[i]) is not str for i in (0, 1, 2, 4))
        ):
            return "error"
        if item[1] == rule:
            if (item[0], item[2], item[4]) != (mode, cwe, status):
                return "error"
            hit = True
    if label == "ambiguous":
        return "ambiguous_hit" if hit else "ambiguous_miss"
    if label == "positive":
        return "tp" if hit else "fn"
    return "fp" if hit else "tn"


def evaluate():
    return evaluate_cohort(frozen("inputs"), frozen("oracle"), PINS, MODES, repeat)


def evaluate_cohort(inputs, oracle, pins, modes, run_worker):
    if not inputs or {mode_for(item[1]) for item in inputs.values()} != set(modes):
        raise ValueError("Missing or unexpected evaluation mode")
    if inputs.keys() != oracle["units"].keys():
        raise ValueError("Unpaired observations")
    report = dict(pins=pins, runs={}, units={}, valid=True, scores={})
    seen = set()
    for mode in modes:
        keys = [k for k, (_, kind, _) in inputs.items() if mode_for(kind) == mode]
        runs = [run_worker(mode), run_worker(mode)]
        report["runs"][mode] = runs
        if any(set(r["rows"]) != set(keys) or "error" in r for r in runs):
            report["valid"] = False
        for key in keys:
            framework, kind, content = inputs[key]
            digest = hashlib.sha256(
                json.dumps([kind, content], sort_keys=True).encode()
            ).hexdigest()
            if digest in seen:
                raise ValueError("Duplicate fixture")
            seen.add(digest)
            target, label = oracle["units"][key]
            rule, cwe, category, status = oracle["rules"][target]
            first, second = (r["rows"].get(key) for r in runs)
            if first != second:
                outcome = "error"
            else:
                outcome = classify(label, mode, rule, cwe, status, first)
            if outcome == "error":
                report["valid"] = False
            report["units"][key] = dict(
                mode=mode,
                framework=framework,
                category=category,
                cwe=cwe,
                rule=rule,
                outcome=outcome,
                digest=digest,
            )
    if not report["valid"]:
        return report
    # Combining modes is descriptive. Neither worker receives the oracle.
    for mode in ((*modes, "pooled") if len(modes) > 1 else modes):
        rows = [r for r in report["units"].values() if mode in (r["mode"], "pooled")]
        scores = report["scores"][mode] = {"total": metrics(r["outcome"] for r in rows)}
        for field in ("framework", "category", "cwe", "rule"):
            scores[field] = {
                v: metrics(r["outcome"] for r in rows if r[field] == v)
                for v in sorted({r[field] for r in rows})
            }
    return report


if __name__ == "__main__":
    if sys.argv[1:] in (["SAST"], ["DAST"]):
        print(json.dumps(worker(sys.argv[1])))
    elif sys.argv[1:]:
        raise SystemExit("Expected SAST, DAST or no arguments")
    else:
        result = evaluate()
        print(json.dumps(result, sort_keys=True))
        sys.exit(0 if result["valid"] else 2)
