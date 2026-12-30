"""Offline, one predeclared observation per input. Run as python -m scripts.benchmark."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(__file__).resolve().parents[1] / "benchmarks/v1"
PINS = {
    "inputs": "a16379ac65cec70113a6b327d727366b9308c6aba67676fabe72d80c6cf11794",
    "oracle": "b139dbcb1c4fbd33e2e42b967f9f86b574fd64f768cb1970860cec621faf79c6",
}


def frozen(name):
    data = (ROOT / (name + ".json")).read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise ValueError("changed fixture: " + name)
    return json.loads(data)


def observe(framework, kind, data):
    from security_scanner.core.source_scan import scan_source
    from security_scanner import scan_app

    if kind != "http":
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / ("sample." + kind)
            path.write_text(data, encoding="utf8")
            result = scan_source(str(path))
            complete = result.files_scanned == 1
            findings = [f for f in result.findings if f.file == str(path)]
    else:
        visits = []
        if framework == "Flask":
            from flask import Flask

            app = Flask(__name__, static_folder=None)

            @app.get("/sample")
            def sample():
                visits.append(1)
                return "sample", 200, data
        else:
            from fastapi import FastAPI, Response

            app = FastAPI(openapi_url=None)

            @app.get("/sample")
            def sample():
                visits.append(1)
                return Response("sample", headers=data)

        result = scan_app(app, dynamic=True)
        complete = (
            visits == [1] and result.requests_attempted == result.routes_tested == 1
        )
        findings = [f for f in result.findings if f.endpoint == "/sample"]
    if not complete or result.incomplete or result.warnings:
        raise RuntimeError(f"incomplete observation {result.warnings}")
    return sorted([f.source, f.rule_id, f.cwe, f.line, f.status] for f in findings)


def classify(label, expected, findings):
    if label not in ("positive", "negative", "ambiguous"):
        raise ValueError(label)
    if findings is None:
        return "error"
    hit = expected in findings
    if label == "ambiguous":
        return "ambiguous_hit" if hit else "ambiguous_miss"
    return ("tp" if hit else "fn") if label == "positive" else ("fp" if hit else "tn")


def metrics(outcomes):
    counts = Counter(outcomes)
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))

    def ratio(n, d):
        return n / d if d else None

    return dict(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        scored=tp + fp + tn + fn,
        errors=counts["error"],
        ambiguous_hit=counts["ambiguous_hit"],
        ambiguous_miss=counts["ambiguous_miss"],
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
        fpr=ratio(fp, fp + tn),
    )


def worker(mode):
    started = time.perf_counter()
    rows = {}
    for key, fixture in frozen("inputs").items():
        if (fixture[1] == "http") != (mode == "DAST"):
            continue
        try:
            rows[key] = observe(*fixture)
        except Exception as exc:
            rows[key] = {"error": repr(exc)}
    rss = None
    if sys.platform == "linux":
        import resource

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(rows=rows, seconds=time.perf_counter() - started, peak_rss_kib=rss)


def evaluate():
    inputs = frozen("inputs")
    oracle = frozen("oracle")
    if inputs.keys() != oracle["units"].keys():
        raise ValueError("unpaired units")
    seen = set()
    report = {"pins": PINS, "valid": True, "runs": {}, "scores": {}, "units": {}}
    for mode in ("SAST", "DAST"):
        runs = report["runs"][mode] = []
        for _ in range(2):
            try:
                raw = subprocess.check_output(
                    [sys.executable, "-m", "scripts.benchmark", mode], timeout=60
                )
                runs.append(json.loads(raw))
            except (subprocess.SubprocessError, ValueError) as exc:
                runs.append({"rows": {}, "error": repr(exc)})
        if runs[0]["rows"] != runs[1]["rows"]:
            report["valid"] = False
        for key, (framework, kind, data) in inputs.items():
            if (kind == "http") != (mode == "DAST"):
                continue
            digest = hashlib.sha256(
                json.dumps([kind, data], sort_keys=True).encode()
            ).hexdigest()
            if digest in seen:
                raise ValueError("duplicate input")
            seen.add(digest)
            target, line, label = oracle["units"][key]
            rule, cwe, category, status = oracle["rules"][target]
            observed = runs[0]["rows"].get(key)
            if not isinstance(observed, list):
                observed = None
                report["valid"] = False
            outcome = classify(label, [mode, rule, cwe, line, status], observed)
            report["units"][key] = dict(
                mode=mode,
                framework=framework,
                cwe=cwe,
                category=category,
                outcome=outcome,
                digest=digest,
            )
    for mode in ("SAST", "DAST", "pooled"):
        rows = [r for r in report["units"].values() if mode in ("pooled", r["mode"])]
        groups = report["scores"][mode] = {"total": metrics(r["outcome"] for r in rows)}
        for field in ("framework", "category", "cwe"):
            groups[field] = {
                v: metrics(r["outcome"] for r in rows if r[field] == v)
                for v in sorted({r[field] for r in rows})
            }
    return report


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in ("SAST", "DAST"):
        print(json.dumps(worker(sys.argv[1])))
    else:
        result = evaluate()
        print(json.dumps(result, sort_keys=True))
        sys.exit(0 if result["valid"] else 2)
