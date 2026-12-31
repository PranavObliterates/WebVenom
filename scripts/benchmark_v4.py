"""Offline response-context evaluation. Workers read only the inputs."""

import hashlib
from importlib.metadata import version
import json
import math
from pathlib import Path
import platform
import sys

from .benchmark_v2 import MODES, evaluate_cohort, read_pinned, repeat, worker

PROJECT = Path(__file__).resolve().parents[1]
ROOT = PROJECT / "benchmarks/v4"
PINS = {
    "inputs": "50b4a30a2ea34972e05645f3f9eb0bdd61c13a1e838ac709a0af49376b9464f2",
    "oracle": "a7a0f1212e21c777c4b58f96dbd07c395e024ee03dd6a11026874c2330527c01",
}


def frozen(name):
    return read_pinned(ROOT, PINS, name)


def identity():
    """Bind repetitions to the same checkout and framework versions."""
    import security_scanner
    import webvenom

    sources = {}
    for package in (security_scanner, webvenom):
        root = PROJECT / package.__name__
        if Path(package.__file__).resolve().parent != root:
            raise RuntimeError("Unexpected source location")
        for path in root.rglob("*.py"):
            data = path.read_bytes().replace(b"\r\n", b"\n")
            sources[path.relative_to(PROJECT).as_posix()] = hashlib.sha256(
                data
            ).hexdigest()
    return {
        "source_sha256": hashlib.sha256(
            json.dumps(sources, sort_keys=True).encode()
        ).hexdigest(),
        "python": platform.python_version(),
        "platform": sys.platform,
        "versions": {
            name: version(name) for name in ("django", "flask", "fastapi", "starlette")
        },
    }


def measure(mode):
    before = identity()
    run = worker(mode, frozen)
    run["identity"] = identity()
    if run["identity"] != before:
        run["error"] = "Source or runtime changed during observation"
    return run


def validate_run(run, expected):
    seconds = run.get("seconds")
    rss = run.get("peak_rss_kib")
    if run.get("identity") != expected:
        run.setdefault("error", "Worker identity mismatch")
    elif type(seconds) not in (float, int) or not 0 < seconds < math.inf:
        run.setdefault("error", "Invalid elapsed time")
    elif (expected["platform"] == "linux" or rss is not None) and (
        type(rss) is not int or rss <= 0
    ):
        run.setdefault("error", "Invalid peak RSS")
    return run


def evaluate():
    inputs, oracle = frozen("inputs"), frozen("oracle")
    if oracle["contexts"].keys() != inputs.keys():
        raise ValueError("Missing response context")
    expected = identity()

    def checked_run(mode):
        return validate_run(repeat(mode, "scripts.benchmark_v4"), expected)

    report = evaluate_cohort(inputs, oracle, PINS, MODES, checked_run)
    report["scores"].pop("pooled", None)
    for key, row in report["units"].items():
        row["context"] = oracle["contexts"][key]
    return report


if __name__ == "__main__":
    if sys.argv[1:] in (["SAST"], ["DAST"]):
        print(json.dumps(measure(sys.argv[1])))
    elif sys.argv[1:]:
        raise SystemExit("Expected SAST, DAST or no arguments")
    else:
        result = evaluate()
        print(json.dumps(result, sort_keys=True))
        sys.exit(0 if result["valid"] else 2)
