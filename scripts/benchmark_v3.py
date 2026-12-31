"""Prospective HTML construction cohort. Only the parent reads expectations."""

import hashlib
import json
from pathlib import Path
import sys

from .benchmark import metrics
from .benchmark_v2 import evaluate_cohort, read_pinned, repeat, worker

PROJECT = Path(__file__).resolve().parents[1]
ROOT = PROJECT / "benchmarks/v3"
PINS = {
    "inputs": "d8d7145bdffe8258584fcb7002e28ea636721f5f67aef008a9db4bc4b4429937",
    "oracle": "b307cddf64e04a93f0b8109c40ad9310dd85cd36ac335c9d5c39554760c14421",
}


def frozen(name):
    return read_pinned(ROOT, PINS, name)


def source_hashes():
    """Identify the exact classifier in each worker, including its shared tracker."""
    hashes = {}
    for name in ("a03_cross_site_scripting.py", "base.py", "html_context.py"):
        path = PROJECT / "security_scanner/analyzers" / name
        if path.exists():
            hashes[name] = hashlib.sha256(
                path.read_bytes().replace(b"\r\n", b"\n")
            ).hexdigest()
    return hashes


def observe_static():
    # Refuse an installed package imported in place of this checkout.
    import security_scanner

    if Path(security_scanner.__file__).resolve().parent != PROJECT / "security_scanner":
        raise RuntimeError("Unexpected source location")
    before = source_hashes()
    result = worker("SAST", frozen)
    result["classifier"] = source_hashes()
    if before != result["classifier"]:
        result["error"] = "Source changed during observation"
    return result


def evaluate():
    inputs, oracle = frozen("inputs"), frozen("oracle")
    if oracle["contexts"].keys() != inputs.keys():
        raise ValueError("Missing context")
    expected = source_hashes()

    def checked_run(mode):
        run = repeat(mode, "scripts.benchmark_v3")
        if run.get("classifier") != expected:
            run.setdefault("error", "Classifier identity mismatch")
        return run

    report = evaluate_cohort(inputs, oracle, PINS, ("SAST",), checked_run)
    for key, row in report["units"].items():
        row["context"] = oracle["contexts"][key]
    if report["valid"]:
        rows = report["units"].values()
        report["scores"]["SAST"]["context"] = {
            ctx: metrics(row["outcome"] for row in rows if row["context"] == ctx)
            for ctx in sorted(set(oracle["contexts"].values()))
        }
    return report


if __name__ == "__main__":
    if sys.argv[1:] == ["SAST"]:
        print(json.dumps(observe_static()))
    elif sys.argv[1:]:
        raise SystemExit("Expected SAST or no arguments")
    else:
        result = evaluate()
        print(json.dumps(result, sort_keys=True))
        sys.exit(0 if result["valid"] else 2)
