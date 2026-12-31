"""Score externally committed, anonymous synthetic observations, entirely offline.

Only data is accepted. This utility does not evaluate input programs, run the
scanner, establish custody or attest to the independence of the authors.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from .benchmark import metrics
from .benchmark_v2 import MODES, unique_fields

ROOT = Path(__file__).resolve().parents[1] / "benchmarks"


def _digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _load(raw, expected, fields):
    if not _digest(expected) or sha256(raw).hexdigest() != expected:
        raise ValueError("File differs from its external commitment")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if type(obj) is not dict or obj.keys() != fields:
        raise ValueError("Unexpected document fields")
    return obj


def score(labels, observations, *, labels_sha256, observations_sha256):
    """Check both independent byte commitments before calculating any ratios."""
    recorded = _load(
        observations, observations_sha256, {"labels_sha256", "revision", "runs"}
    )
    if recorded["labels_sha256"] != labels_sha256 or not _digest(recorded["revision"]):
        raise ValueError("Invalid label commitment or source digest")
    key = _load(labels, labels_sha256, {"salt", "units"})
    units, runs = key["units"], recorded["runs"]
    if not _digest(key["salt"]) or type(units) is not dict or not units:
        raise ValueError("Expected a salted nonempty key")
    if (
        type(runs) is not list
        or len(runs) != 2
        or any(type(run) is not dict or run.keys() != units.keys() for run in runs)
    ):
        raise ValueError("Two observations of every unit are required")
    public = {
        row["digest"]
        for version in ("v1", "v2", "v3", "v4")
        for row in json.loads((ROOT / version / "first.json").read_text("utf-8"))[
            "units"
        ].values()
    }
    if public.intersection(units):
        raise ValueError("Public regression fixture in holdout")
    outcomes = {}
    for uid, spec in units.items():
        if not _digest(uid) or type(spec) is not list or len(spec) != 3:
            raise ValueError("Invalid unit digest or label")
        mode, framework, label = spec
        if (
            mode not in MODES
            or framework not in ("Django", "Flask", "FastAPI")
            or label not in ("positive", "negative", "ambiguous")
        ):
            raise ValueError("Unknown classification")
        a, b = (run[uid] for run in runs)
        if type(a) is not bool or type(b) is not bool or a != b:
            outcome = "error"
        elif label == "ambiguous":
            outcome = "ambiguous_hit" if a else "ambiguous_miss"
        elif label == "positive":
            outcome = "tp" if a else "fn"
        else:
            outcome = "fp" if a else "tn"
        outcomes[uid] = outcome

    valid = "error" not in outcomes.values()
    scores = {}
    if valid:
        for mode in MODES:
            selected = [outcomes[k] for k in units if units[k][0] == mode]
            if selected:
                scores[mode] = metrics(selected)
    return dict(
        valid=valid,
        revision=recorded["revision"],
        labels_sha256=labels_sha256,
        observations_sha256=observations_sha256,
        outcomes=outcomes,
        scores=scores,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labels", type=Path)
    parser.add_argument("observations", type=Path)
    parser.add_argument("--labels-sha256", required=True)
    parser.add_argument("--observations-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        result = score(
            args.labels.read_bytes(),
            args.observations.read_bytes(),
            labels_sha256=args.labels_sha256,
            observations_sha256=args.observations_sha256,
        )
    except (ValueError, OSError, RecursionError):
        parser.error("Check commitments, unit inventory, labels and public overlap")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
