"""Compare independent line and branch ratios without rounding."""

import json
from pathlib import Path
import sys


def check(totals):
    for key, denominator, hits, size in (
        ("covered_lines", "num_statements", 4655, 5616),
        ("covered_branches", "num_branches", 2116, 2872),
    ):
        actual, total = totals[key], totals[denominator]
        print(f"{key} {actual}/{total}, baseline {hits}/{size}")
        if not 0 <= actual <= total or total == 0 or actual * size < hits * total:
            raise ValueError(f"coverage regression or invalid counts: {key}")


if __name__ == "__main__":
    check(json.loads(Path(sys.argv[1]).read_text(encoding="utf8"))["totals"])
