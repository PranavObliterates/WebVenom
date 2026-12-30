"""One representation of control execution for all exporters."""

from .checks import CHECKS


def control_evidence(result):
    """Keep case counts independent of findings and selected scanner modes."""
    outcomes = {item.name: item for item in result.control_results}
    rows = []
    for c in CHECKS:
        if c.key not in outcomes:
            continue
        outcome = outcomes[c.key]
        rows.append(
            {
                "name": c.key,
                "rule_id": c.rule_id,
                "cwe": f"CWE-{c.cwe}",
                "asvs": c.reference,
                "state": outcome.state,
                "evaluated": outcome.evaluated,
                "failed_rows": list(outcome.failed),
                "invalid_rows": list(outcome.invalid),
            }
        )
    return rows


def evidence_lines(result):
    rows = control_evidence(result)
    complete = sum(row["state"] != "incomplete" for row in rows)
    yield (
        f"{complete} of {len(rows)} selected control tests had complete evidence "
        f"({len(CHECKS)} available). Results apply only to supplied cases. "
        "ASVS references identify related requirements. No certification is implied."
    )
    for row in rows:
        yield (
            f"{row['rule_id']} | {row['name']} | {row['cwe']} | ASVS {row['asvs'] or 'unmapped'} | "
            f"{row['state']} | evaluated {row['evaluated']} | "
            f"mismatches {len(row['failed_rows'])} | invalid {len(row['invalid_rows'])}"
        )
