"""One representation of control execution for all exporters."""

from ..models.owasp2025_cwes import CWE_GROUPS
from .checks import CHECKS
from .review import review_plan

_EVENTS_ONLY = "Only reported events were checked. Persisted state was not compared."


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
        if outcome.partial_failures:
            rows[-1]["partial_failure_rows"] = list(outcome.partial_failures)
        if outcome.storage:
            storage = outcome.storage
            rows[-1]["storage_readback"] = {
                "stores": storage.stores,
                "required": storage.required,
                "usable": storage.usable,
                "disagreement_rows": list(storage.disagreed),
                "incomplete_rows": list(storage.incomplete),
            }
    return rows


def control_summary(result):
    """Separate policy execution from scanner capabilities and manual work.

    Within selected 2025 categories, each identifier has one review task.
    Counts of mismatches also include incomplete checks with failed rows.
    """
    outcomes = {item.name: item for item in result.control_results}
    if not outcomes:
        return []
    summary = []
    for number in CWE_GROUPS:
        category = f"A{number:02}"
        tasks = review_plan(category)
        available = [t["control"] for t in tasks if t["control"]]
        selected = [outcomes[name] for name in available if name in outcomes]
        if not selected:
            continue
        summary.append(
            {
                "category": f"{category}:2025",
                "listed": len(tasks),
                "available": len(available),
                "selected": len(selected),
                "matched": sum(r.state == "matched" for r in selected),
                "mismatch": sum(r.state == "mismatch" for r in selected),
                "incomplete": sum(r.state == "incomplete" for r in selected),
                "with_failed_rows": sum(bool(r.failed) for r in selected),
                "scanner_only": sum(
                    not t["control"] and bool(t["scanner_modes"]) for t in tasks
                ),
                "reference_only": sum(t["scope"] == "reference-only" for t in tasks),
                "manual": sum(t["scope"] == "manual" for t in tasks),
                "outside_python": sum(t["scope"] == "outside-python" for t in tasks),
            }
        )
    return summary


def review_lines(rows):
    """Use the same non-scoring review information in HTML and PDF."""
    for row in rows:
        if "related_checks" in row:
            parts = []
            for item in row["related_checks"]:
                state = item["control_state"] if item["control"] else "unavailable"
                parts.append(f"{item['cwe']} (policy {state}, scanner {item['state']})")
            yield f"{row['cwe']} | reference only | related checks: " + ", ".join(parts)
        elif "document_roles" in row:
            roles = ", ".join(row["document_roles"])
            state = row["specialist_review"] or "not requested"
            yield f"{row['cwe']} | independent review: {state} | supporting records: {roles}"


def evidence_lines(result):
    rows = control_evidence(result)
    complete = sum(row["state"] != "incomplete" for row in rows)
    yield (
        f"{complete} of {len(rows)} selected control tests had complete evidence "
        f"({len(CHECKS)} available). Results apply only to supplied cases. "
        "ASVS references identify related requirements. No certification is implied."
    )
    if result.specialist_reviews:
        yield f"Reviewed release SHA-256: {result.release_sha256}"
        yield f"Observation signature: {result.observation_signature}"
        yield ("Signed document manifests required." if result.review_documents_required
               else "Signature review only. Supporting records were not checked separately.")
        for cwe, state in result.specialist_reviews:
            yield f"{cwe} | independent signed review | {state}"
    if "protection-events" in result.scan_modes:
        yield "Protection event history. Each row is one declared attempt, in expected order."
        if "storage-readback" not in result.scan_modes:
            yield _EVENTS_ONLY
    for item in control_summary(result):
        yield (
            f"{item['category']} | {item['listed']} listed | "
            f"{item['selected']} of {item['available']} policy checks selected | "
            f"{item['matched']} matched | {item['incomplete']} incomplete | "
            f"{item['with_failed_rows']} with mismatches including incomplete cases | "
            f"{item['scanner_only']} scanner only | {item['manual']} manual | "
            f"{item['outside_python']} outside Python | {item['reference_only']} reference only"
        )
    for row in rows:
        yield (
            f"{row['rule_id']} | {row['name']} | {row['cwe']} | ASVS {row['asvs'] or 'unmapped'} | "
            f"{row['state']} | evaluated {row['evaluated']} | "
            f"mismatches {len(row['failed_rows'])} | invalid {len(row['invalid_rows'])}"
        )

        if "partial_failure_rows" in row:
            yield f"Failed rows with incomplete inventories: {len(row['partial_failure_rows'])}"
        if "storage_readback" in row:
            storage = row["storage_readback"]
            yield (
                f"Storage readback | {storage['stores']} stores | "
                f"{storage['usable']} of {storage['required']} observations usable | "
                f"{len(storage['disagreement_rows'])} attempts with disagreements | "
                f"{len(storage['incomplete_rows'])} attempts with gaps. Counts may overlap."
            )


def control_overview(result):
    """Summarize row outcomes without treating invalid rows as tested cases."""
    checks = result.control_results
    complete = sum(item.state != "incomplete" for item in checks)
    evaluated = sum(item.evaluated for item in checks)
    failed = sum(len(item.failed) for item in checks)
    status = "incomplete" if result.incomplete else "complete for the supplied cases"
    overview = (
        f"Policy review {status}. Checks with complete evidence: {complete} of {len(checks)}. "
        f"Evaluated rows: {evaluated}. Mismatched rows: {failed}."
    )
    if "protection-events" in result.scan_modes and "storage-readback" not in result.scan_modes:
        overview += " " + _EVENTS_ONLY
    for item in checks:
        if item.storage:
            overview += (
                f" Storage readback used {item.storage.usable} of {item.storage.required} observations."
                f" Attempts with storage disagreements: {len(item.storage.disagreed)}."
            )
    if result.specialist_reviews:
        approved = sum(state == "approved" for _, state in result.specialist_reviews)
        overview += (
            f" Observation signature: {result.observation_signature}."
            f" Independent approvals: {approved} of {len(result.specialist_reviews)}."
            " This run does not execute the scanner or certify the application."
        )
    return overview
