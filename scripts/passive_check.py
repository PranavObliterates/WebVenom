"""Check the local fixture request contract separately from detection metrics."""

from collections import Counter

from security_scanner.dynamic.payload_tester import _run_client_checks


def verify_baselines(client, routes, expected):
    """Require one successful plain GET for each independently declared path."""
    planned = Counter(expected)
    eligible = Counter(r.path for r in routes if not r.methods or "GET" in r.methods)
    if not planned or planned != eligible or any(n != 1 for n in planned.values()):
        raise RuntimeError("Passive fixture route inventory differs from the test plan")
    sent, completed = Counter(), Counter()

    class Recorder:
        def get(self, path, *args, **kwargs):
            sent[path] += 1
            if args or kwargs or path not in planned or sent[path] != 1:
                # The legacy runner catches exceptions. Preserve a failed receipt
                # even if a subsequent request succeeds.
                raise RuntimeError("Unexpected baseline request")
            response = client.get(path)
            if response.status_code == 200:
                completed[path] += 1
            return response

    findings = _run_client_checks(Recorder(), routes, active=False)
    if sent != planned or completed != planned or findings:
        raise RuntimeError(
            f"Incomplete or unexpected passive check. Planned {len(planned)}, "
            f"attempted {sum(sent.values())}, completed {sum(completed.values())}, "
            f"unexpected findings {len(findings)}"
        )
    return sorted(completed)
