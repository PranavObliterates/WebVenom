"""Exercise the installed library with temporary files. Run with python -I."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from webvenom import (
    control_catalog,
    review_plan,
    verify_category,
    verify_controls,
    verify_protection_events,
)


def verify_local_files(root):
    original = root / "original"
    original.write_bytes(b"fixture")
    other = root / "other"
    other.write_bytes(b"alternate")
    label = "fixture-process"
    if os.name == "nt":

        def sample(target):
            alias = root / (target.name + "-link")
            os.link(target, alias)
            assert alias.samefile(target)
            expected = original.stat()
            observed = alias.stat()
            assert observed.st_ino and observed.st_nlink >= 2
            # Test only the fixture process. No claim of enumerating Windows ACLs.
            observed_readers = [label] if alias.read_bytes() else []
            return dict(
                volume_id=str(expected.st_dev),
                file_id=str(expected.st_ino),
                opened_volume=str(observed.st_dev),
                opened_id=str(observed.st_ino),
                link_count=observed.st_nlink,
                allowed_readers=[label],
                effective_readers=observed_readers,
            )

        name = "windows_alias"
    else:

        def ident(st):
            return f"{st.st_dev}:{st.st_ino}"

        def sample(target):
            alias = root / (target.name + "-link")
            alias.symlink_to(target)
            with alias.open("rb") as stream:
                return dict(
                    allowed_target_ids=[ident(original.stat())],
                    opened_id=ident(os.fstat(stream.fileno())),
                    followed_link=alias.is_symlink(),
                )

        name = "posix_link"
    result = verify_controls("local", {name: [sample(original), sample(other)]})
    assert not result.incomplete and result.control_results[0].failed == (2,)
    print(f"{name} matched the approved file and rejected a different file")


if __name__ == "__main__":
    assert control_catalog() and len(review_plan()) == 249
    assert verify_controls("example", {}, required=["mfa"]).incomplete
    events = [
        dict(attempt=attempt, sequence=i, event=event)
        for attempt, end in [("safe", "aborted"), ("unsafe", "committed")]
        for i, event in enumerate(["started", "timeout", end])
    ]
    decision = verify_protection_events(
        "installed", expected=["safe", "unsafe", "missing"], events=events
    )
    (outcome,) = decision.control_results
    assert decision.incomplete and outcome.failed == (2,) and outcome.invalid == (3,)
    assert len(decision.findings) == 1 and decision.findings[0].rule_id == "WV-CTRL-325"
    for n in range(1, 11):
        code = f"A{n:02}"
        required = {r["control"] for r in review_plan(code) if r["control"]}
        result = verify_category("installed", code, {})
        assert required and result.incomplete and not result.findings
        assert {
            r.name for r in result.control_results if r.state == "incomplete"
        } == required
    with TemporaryDirectory() as tmp:
        verify_local_files(Path(tmp))
