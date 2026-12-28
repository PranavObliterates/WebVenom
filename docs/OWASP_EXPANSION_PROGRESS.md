# Sequential OWASP expansion

Order: A01 → A10. Do not advance until all entries in the current category have a tested bounded detector or a specific documented manual/unsupported disposition. Manual checks never count as automated detection.

## A01 — active, not complete
Baseline d7001dbf0bd52de4d27048edaa36f868d198e383: 7 of 40 listed CWEs have candidate checks. This batch adds CWE-219, 377, 548, 732 with explicit static patterns, positive/negative/shadowing and JSON integration controls. Expected registry count 11/40, subject to CI. No claim of exhaustive detection or deployment exposure. Review CI at the exact code revision before crediting this batch. Next: resolve remaining A01 entries; prioritize object-level authorization, resource ownership, symlink/temporary directory and explicit exposure controls. Keep all unsupported entries visible.

No new branches or PRs. Only fast-forward main. No autonomous subagent execution is claimed.
