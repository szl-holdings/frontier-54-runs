# T2 Coverage Gate

Estate-wide SECURITY.md/CODEOWNERS coverage measurement for szl-holdings,
computed fail-closed. Built in OUROBOROS LAP 70-F (Kimi advisory rank q1#2:
automate CI parity checks for governance files).

## Verdict semantics

Every org repo is classified exactly once:

| Category | Meaning | Gate effect |
| --- | --- | --- |
| covered | has both SECURITY.md and CODEOWNERS | pass |
| archived-frozen | archived (read-only), cannot receive files | pass (owner-gated unarchive) |
| sibling-covered | missing files but an open sibling PR adds them | pass, disclosed, never stomped |
| blocked-gap | writable, missing files, open PRs do NOT add them | FAIL |
| uncovered-writable | writable, missing files, no open PRs | FAIL |

verdict = FAIL iff any blocked-gap or uncovered-writable repo exists.
No manufactured green: gaps pending sibling merges are disclosed by
category, never counted as covered, and a blocked gap fails the gate
even though the solo seat cannot fix it without stomping a sibling lane.

## Measured receipt (2026-12-01)

governance/receipts/t2-coverage-20261201.json, sha256
52c37fe216255cd79840a5447ac234dfa79f077b5e398c0e1869ce6013615cf0.

Verdict: FAIL (honest).
Counts: covered 83, sibling-covered 9, archived-frozen 7,
blocked-gap 1 (szl-verified-frontier, writable, missing both files, its
two open PRs are a rung C handover and a pass@k harness, neither adds
the T2 files), uncovered-writable 0.

The FAIL is the gate working: the estate is 99/100 accounted and the one
remaining writable gap is disclosed with its blocker instead of papered
over. It clears when the sibling lane or the owner lands T2 files on
szl-verified-frontier.

## Template parity

The receipt pins the sha256 of the landed frontier-54-runs pattern files
(SECURITY.md 723e21aa..., CODEOWNERS 5e0886cb...). CI tests recompute the
digests of the files at the repo root and refuse any drift between the
receipt and the landed pattern.

## Re-measuring

Live sweeps run from an owner-authed seat (gh with org visibility):
repo list, contents API per file, isArchived, open PR list, then
python -m governance.t2_coverage --receipt <new receipt>. CI validates
the committed receipt (schema, recomputed verdict and counts, template
parity); it does not manufacture a live measurement. Receipts record the
scope they were taken with (private repos are only visible to an
org-scoped seat).
