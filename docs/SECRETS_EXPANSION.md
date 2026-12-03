# Secrets Coverage Expansion (LAP 74-F)

Kimi Pro design receipt kimi_l74_nextwork.json (response_sha256
b40b94bfcc56db743a516c83cfc7e052b155259e5a36efcc17ee84c61cb3dff6),
verdict NEXT_WORK_LAP74_SECRETS_EXPANSION, nonce
LAP74-NEXTWORK-20261203-a7d42e echoed exact.

## Provenance: delegated owner sign-off

The owner directive verbatim delegates sign-off for this bounded
expansion. The owner is approver of record under explicit delegation;
Kimi Pro is designer; the executor is solely instrument and recorder.
Sign-off is labeled delegated owner sign-off: never an independent owner
signature, never ownership transfer, never executor self-approval.
The authorization is LAP74-specific and creates no blanket precedent
for future scope expansions, waiver approvals, or other owner-gated
actions.

## What was measured and changed

- Original 100-repo cohort re-measured FIRST (receipt
  governance/receipts/secrets-estate-20261203.json): identical 6
  resolved alerts as v2, 0 open, delta NONE, verdict
  PASS_WITH_WAIVERS (97 PASS, 3 PASS_WITH_WAIVERS). Baseline
  uncontaminated by expansion.
- Expansion cohort: org repos (type=all) outside the baseline 100.
  Secret scanning and push protection enabled then verified via the
  GitHub API on every non-archived cohort repo. Archived repos are
  excluded from the enablement denominator with explicit evidence
  (platform read-only refusals recorded, never bypassed, never
  counted as success).
- The cohort previously had NO measured controls; that is disclosed,
  never rewritten. Valid is not clean.

## Verdict semantics (fail-closed)

- COVERAGE_EXPANDED: every non-archived cohort repo enabled and
  verified.
- PARTIAL_COVERAGE: some refused or failed; honest reasons recorded.
- FAIL: any not-verified or API error; never a silent skip.
## Outcome (measured, run lap74f-expansion4-20261203T023012Z)

Receipt: governance/receipts/secrets-expansion-20261203.json. Verdict
PARTIAL_COVERAGE, honestly: of the 99-repo cohort, 21 archived repos
are excluded read-only (all 21 GET-verified), 78 were targeted, 75
were enabled and verified (secret scanning and push protection both
confirmed enabled via GET after PATCH), and 3 refused: the GHSA
security-advisory repos a11oy-ghsa-hch6-g4gg-wvv2,
killinchu-ghsa-x4vh-8v6w-fg2m, and szl-skills-ghsa-7gvv-whrr-6q3x
return HTTP 404 from the REST API and are platform-ineligible.
Refusals are recorded with evidence, never bypassed, never counted as
success. Alert counts for the cohort are not asserted by this gate;
cohort alert measurement is future owed work.

Instrument defect disclosed: two earlier expansion attempts used the
flat security_and_analysis payload form that GitHub now rejects with
HTTP 422 Invalid security_and_analysis payload on every repository.
The corrected nested status-object PATCH succeeded. The failed
attempts mutated nothing (the 422 and 404 responses are clean
refusals) and their outputs are retained as defect evidence.
Banked doctrine update: PATCH /repos security_and_analysis requires
nested status objects as of 2026-12-03; flat string or boolean
values are refused.

