# Cohort Alert Measurement (LAP 75-F)

Kimi Pro design receipt kimi_l75_nextwork.json (response_sha256
86eb8adb60d08431daecca284277df71a1ef402849c07c274c6a171db9bb657c),
verdict NEXT_WORK_LAP75_COHORT_ALERT_MEASUREMENT, nonce
LAP75-NEXTWORK-20261204-9c41f7 echoed exact.

## Doctrine: read-only, fail-closed, first-ever

This gate measures secret-scanning alerts on the expansion cohort
defined by the LAP 74 gate. It is strictly read-only: GET requests
only, no settings mutation, no alert resolution, no waiver creation.
It is the first-ever alert measurement of this cohort; settings
enablement receipts never imply alert state, security cleanliness,
credential validity, or waiver eligibility. Alert metadata only:
no secret values are stored, printed, or collected.

## Verdict semantics (fail-closed)

- MEASURED_CLEAN: every measurable repo measured pagination-complete
  and zero open alerts, with all exceptions separately evidenced.
- MEASURED_WITH_ALERTS: measurement complete and at least one open
  alert exists; honest counts, never collapsed.
- FAIL: any API error, incomplete pagination, unaccounted repo,
  missing evidence, or count mismatch. No zero-count inference.
- PASS and PARTIAL_COVERAGE are deliberately not used: measurement
  is not compliance.

## Outcome (run lap75f-measure-20261204T172035Z)

Receipt: governance/receipts/cohort-alerts-20261204.json. Verdict
MEASURED_CLEAN: all 100 live cohort repos measured complete with
0 open and 0 resolved alerts; settings readback shows secret
scanning 100/100 enabled and push protection 79/100 enabled
(21 archived repos remain owner-gated read-only).

Denominators follow the live org state at run time, disclosed:
the org grew from 199 to 200 repos since LAP 74 (new repo
lip-core), so the live cohort is 100; and the 3 GHSA advisory
repos that returned HTTP 404 during LAP 74 responded normally at
this run with settings enabled (platform-side change between
2026-12-03 and 2026-12-04), so they are measured like every other
repo and the exception list is empty, evidenced by the run data.
Drift is recorded, never forced into the prior exception schema.

MEASURED_CLEAN means zero open alerts at measurement time. It does
not assert that historical exposure was absent, that secrets are
valid or safe, or that the cohort is secure. Valid is not clean.