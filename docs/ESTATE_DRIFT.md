# Estate Drift Gate

Read-only rescan of receipted baselines per the LAP 73-F Kimi Pro design
(receipt kimi_l73_nextwork.json, response_sha256 97705633, verdict
NEXT_WORK_ESTATE_DRIFT_RESCAN). The gate never mutates estate state.

## Verdict semantics (fail-closed)

- IN_SYNC: every receipted baseline control matches, no scope gap.
- IN_SYNC_WITH_SCOPE_DRIFT: baseline controls match exactly, but the org
  inventory holds repos outside the gate denominator; the gap is
  disclosed, never verified, never silently equated.
- DRIFT: any control regression (secret scanning, push protection,
  waivers, frontier main sha, baseline repo removals).
- UNKNOWN: enumeration errors or missing evidence; never PASS.

## Receipted baselines verified

- Secret scanning enabled on the 100-repo denominator (LAP 71-F).
- Push protection enabled on the 93 non-archived repos (LAP 72-F).
- Exactly 6 owner-signed waivers expiring 2027-03-01 (LAP 72-F).
- frontier-54-runs main at the LAP 72-F merge sha 089d8e49.

## Scope disclosure

The org inventory (type=all) holds 199 repos; the secrets-gate
denominator is 100. The 99 out-of-scope repos carry no measured
controls in this or prior secrets receipts. Extending coverage is an
owner-gated scope expansion. The settling secrets alert measurement is
NOT_DUE and is never regraded here. Valid is not clean.
