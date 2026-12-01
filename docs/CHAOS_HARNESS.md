# Chaos harness (local synthetic fault injection)

Landed by the OUROBOROS frontier lane (LAP 69-F), executing Kimi Pro
ranking item #3 (chaos engineering) re-scoped off the sibling-held
szl-forge onto this lane after a measured survey showed szl-forge
sibling-occupied (sibling PR #837, pending workflow); zero-stomp doctrine
overrode the advisory's suggested location. The advisory chain is
disclosed in the module docstring and the lap receipts.

## What this is

`chaos/chaos_harness.py` injects synthetic IN-PROCESS faults against
this repository's own landed stdlib-only modules
(`evals/versioned_suite`, `sre/error_budget`,
`portability/reference`) and computes a measured report:

- **corrupt-artifact-campaign**: deterministic raw-byte mutations (bit
  flips, truncation, head substitution, invalid UTF-8) against the
  raw-byte integrity contract (artifact-integrity claims) and the strict
  load contract, plus semantic tamper trials (flipped digest, reordered
  manifest links, out-of-set witness verdicts, duplicate JSON keys,
  supplied-verdict forgery). Every trial must be refused fail-closed with
  an exact-category ValueError-family refusal; acceptance or an uncaught
  crash is a recorded finding.
- **byte-reencoding-equivalence**: semantically identical re-encodings
  (CRLF, indentation, key order) must verify unchanged, because the suite
  digest binds canonical content, not raw bytes.
- **network-partition-guard**: socket construction is blocked; the
  positive control must prove the guard fires, and the full landed module
  surface must exercise with zero socket hits (the no-network claim,
  proven structurally under partition).
- **disk-full-write-path**: injected ENOSPC on write paths; report
  writing fails closed with no partial artifact; positive control writes
  cleanly; the landed modules have no write paths of their own.
- **resource-exhaustion**: deeply nested JSON input must be refused
  bounded (`resource-exhausted-refused`), never an uncaught
  RecursionError crash.

## Honest scope

- Synthetic in-process faults only. No real infrastructure, no Salad, no
  network, no shared state, no sibling repository touched. szl-forge
  stayed HELD and untouched for this lap.
- Verdicts are computed from measured outcomes and can never be
  supplied; the report validator refuses unknown fields, non-computed
  verdict flags, and any performance claim.
- Chaos verdicts are advisory evidence and gate nothing.
- The measured receipt of the first full run lives at
  `chaos/receipts/chaos-20261201.json`.

## Files

- `chaos/chaos_harness.py`: the harness (stdlib-only).
- `chaos/receipts/chaos-20261201.json`: measured chaos report.
- `tests/test_chaos_harness.py`: contract tests; every rule
  negative-tested; a crashed trial is recorded FAIL, never manufactured
  green.
