# Versioned Eval Suites (witness artifact parity and contract validation)

Landed by the OUROBOROS frontier lane (LAP 68-F) per the Kimi Pro advisory
ranking receipt (rank #2: versioned eval discipline), design ruling
LAP68F-DESIGN-20261201T1240Z, verdict REVISE with 16 required invariants,
all adopted.

## What this is

`evals/versioned_suite.py` governs eval suites as immutable,
content-addressed artifacts that must accompany any model claim:

- A **suite spec** (`szl.frontier-54-runs.eval-suite/v1`) is a closed
  schema: suite id, version, description, scope, and a non-empty list of
  tests. Its `suite_digest` is the sha256 of the repository
  canonical JSON form (UTF-8, sorted keys, compact separators,
  non-finite numbers and duplicate keys refused) over the entire spec with
  only the digest field itself absent.
- A **sealed manifest** chains suite specs: genesis is 64 zeros, each link
  is sha256 over canonical {previous_link, suite_digest, index, entry},
  and verification recomputes every link AND the head. "Sealed" is a
  repository-internal attestation label, NOT a cryptographic signature:
  it implies no publisher authentication or non-repudiation.
- **Claims** are structured and closed (`szl.frontier-54-runs.eval-claim/v1`):
  kinds are model-quality, refusal-contract, or artifact-integrity.
  Performance and speedup kinds do not exist in v1. Supplied verdict, pass,
  score, or status fields are rejected, never compared. The validator
  computes its own result: contract-valid or a named refusal category.
  The evaluation status is ALWAYS not-evaluated: this module validates
  contracts, it never evaluates a model and never emits a pass verdict.

## Honest scope

- The landed suite `witness-parity-suite` v1 pins two landed artifacts
  by raw byte digest at their source commit a78fcbac: the LAP65 ten-witness
  portability chain and the LAP66 SLO evaluation. This is artifact
  provenance and regression grounding. It does NOT establish current
  model answer, abstention, or refusal behavior, refusal quality or rate,
  generalization, or any model speed or quality claim.
- The three model-behavior-contract tests declare future expectations
  (one refusal baseline, one abstention baseline, one answer contract)
  with honest `UNPINNED` inputs: no input has been materialized, no
  digests were fabricated, and completed evidence against an UNPINNED
  input is refused. A future model claim must pin real inputs in a new
  suite version and supply a run-evidence manifest with exactly one
  completed record per required test (test id, observed class, evidence
  digest, model id, runner id).
- No live model run occurred in this lap (estate compute blocked per the
  Salad credit ruling); nothing here is a measured model claim.
- The held sibling lane szl-abstention-frontier is not touched, imported,
  superseded, or certified by this suite; abstention behavior research
  remains sibling-owned.

## Files

- `evals/versioned_suite.py`: the governance module (stdlib-only).
- `evals/suites/witness-parity-suite-v1.json`: the sealed suite spec
  (digest `aa86a8a7b0f981f82948b012147affdb37ce94f277750151602c60d6a0cae102`).
- `evals/suites/witness-parity-suite-v1.sealed-manifest.json`: the
  chained manifest (head `f7bf1e5a7b0fdead1867e45dc5344d61b3faef33fb053acd5d99d2b399b183f3`).
- `tests/test_versioned_suite.py`: positive and adversarial contract
  tests; every rule negative-tested with the exact refusal category
  asserted; CI re-verifies the landed suite, manifest, and artifact
  digests on every run.
