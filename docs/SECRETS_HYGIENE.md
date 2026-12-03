# Secrets Hygiene Gate

Estate secrets hygiene per the LAP 71-F Kimi Pro design (kimi-k3.1-pro:cloud
receipt kimi_l71_design.json, response_sha256 0de35eca). Estate doctrine:
secrets are environment-only, never commit credentials.

## Self-scan (per push, offline, <30s)

python -m governance.secrets_hygiene --scan-tree scans every tracked file
byte-wise with the versioned pattern set governance/secret_patterns.json.
Only provider-anchored high-confidence rules gate (AWS AKIA/ASIA, GCP AIza,
Azure AccountKey/SharedAccessKey, GitHub token prefixes, OpenAI sk- with
minimum body, Anthropic sk-ant-, HF hf_, Mistral only with
MISTRAL_API_KEY assignment context, complete PEM private key blocks, JWT
only in Bearer or api_key assignment context). Generic entropy annotates
only and never fails by itself. Bare short sk- strings annotate.

Fail-closed: unreadable or oversized files set SCAN_INCOMPLETE and FAIL.
Matched values are never logged; findings carry rule id, path, line, and a
salted fingerprint only. No inline suppression, no directory excludes.

## Estate alerts verdict

Per repo: PASS, FAIL, or UNKNOWN (fail-closed, never relabeled).
- Any open alert FAILS, regardless of provider validity.
- Resolved is not clean: revoked and wont_fix FAIL; false_positive and
  used_in_tests FAIL without a signed waiver (none exist yet).
- Scanning disabled, unknown capability, refused API, or incomplete
  pagination is UNKNOWN and blocks the estate verdict.

Measured receipt: governance/receipts/secrets-estate-20261201.json.
Estate verdict is computed from the receipt, never asserted.

## Waivers (procedure, none exist yet)

A suspected false positive stays blocking. Review via issue with
fingerprint, rule id, path, and nonsecret context only. A waiver requires
the repo owner and the estate security owner, is scoped to exact
fingerprint and location, expires after at most 90 days, and a real
credential can never be waived: it must be revoked or rotated and removed
from the tree. The executor cannot approve its own finding.

## Limitations of the first receipt (disclosed)

- No history scan: current-tree self-scan covers the own lane only;
  reachable-history inspection belongs to the owner seat.
- No signatures yet: signer identity and signature fields are null with
  the limitation disclosed; only the live owner-authed run established
  API authenticity and freshness.
- api_complete is page-count-based (per_page=100); repos with more than
  100 alerts of a state would be marked incomplete, fail-closed.

## LAP 72-F v2: owner-signed waivers, push protection, receipt v2

Policy version lap72-f-v2 (Kimi Pro design receipt kimi_l72_design.json,
response_sha256 b5398b765e9d4545a5a38a68784b0f8983647c1784cb846cbe5a772bc9b7).

* Waivers: governance/waivers/secrets-waivers-20261202.json. One waiver per
  repo + alert_number + secret_type (GitHub lookup key). Fail closed on
  expired, malformed, out-of-scope, or orphaned waivers. Open alerts are
  never waivable. Waived verdicts are PASS_WITH_WAIVERS, never collapsed
  to PASS.
* Waiver disclosure (verbatim): the gate does not assert that no credential
  exposure occurred; it records owner-approved, time-limited acceptance.
  No independent liveness check was performed; any waived credential later
  found live must be revoked and rotated immediately.
* Push protection: enabled and verified via the GitHub API on every
  non-archived repo. Archived repos are read-only and stay owner-gated.
  Honest counts: targeted 100, enabled and verified 93, skipped archived 7.
* Receipt v2: governance/receipts/secrets-estate-20261202.json carries
  per-alert references (number, secret_type, state, resolution; never
  secret values), waiver application, and push-protection counts. The v1
  receipt is kept immutable as history. CI validates the v2 receipt;
  valid is not clean.

## LAP 74-F re-measure (receipt v3)

Per Kimi Pro ruling NEXT_WORK_LAP74_SECRETS_EXPANSION, the secrets alert
re-measure completed BEFORE any expansion mutation: receipt
governance/receipts/secrets-estate-20261203.json (run
lap74f-remeasure-20261203T021712Z): identical 6 resolved alerts as the
v2 receipt, 0 open, delta NONE, verdict PASS_WITH_WAIVERS (97 PASS,
3 PASS_WITH_WAIVERS, 6 waived, 0 orphaned). CI validates this receipt;
the v1 and v2 receipts are immutable history. Expansion coverage is
receipted separately under governance/secrets_expansion.py.
