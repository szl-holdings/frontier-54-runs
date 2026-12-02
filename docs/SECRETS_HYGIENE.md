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
