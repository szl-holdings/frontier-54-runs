"""Estate drift gate: read-only rescan of receipted baselines (LAP 73-F).

Kimi Pro design receipt kimi_l73_nextwork.json (response_sha256
97705633f07e60a66ec93368dbf7e888a9f848fe97b274d0a5970cab413b4ad4),
verdict NEXT_WORK_ESTATE_DRIFT_RESCAN. This gate is read-only: it never
mutates estate state. Fail-closed: enumeration errors, missing evidence,
or baseline mismatches are DRIFT or UNKNOWN, never silent PASS. Scope
differences between the secrets-gate denominator and the org inventory
are disclosed, never silently equated (guard 2). The settling secrets
alert measurement is NOT_DUE and is never regraded here (guard 5).
"""

import json
import os
import sys

SCHEMA_VERSION = 1
GATE_ID = "szl-estate-drift-v1"
POLICY_VERSION = "lap73-f-v1"

BASELINE_TOTAL = 100
BASELINE_SECRET_SCANNING = 100
BASELINE_PUSH_PROTECTION = 93
BASELINE_MAIN_SHA = "089d8e49e76233478c491b44a1b2a79568012b4b"
BASELINE_WAIVER_COUNT = 6
BASELINE_WAIVER_EXPIRY = "2027-03-01T21:22:28Z"

VERDICT_IN_SYNC = "IN_SYNC"
VERDICT_IN_SYNC_WITH_SCOPE_DRIFT = "IN_SYNC_WITH_SCOPE_DRIFT"
VERDICT_DRIFT = "DRIFT"
VERDICT_UNKNOWN = "UNKNOWN"

REQUIRED_KEYS = ("schema_version", "gate_id", "policy_version", "run_id",
                  "org_total", "baseline_total", "scope", "controls",
                  "repos_checked", "waivers", "frontier_main_sha",
                  "expected_main_sha", "verdict", "blocking_reasons",
                  "disclosures")


class DriftRefusal(Exception):
    """Raised when a drift receipt is malformed or internally inconsistent."""


def _require(cond, msg):
    if not cond:
        raise DriftRefusal(msg)


def compute_verdict(obj):
    """Classify one measured drift object against the receipted baselines."""
    reasons = []
    controls = obj["controls"]
    if controls.get("error_count", 0) > 0:
        return VERDICT_UNKNOWN, ["api_errors:" + str(controls.get("error_count"))]
    if controls.get("secret_scanning_enabled") != BASELINE_SECRET_SCANNING:
        reasons.append("secret_scanning:" + str(controls.get("secret_scanning_enabled")))
    if controls.get("push_protection_enabled") != BASELINE_PUSH_PROTECTION:
        reasons.append("push_protection:" + str(controls.get("push_protection_enabled")))
    w = obj["waivers"]
    if w.get("count") != BASELINE_WAIVER_COUNT:
        reasons.append("waiver_count:" + str(w.get("count")))
    if BASELINE_WAIVER_EXPIRY not in (w.get("expiries") or []):
        reasons.append("waiver_expiry_changed:" + ",".join(w.get("expiries") or []))
    if len(w.get("expiries") or []) != 1:
        reasons.append("waiver_expiry_set:" + str(len(w.get("expiries") or [])))
    if obj.get("frontier_main_sha") != obj.get("expected_main_sha"):
        reasons.append("frontier_main:" + str(obj.get("frontier_main_sha")))
    scope = obj["scope"]
    if scope.get("removals_count", 0) > 0:
        reasons.append("baseline_repos_missing:" + str(scope.get("removals_count")))
    if reasons:
        return VERDICT_DRIFT, reasons
    if scope.get("additions_count", 0) > 0:
        return VERDICT_IN_SYNC_WITH_SCOPE_DRIFT, []
    return VERDICT_IN_SYNC, []


def validate_receipt(obj):
    """Fail-closed validation of a drift receipt object."""
    for key in REQUIRED_KEYS:
        _require(key in obj, "receipt missing key: " + key)
    _require(obj["schema_version"] == SCHEMA_VERSION, "schema_version mismatch")
    _require(obj["gate_id"] == GATE_ID, "gate_id mismatch")
    _require(obj["policy_version"] == POLICY_VERSION, "policy_version mismatch")
    _require(obj["baseline_total"] == BASELINE_TOTAL, "baseline_total must be 100")
    scope = obj["scope"]
    _require(scope.get("common", 0) + scope.get("removals_count", 0)
             == BASELINE_TOTAL,
             "scope inconsistent: common + removals must equal baseline")
    _require(len(scope.get("additions", [])) == scope.get("additions_count", -1),
             "additions list/count mismatch")
    _require(len(scope.get("removals", [])) == scope.get("removals_count", -1),
             "removals list/count mismatch")
    _require(len(obj.get("repos_checked") or {}) == scope.get("common", 0),
             "repos_checked must cover the common set")
    verdict, reasons = compute_verdict(obj)
    _require(obj["verdict"] == verdict,
             "verdict mismatch: stored " + str(obj["verdict"]) +
             " computed " + verdict)
    _require(obj["blocking_reasons"] == reasons,
             "blocking_reasons mismatch: stored " + str(obj["blocking_reasons"]) +
             " computed " + str(reasons))
    return verdict


def load_receipt(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 2 and argv[0] == "--validate-receipt":
        obj = load_receipt(argv[1])
        verdict = validate_receipt(obj)
        print("receipt_valid: true")
        print("drift_verdict: " + verdict)
        print("scope_additions: " + str(obj["scope"]["additions_count"]))
        print("org_total: " + str(obj["org_total"]))
        print("baseline_total: " + str(obj["baseline_total"]))
        print("disclosure: valid is not clean; scope gaps are disclosed, not verified")
        return 0
    raise SystemExit("usage: python -m governance.estate_drift --validate-receipt RECEIPT.json")


if __name__ == "__main__":
    raise SystemExit(main())