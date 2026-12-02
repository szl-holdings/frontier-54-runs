"""Contract tests for governance.estate_drift (LAP 73-F)."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from governance import estate_drift as ed


def base_receipt():
    return {
        "schema_version": ed.SCHEMA_VERSION,
        "gate_id": ed.GATE_ID,
        "policy_version": ed.POLICY_VERSION,
        "run_id": "test-run",
        "org_total": 199,
        "baseline_total": 100,
        "scope": {"common": 100, "additions": ["new-repo"], "removals": [],
                  "additions_count": 1, "removals_count": 0},
        "controls": {"secret_scanning_enabled": 100,
                      "push_protection_enabled": 93,
                      "api_errors": [], "error_count": 0},
        "repos_checked": {n: {"api_status": "ok"} for n in range(100)},
        "waivers": {"count": 6, "expiries": [ed.BASELINE_WAIVER_EXPIRY],
                    "ids": ["w%d" % i for i in range(6)]},
        "frontier_main_sha": ed.BASELINE_MAIN_SHA,
        "expected_main_sha": ed.BASELINE_MAIN_SHA,
        "verdict": ed.VERDICT_IN_SYNC_WITH_SCOPE_DRIFT,
        "blocking_reasons": [],
        "disclosures": ["test"],
    }


class DriftVerdictTests(unittest.TestCase):
    def test_baseline_intact_with_scope_gap(self):
        v, reasons = ed.compute_verdict(base_receipt())
        self.assertEqual(v, ed.VERDICT_IN_SYNC_WITH_SCOPE_DRIFT)
        self.assertEqual(reasons, [])

    def test_no_scope_gap_is_plain_in_sync(self):
        obj = base_receipt()
        obj["scope"].update({"additions": [], "additions_count": 0})
        obj["org_total"] = 100
        v, _ = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_IN_SYNC)

    def test_secret_scanning_regression_is_drift(self):
        obj = base_receipt()
        obj["controls"]["secret_scanning_enabled"] = 99
        v, reasons = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_DRIFT)
        self.assertTrue(any(r.startswith("secret_scanning") for r in reasons))

    def test_push_protection_regression_is_drift(self):
        obj = base_receipt()
        obj["controls"]["push_protection_enabled"] = 90
        v, reasons = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_DRIFT)
        self.assertTrue(any(r.startswith("push_protection") for r in reasons))

    def test_api_errors_are_unknown_never_in_sync(self):
        obj = base_receipt()
        obj["controls"].update({"api_errors": ["x"], "error_count": 1})
        v, reasons = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_UNKNOWN)
        self.assertNotEqual(v, ed.VERDICT_IN_SYNC)

    def test_waiver_count_change_is_drift(self):
        obj = base_receipt()
        obj["waivers"]["count"] = 5
        v, reasons = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_DRIFT)
        self.assertTrue(any(r.startswith("waiver_count") for r in reasons))

    def test_waiver_expiry_change_is_drift(self):
        obj = base_receipt()
        obj["waivers"]["expiries"] = ["2027-06-01T00:00:00Z"]
        v, reasons = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_DRIFT)
        self.assertTrue(any(r.startswith("waiver_expiry") for r in reasons))

    def test_main_sha_mismatch_is_drift(self):
        obj = base_receipt()
        obj["frontier_main_sha"] = "deadbeef" * 5
        v, reasons = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_DRIFT)
        self.assertTrue(any(r.startswith("frontier_main") for r in reasons))

    def test_baseline_repo_removal_is_drift(self):
        obj = base_receipt()
        obj["scope"].update({"common": 99, "removals": ["gone"],
                             "removals_count": 1})
        v, reasons = ed.compute_verdict(obj)
        self.assertEqual(v, ed.VERDICT_DRIFT)
        self.assertTrue(any(r.startswith("baseline_repos_missing") for r in reasons))


class DriftReceiptTests(unittest.TestCase):
    def test_valid_receipt_validates(self):
        self.assertEqual(ed.validate_receipt(base_receipt()),
                         ed.VERDICT_IN_SYNC_WITH_SCOPE_DRIFT)

    def test_missing_key_refused(self):
        obj = base_receipt()
        del obj["controls"]
        with self.assertRaises(ed.DriftRefusal):
            ed.validate_receipt(obj)

    def test_scope_inconsistency_refused(self):
        obj = base_receipt()
        obj["scope"]["common"] = 99
        with self.assertRaises(ed.DriftRefusal):
            ed.validate_receipt(obj)

    def test_additions_list_count_mismatch_refused(self):
        obj = base_receipt()
        obj["scope"]["additions_count"] = 2
        with self.assertRaises(ed.DriftRefusal):
            ed.validate_receipt(obj)

    def test_repos_checked_must_cover_common(self):
        obj = base_receipt()
        obj["repos_checked"] = {}
        with self.assertRaises(ed.DriftRefusal):
            ed.validate_receipt(obj)

    def test_stored_verdict_must_match_computed(self):
        obj = base_receipt()
        obj["verdict"] = ed.VERDICT_IN_SYNC
        with self.assertRaises(ed.DriftRefusal):
            ed.validate_receipt(obj)

    def test_stored_reasons_must_match_computed(self):
        obj = base_receipt()
        obj["blocking_reasons"] = ["fake"]
        with self.assertRaises(ed.DriftRefusal):
            ed.validate_receipt(obj)


if __name__ == "__main__":
    unittest.main()