"""Contract tests for governance.secrets_expansion (LAP 74-F)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from governance import secrets_expansion as se


def base_receipt():
    return {
        "schema_version": se.SCHEMA_VERSION,
        "gate_id": se.GATE_ID,
        "policy_version": se.POLICY_VERSION,
        "run_id": "test-run",
        "inventory": {"org_total": 199, "cohort_total": 2,
                      "archived": ["arch-one"], "non_archived": 1},
        "enablement": {"targeted": 1, "enabled_and_verified": 1,
                        "refused_or_failed": [], "skipped_archived": ["arch-one"],
                        "skipped_archived_count": 1, "not_verified": [],
                        "api_errors": []},
        "repos": {"new-a": {"enable": "ok", "verified": True},
                  "arch-one": {"enable": "refused:archived", "verified": False}},
        "provenance": {
            "owner_directive_verbatim": "you are the owner go",
            "standq_id": se.STANDQ_ID,
            "nonce": se.NONCE,
            "scope_note": "bounded to the out-of-scope cohort; no blanket precedent",
            "approver_of_record": se.APPROVER,
            "signoff_label": se.SIGNOFF_LABEL,
            "designer": "kimi-k3.1-pro:cloud",
            "designer_sha256": se.DESIGNER_SHA,
            "executor_role": "instrument and recorder",
        },
        "verdict": se.VERDICT_COVERAGE_EXPANDED,
        "blocking_reasons": [],
        "disclosures": ["cohort previously had no measured controls"],
    }


class ExpansionVerdictTests(unittest.TestCase):
    def test_all_enabled_is_coverage_expanded(self):
        v, reasons = se.compute_verdict(base_receipt())
        self.assertEqual(v, se.VERDICT_COVERAGE_EXPANDED)
        self.assertEqual(reasons, [])

    def test_refusal_is_partial_coverage(self):
        obj = base_receipt()
        obj["enablement"].update({"enabled_and_verified": 0,
                                   "refused_or_failed": ["new-a"]})
        v, reasons = se.compute_verdict(obj)
        self.assertEqual(v, se.VERDICT_PARTIAL_COVERAGE)
        self.assertTrue(any(r.startswith("refused_or_failed") for r in reasons))

    def test_not_verified_is_fail(self):
        obj = base_receipt()
        obj["enablement"]["not_verified"] = ["new-a"]
        v, _ = se.compute_verdict(obj)
        self.assertEqual(v, se.VERDICT_FAIL)

    def test_api_errors_are_fail_never_expanded(self):
        obj = base_receipt()
        obj["enablement"]["api_errors"] = ["new-a"]
        v, _ = se.compute_verdict(obj)
        self.assertEqual(v, se.VERDICT_FAIL)


class ExpansionProvenanceTests(unittest.TestCase):
    def test_valid_receipt_validates(self):
        self.assertEqual(se.validate_receipt(base_receipt()),
                         se.VERDICT_COVERAGE_EXPANDED)

    def test_independent_signoff_label_refused(self):
        obj = base_receipt()
        obj["provenance"]["signoff_label"] = "independent owner sign-off"
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)

    def test_executor_self_approval_refused(self):
        obj = base_receipt()
        obj["provenance"]["executor_role"] = "approver"
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)

    def test_missing_no_blanket_precedent_scope_note_refused(self):
        obj = base_receipt()
        obj["provenance"]["scope_note"] = "bounded cohort"
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)

    def test_wrong_nonce_refused(self):
        obj = base_receipt()
        obj["provenance"]["nonce"] = "forged"
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)


class ExpansionConsistencyTests(unittest.TestCase):
    def test_targeted_must_exclude_archived(self):
        obj = base_receipt()
        obj["enablement"]["targeted"] = 2
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)

    def test_enabled_plus_refused_must_equal_targeted(self):
        obj = base_receipt()
        obj["enablement"]["enabled_and_verified"] = 0
        obj["enablement"]["refused_or_failed"] = []
        obj["verdict"] = se.VERDICT_PARTIAL_COVERAGE
        obj["blocking_reasons"] = ["refused_or_failed:0"]
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)

    def test_repos_must_cover_cohort(self):
        obj = base_receipt()
        obj["repos"] = {}
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)

    def test_stored_verdict_must_match_computed(self):
        obj = base_receipt()
        obj["verdict"] = se.VERDICT_PARTIAL_COVERAGE
        with self.assertRaises(se.ExpansionRefusal):
            se.validate_receipt(obj)


if __name__ == "__main__":
    unittest.main()