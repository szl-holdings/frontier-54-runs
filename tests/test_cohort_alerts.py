"""Tests for the LAP 75 cohort alert measurement gate (fail-closed)."""

import json
import os
import tempfile
import unittest

import governance.cohort_alerts as ca


VERBATIM = "green light"
SCOPE_NOTE = ("Read-only measurement under standing green light; LAP75-specific; "
              "no blanket precedent.")


def repo_ok(name, open_count=0, resolved_count=0, archived=False, complete=True):
    return {"repo": name, "archived": archived, "api_status": "ok",
            "api_complete": complete,
            "settings": {"secret_scanning": "enabled",
                          "push_protection": "enabled" if not archived else "disabled"},
            "alerts_by_state": {"open": open_count, "resolved": resolved_count,
                                 "total": open_count + resolved_count},
            "alerts": [{"number": 1, "state": "open", "secret_type": "x",
                          "resolution": None}] * (open_count + resolved_count)}


def repo_ghsa(name):
    return {"repo": name, "archived": False,
            "api_status": "platform_ineligible_404", "meta_http": 404,
            "evidence": "HTTP 404 Not Found"}


def base_fixture():
    repos = {
        "clean-one": repo_ok("clean-one"),
        "alert-one": repo_ok("alert-one", open_count=1, resolved_count=2),
        "arch-one": repo_ok("arch-one", archived=True),
        "ghsa-a": repo_ghsa("ghsa-a"),
        "ghsa-b": repo_ghsa("ghsa-b"),
        "ghsa-c": repo_ghsa("ghsa-c"),
    }
    measured = ["clean-one", "alert-one", "arch-one"]
    ghsa = ["ghsa-a", "ghsa-b", "ghsa-c"]
    open_total = sum(repos[n]["alerts_by_state"]["open"] for n in measured)
    resolved_total = sum(repos[n]["alerts_by_state"]["resolved"] for n in measured)
    obj = {
        "schema_version": 1,
        "gate_id": "szl-cohort-alerts-v1",
        "policy_version": "lap75-f-v1",
        "run_id": "lap75f-measure-test",
        "inventory": {"org_total": 106, "cohort_total": 6,
                       "archived": ["arch-one"], "non_archived": 5,
                       "ghsa": ghsa, "alert_measurable": 3},
        "measurement": {"measured_ok": measured, "api_errors": [],
                          "open_total": open_total, "resolved_total": resolved_total,
                          "scope_hash": ca._scope_hash(repos.keys())},
        "repos": repos,
        "provenance": {"owner_directive_verbatim": VERBATIM,
                        "standq_id": ca.STANDQ_ID, "nonce": ca.NONCE,
                        "scope_note": SCOPE_NOTE,
                        "designer": "kimi-k3.1-pro:cloud",
                        "designer_sha256": ca.DESIGNER_SHA,
                        "executor_role": "instrument and recorder"},
        "verdict": None,
        "blocking_reasons": None,
        "disclosures": ["this is the first-ever alert measurement of the cohort",
                         "settings receipts never imply alert state"],
    }
    verdict, reasons = ca.compute_verdict(obj)
    obj["verdict"] = verdict
    obj["blocking_reasons"] = reasons
    return obj


class VerdictTests(unittest.TestCase):
    def test_clean_when_zero_open(self):
        obj = base_fixture()
        obj["repos"]["alert-one"] = repo_ok("alert-one", resolved_count=3)
        obj["measurement"]["open_total"] = 0
        obj["measurement"]["resolved_total"] = 3
        self.assertEqual(ca.compute_verdict(obj)[0], ca.VERDICT_MEASURED_CLEAN)

    def test_with_alerts_when_open(self):
        obj = base_fixture()
        verdict, reasons = ca.compute_verdict(obj)
        self.assertEqual(verdict, ca.VERDICT_MEASURED_WITH_ALERTS)
        self.assertEqual(reasons, ["open_alerts:1"])

    def test_api_error_fails(self):
        obj = base_fixture()
        obj["measurement"]["api_errors"] = ["boom"]
        verdict, reasons = ca.compute_verdict(obj)
        self.assertEqual(verdict, ca.VERDICT_FAIL)
        self.assertIn("api_errors:1", reasons)

    def test_incomplete_pagination_fails(self):
        obj = base_fixture()
        obj["repos"]["clean-one"]["api_complete"] = False
        verdict, reasons = ca.compute_verdict(obj)
        self.assertEqual(verdict, ca.VERDICT_FAIL)
        self.assertIn("incomplete:1", reasons)

    def test_unaccounted_repo_fails(self):
        obj = base_fixture()
        obj["repos"]["extra-repo"] = repo_ok("extra-repo")
        verdict, reasons = ca.compute_verdict(obj)
        self.assertEqual(verdict, ca.VERDICT_FAIL)
        self.assertIn("unaccounted:1", reasons)

    def test_ghsa_without_evidence_fails(self):
        obj = base_fixture()
        del obj["repos"]["ghsa-a"]["evidence"]
        verdict, reasons = ca.compute_verdict(obj)
        self.assertEqual(verdict, ca.VERDICT_FAIL)
        self.assertIn("ghsa_evidence:ghsa-a", reasons)

    def test_open_total_mismatch_fails(self):
        obj = base_fixture()
        obj["measurement"]["open_total"] = 99
        verdict, reasons = ca.compute_verdict(obj)
        self.assertEqual(verdict, ca.VERDICT_FAIL)
        self.assertIn("open_total_mismatch", reasons)

    def test_labels_never_pass(self):
        for label in (ca.VERDICT_MEASURED_CLEAN, ca.VERDICT_MEASURED_WITH_ALERTS,
                      ca.VERDICT_FAIL):
            self.assertNotIn("PASS", label)
            self.assertNotIn("PARTIAL", label)


class ValidateTests(unittest.TestCase):
    def test_valid_fixture_validates(self):
        obj = base_fixture()
        self.assertEqual(ca.validate_receipt(obj), ca.VERDICT_MEASURED_WITH_ALERTS)

    def test_denominator_mismatch_rejected(self):
        obj = base_fixture()
        obj["measurement"]["measured_ok"].append("nope")
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_measured_repo_must_be_ok(self):
        obj = base_fixture()
        obj["repos"]["clean-one"]["api_status"] = "error"
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_archived_readback_required(self):
        obj = base_fixture()
        del obj["repos"]["arch-one"]["settings"]
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_scope_hash_binding(self):
        obj = base_fixture()
        obj["measurement"]["scope_hash"] = "0" * 64
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_wrong_nonce_rejected(self):
        obj = base_fixture()
        obj["provenance"]["nonce"] = "LAP75-WRONG"
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_wrong_designer_sha_rejected(self):
        obj = base_fixture()
        obj["provenance"]["designer_sha256"] = "f" * 64
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_ghsa_list_must_match_evidenced_404s(self):
        obj = base_fixture()
        obj["inventory"]["ghsa"] = obj["inventory"]["ghsa"][:2]
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_zero_ghsa_all_measurable_validates(self):
        obj = base_fixture()
        for n in list(obj["inventory"]["ghsa"]):
            del obj["repos"][n]
        obj["inventory"]["cohort_total"] = 3
        obj["inventory"]["non_archived"] = 2
        obj["inventory"]["ghsa"] = []
        obj["inventory"]["alert_measurable"] = 3
        obj["measurement"]["measured_ok"] = ["clean-one", "alert-one", "arch-one"]
        obj["measurement"]["scope_hash"] = ca._scope_hash(obj["repos"].keys())
        verdict, reasons = ca.compute_verdict(obj)
        obj["verdict"] = verdict
        obj["blocking_reasons"] = reasons
        self.assertEqual(ca.validate_receipt(obj), ca.VERDICT_MEASURED_WITH_ALERTS)

    def test_first_measurement_disclosure_required(self):
        obj = base_fixture()
        obj["disclosures"] = ["settings receipts never imply alert state"]
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_readonly_scope_note_required(self):
        obj = base_fixture()
        obj["provenance"]["scope_note"] = "no blanket precedent only"
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_no_blanket_precedent_required(self):
        obj = base_fixture()
        obj["provenance"]["scope_note"] = "read-only only"
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)

    def test_secret_value_in_alert_rejected(self):
        obj = base_fixture()
        obj["repos"]["clean-one"]["alerts"] = [{"number": 1, "state": "open",
                                                  "secret": "hunter2",
                                                  "secret_type": "x"}]
        with self.assertRaises(ca.MeasurementRefusal):
            ca.validate_receipt(obj)


class BuildTests(unittest.TestCase):
    def test_build_receipt_from_measure(self):
        obj = base_fixture()
        measure = {
            "run_id": obj["run_id"], "org_total": 106, "cohort_total": 6,
            "archived": ["arch-one"],
            "platform_ineligible_ghsa": ["ghsa-a", "ghsa-b", "ghsa-c"],
            "measured_ok": obj["measurement"]["measured_ok"],
            "api_errors": [],
            "open_total": 1, "resolved_total": 2,
            "repos": obj["repos"],
        }
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "measure.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(measure, fh)
            receipt = ca.build_receipt(path, VERBATIM)
            self.assertEqual(ca.validate_receipt(receipt),
                             ca.VERDICT_MEASURED_WITH_ALERTS)


if __name__ == "__main__":
    unittest.main()