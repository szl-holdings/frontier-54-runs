"""Negative-tested contract suite for the Google SRE error-budget absorb."""
import json
import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sre.error_budget import (  # noqa: E402
    ALERT_RULES,
    ALERT_STATUS,
    EVAL_KEYS,
    WINDOW_HOURS,
    SloError,
    alert_decisions,
    burn_rate,
    count_witness_events,
    error_budget,
    evaluate_slo,
    get_slo,
    register_slo,
    rule_table_is_self_consistent,
)
from portability.reference import strict_load_receipts  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECEIPTS_PATH = os.path.join(ROOT, "portability", "receipts", "device-cpu-20261201.json")
LANDED_SLO_PATH = os.path.join(ROOT, "slo", "evaluations", "witness-slo-20261201.json")


def slo_spec():
    return {
        "schema": "szl.frontier-54-runs.slo/v1",
        "slo_id": "test-slo",
        "indicator": "test-indicator",
        "target": 0.99,
        "window_hours": 720.0,
    }


def witness(verdict):
    return {"score_parity": {"verdict": verdict}}


class SloRegistrationTests(unittest.TestCase):
    def test_register_and_get_roundtrip(self):
        spec = slo_spec()
        registered = register_slo(spec)
        self.assertEqual(get_slo("test-slo"), spec)
        self.assertEqual(registered, spec)

    def test_register_returns_detached_copy(self):
        spec = slo_spec()
        registered = register_slo(spec)
        spec["target"] = 0.5
        self.assertEqual(get_slo("test-slo")["target"], 0.99)
        self.assertEqual(registered["target"], 0.99)

    def test_missing_key_refused(self):
        spec = slo_spec()
        del spec["window_hours"]
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_extra_key_refused(self):
        spec = slo_spec()
        spec["extra"] = 1
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_schema_mismatch_refused(self):
        spec = slo_spec()
        spec["schema"] = "other/v1"
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_empty_strings_refused(self):
        spec = slo_spec()
        spec["indicator"] = ""
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_target_one_refused(self):
        spec = slo_spec()
        spec["target"] = 1.0
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_target_bool_refused(self):
        spec = slo_spec()
        spec["target"] = True
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_target_negative_refused(self):
        spec = slo_spec()
        spec["target"] = -0.01
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_window_zero_refused(self):
        spec = slo_spec()
        spec["window_hours"] = 0
        with self.assertRaises(SloError):
            register_slo(spec)

    def test_unknown_slo_refused(self):
        with self.assertRaises(SloError):
            get_slo("never-registered")


class BudgetTests(unittest.TestCase):
    def test_budget_is_one_minus_target(self):
        register_slo(slo_spec())
        self.assertAlmostEqual(error_budget("test-slo"), 0.01, places=12)

    def test_burn_rate_exact_math(self):
        register_slo(slo_spec())
        self.assertAlmostEqual(burn_rate("test-slo", 0.01), 1.0, places=12)
        self.assertAlmostEqual(burn_rate("test-slo", 0.0), 0.0, places=15)

    def test_burn_ratio_negative_refused(self):
        register_slo(slo_spec())
        with self.assertRaises(SloError):
            burn_rate("test-slo", -0.001)

    def test_burn_ratio_above_one_refused(self):
        register_slo(slo_spec())
        with self.assertRaises(SloError):
            burn_rate("test-slo", 1.001)

    def test_burn_ratio_bool_refused(self):
        register_slo(slo_spec())
        with self.assertRaises(SloError):
            burn_rate("test-slo", True)


class WitnessEventTests(unittest.TestCase):
    def test_all_pass_counts_zero_bad(self):
        total, bad = count_witness_events([witness("PASS"), witness("PASS")])
        self.assertEqual((total, bad), (2, 0))

    def test_fail_counted_as_bad(self):
        total, bad = count_witness_events([witness("PASS"), witness("FAIL"), witness("FAIL")])
        self.assertEqual((total, bad), (3, 2))

    def test_empty_population_refused(self):
        with self.assertRaises(SloError):
            count_witness_events([])

    def test_non_list_refused(self):
        with self.assertRaises(SloError):
            count_witness_events("not-a-list")

    def test_missing_verdict_refused(self):
        with self.assertRaises(SloError):
            count_witness_events([{"score_parity": {}}])

    def test_verdict_outside_closed_set_refused(self):
        with self.assertRaises(SloError):
            count_witness_events([witness("MAYBE")])


class EvaluationTests(unittest.TestCase):
    def test_honest_zero_bad_evaluates_green_without_claiming(self):
        register_slo(slo_spec())
        evaluation = evaluate_slo("test-slo", 10, 0)
        self.assertEqual(evaluation["events_bad"], 0)
        self.assertEqual(evaluation["burn_rate"], 0.0)
        self.assertEqual(evaluation["budget_consumed_ratio"], 0.0)
        self.assertEqual(set(evaluation), set(EVAL_KEYS))

    def test_ratio_math_exact(self):
        register_slo(slo_spec())
        evaluation = evaluate_slo("test-slo", 10, 1)
        self.assertAlmostEqual(evaluation["observed_bad_ratio"], 0.1, places=15)
        self.assertAlmostEqual(evaluation["burn_rate"], 10.0, places=12)

    def test_empty_population_refused(self):
        register_slo(slo_spec())
        with self.assertRaises(SloError):
            evaluate_slo("test-slo", 0, 0)

    def test_bad_above_total_refused(self):
        register_slo(slo_spec())
        with self.assertRaises(SloError):
            evaluate_slo("test-slo", 2, 3)

    def test_bad_negative_refused(self):
        register_slo(slo_spec())
        with self.assertRaises(SloError):
            evaluate_slo("test-slo", 2, -1)

    def test_unknown_slo_refused(self):
        with self.assertRaises(SloError):
            evaluate_slo("never-registered", 1, 0)


class AlertDecisionTests(unittest.TestCase):
    def test_both_windows_above_fire(self):
        register_slo(slo_spec())
        decisions = alert_decisions("test-slo", 0.2, 0.2)
        self.assertEqual(len(decisions), len(ALERT_RULES))
        self.assertTrue(all(d["fires"] for d in decisions))

    def test_long_window_only_never_fires(self):
        register_slo(slo_spec())
        decisions = alert_decisions("test-slo", 0.2, 0.0)
        self.assertFalse(any(d["fires"] for d in decisions))

    def test_short_window_only_never_fires(self):
        register_slo(slo_spec())
        decisions = alert_decisions("test-slo", 0.0, 0.2)
        self.assertFalse(any(d["fires"] for d in decisions))

    def test_at_threshold_boundary_fires(self):
        register_slo(slo_spec())
        for severity, long_h, short_h, threshold, share in ALERT_RULES:
            ratio = threshold * error_budget("test-slo")
            decisions = alert_decisions("test-slo", ratio, ratio)
            rule = [d for d in decisions if d["burn_threshold"] == threshold][0]
            self.assertTrue(rule["fires"], threshold)

    def test_just_below_threshold_never_fires(self):
        register_slo(slo_spec())
        for severity, long_h, short_h, threshold, share in ALERT_RULES:
            ratio = threshold * error_budget("test-slo") * 0.999
            decisions = alert_decisions("test-slo", ratio, ratio)
            rule = [d for d in decisions if d["burn_threshold"] == threshold][0]
            self.assertFalse(rule["fires"], threshold)

    def test_decisions_are_advisory(self):
        register_slo(slo_spec())
        for decision in alert_decisions("test-slo", 0.2, 0.2):
            self.assertEqual(decision["status"], ALERT_STATUS)

    def test_verbatim_google_table_is_self_consistent(self):
        self.assertTrue(rule_table_is_self_consistent())
        for severity, long_h, short_h, threshold, share in ALERT_RULES:
            self.assertAlmostEqual(threshold, share * WINDOW_HOURS / long_h, places=9)
            self.assertAlmostEqual(short_h, long_h / 12.0, places=9)


class LandedWitnessSLOTests(unittest.TestCase):
    def test_landed_evaluation_recomputes_from_the_witness_chain(self):
        with open(LANDED_SLO_PATH, "r", encoding="utf-8") as f:
            landed = json.load(f)
        register_slo(landed["slo"])
        with open(RECEIPTS_PATH, "r", encoding="utf-8") as f:
            chain = strict_load_receipts(f.read())
        total, bad = count_witness_events(chain)
        evaluation = evaluate_slo(landed["slo"]["slo_id"], total, bad)
        self.assertEqual(evaluation, landed["evaluation"])
        self.assertEqual((total, bad), (10, 0))

    def test_landed_chain_burns_no_alerts(self):
        with open(LANDED_SLO_PATH, "r", encoding="utf-8") as f:
            landed = json.load(f)
        register_slo(landed["slo"])
        decisions = alert_decisions(landed["slo"]["slo_id"], 0.0, 0.0)
        self.assertFalse(any(d["fires"] for d in decisions))


if __name__ == "__main__":
    unittest.main()