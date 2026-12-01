"""Contract tests for the chaos harness: every rule negative-tested,
exact refusal categories asserted, no manufactured green (a deliberately
crashed trial must be recorded FAIL, never papered over)."""
import copy
import json
import os
import socket
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from chaos.chaos_harness import (  # noqa: E402
    CHAOS_SCHEMA,
    ChaosRefusal,
    DiskFullInjector,
    NetworkPartitionGuard,
    VERDICT_FAIL,
    VERDICT_PASS,
    _scenario,
    build_report,
    machine_profile,
    mutations_of,
    run_all,
    run_corrupt_campaign,
    run_disk_full,
    run_network_partition,
    run_reencoding_equivalence,
    run_resource_exhaustion,
    validate_report,
    write_chaos_report,
)
from evals.versioned_suite import VsuiteRefusal, strict_load, verify_suite  # noqa: E402
from portability.reference import PortabilityError, strict_load_receipts  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE_PATH = os.path.join(ROOT, "evals", "suites", "witness-parity-suite-v1.json")


def refusal_category(callable_):
    try:
        callable_()
    except ChaosRefusal as refusal:
        return refusal.category
    raise AssertionError("expected a ChaosRefusal")


class MutationTests(unittest.TestCase):
    def test_mutations_are_deterministic_and_replayable(self):
        data = b'{"schema": "x"}'
        first = mutations_of(data)
        second = mutations_of(data)
        self.assertEqual(first, second)
        self.assertTrue(first)

    def test_mutations_refuse_non_bytes(self):
        self.assertEqual(
            refusal_category(lambda: mutations_of("not-bytes")),
            "invalid-mutation-input")


class CorruptCampaignTests(unittest.TestCase):
    def test_every_mutation_refused_no_acceptance_no_crash(self):
        scenario = run_corrupt_campaign(ROOT)
        outcomes = scenario["outcomes"]
        self.assertEqual(scenario["verdict"], VERDICT_PASS, scenario["findings"])
        self.assertNotIn("accepted", outcomes)
        self.assertNotIn("crashed", outcomes)
        self.assertGreater(scenario["trials"], 20)

    def test_flipped_suite_digest_exact_category(self):
        with open(SUITE_PATH, encoding="utf-8") as fh:
            suite = strict_load(fh.read())
        suite = copy.deepcopy(suite)
        suite["suite_digest"] = "0" * 64
        with self.assertRaises(VsuiteRefusal) as caught:
            verify_suite(suite)
        self.assertEqual(caught.exception.category, "suite-digest-mismatch")

    def test_duplicate_keys_refused_by_portability_contract(self):
        with self.assertRaises(PortabilityError):
            strict_load_receipts('{"a": 1, "a": 2}')


class ReencodingTests(unittest.TestCase):
    def test_semantically_identical_reencodings_verify_unchanged(self):
        scenario = run_reencoding_equivalence(ROOT)
        self.assertEqual(scenario["verdict"], VERDICT_PASS, scenario["findings"])
        self.assertEqual(scenario["outcomes"], {"equivalent-accepted": 3})


class NetworkPartitionTests(unittest.TestCase):
    def test_guard_blocks_and_restores(self):
        original = socket.socket
        with NetworkPartitionGuard() as guard:
            with self.assertRaises(AssertionError):
                socket.socket()
            self.assertEqual(guard.hits, 1)
        self.assertIs(socket.socket, original)

    def test_landed_surface_exercises_with_zero_hits(self):
        scenario = run_network_partition(ROOT)
        self.assertEqual(scenario["verdict"], VERDICT_PASS, scenario["findings"])
        self.assertEqual(scenario["outcomes"], {"refused": 2})


class DiskFullTests(unittest.TestCase):
    def test_write_fails_closed_no_partial_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            scenario = run_disk_full(ROOT, tmp)
            self.assertEqual(scenario["verdict"], VERDICT_PASS, scenario["findings"])
            self.assertEqual(scenario["outcomes"], {"refused": 4})

    def test_diskfull_injector_counts_raises(self):
        with DiskFullInjector() as injector:
            with self.assertRaises(OSError):
                open(os.path.join("C:\\SZL", "chaos-diskfull-probe.json"), "w")
        self.assertGreater(injector.raised, 0)


class ResourceExhaustionTests(unittest.TestCase):
    def test_deep_nesting_never_crashes(self):
        scenario = run_resource_exhaustion(ROOT)
        self.assertEqual(scenario["verdict"], VERDICT_PASS, scenario["findings"])
        self.assertNotIn("crashed", scenario["outcomes"])
        self.assertEqual(scenario["trials"], 1)

    def test_deep_nesting_either_bounded_refusal_or_platform_parse(self):
        deep = "[" * 5000 + "]" * 5000
        try:
            result = strict_load(deep)
        except VsuiteRefusal as refusal:
            self.assertEqual(refusal.category, "resource-exhausted-refused")
        else:
            self.assertIsInstance(result, list)

    def test_resource_exhaustion_hardening_is_active_where_raised(self):
        # On platforms whose parser raises RecursionError at this depth,
        # the hardening must convert it to the bounded refusal.
        deep = "[" * 5000 + "]" * 5000
        try:
            strict_load(deep)
        except VsuiteRefusal as refusal:
            self.assertEqual(refusal.category, "resource-exhausted-refused")
        except RecursionError:
            self.fail("hardening did not bound the recursion: uncaught crash class")


class ReportTests(unittest.TestCase):
    def report(self):
        return build_report([run_reencoding_equivalence(ROOT)])

    def test_valid_report_validates(self):
        validate_report(self.report())

    def test_unknown_field_refused(self):
        report = self.report()
        report["surprise"] = True
        self.assertEqual(
            refusal_category(lambda: validate_report(report)),
            "invalid-chaos-report")

    def test_missing_field_refused(self):
        report = self.report()
        del report["machine"]
        self.assertEqual(
            refusal_category(lambda: validate_report(report)),
            "invalid-chaos-report")

    def test_supplied_verdict_flag_refused(self):
        report = self.report()
        report["verdict_computed"] = False
        self.assertEqual(
            refusal_category(lambda: validate_report(report)),
            "invalid-chaos-report")

    def test_performance_claims_must_stay_false(self):
        report = self.report()
        report["performance_claims"] = True
        self.assertEqual(
            refusal_category(lambda: validate_report(report)),
            "invalid-chaos-report")

    def test_empty_scenarios_refused(self):
        report = self.report()
        report["scenarios"] = []
        self.assertEqual(
            refusal_category(lambda: validate_report(report)),
            "invalid-chaos-report")

    def test_scenario_crash_recorded_fail_not_manufactured_green(self):
        scenario = _scenario(
            "s", "d", [("t1", "refused"), ("t2", "crashed")], [])
        self.assertEqual(scenario["verdict"], VERDICT_FAIL)
        self.assertIn("t2", scenario["findings"])

    def test_build_report_fail_when_any_scenario_fails(self):
        bad = _scenario("s", "d", [("t1", "crashed")], [])
        report = build_report([bad])
        self.assertEqual(report["verdict"], VERDICT_FAIL)

    def test_write_and_reload_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.json")
            report = self.report()
            write_chaos_report(report, path)
            with open(path, encoding="utf-8") as fh:
                reloaded = json.loads(fh.read())
            self.assertEqual(validate_report(reloaded)["verdict"], report["verdict"])


class FullRunTests(unittest.TestCase):
    def test_run_all_scenarios_all_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_all(ROOT, tmp)
            self.assertEqual(validate_report(report)["verdict"], VERDICT_PASS)
            self.assertEqual(len(report["scenarios"]), 5)
            for scenario in report["scenarios"]:
                self.assertEqual(scenario["verdict"], VERDICT_PASS,
                                 scenario["findings"])

    def test_harness_makes_no_socket_calls(self):
        with NetworkPartitionGuard() as guard:
            with tempfile.TemporaryDirectory() as tmp:
                run_all(ROOT, tmp)
        self.assertEqual(guard.hits, 0)


if __name__ == "__main__":
    unittest.main()
