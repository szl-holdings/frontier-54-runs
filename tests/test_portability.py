"""Negative-tested contract suite for the FA4/TK portability absorb."""
import json
import unittest

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from portability.reference import (  # noqa: E402
    GENESIS,
    PortabilityError,
    SCORE_PARITY_TOL,
    WITNESS_KEYS,
    canonical_sha256,
    get_target,
    probe_machine,
    register_target,
    sign_witness_receipt,
    specialize_backend,
    strict_load_receipts,
    verify_witnesses,
)


def target_spec():
    return {
        "schema": "szl.frontier-54-runs.portability/v1",
        "target_id": "salad-vgl-bench-r1",
        "operator": "vgl.trace_recovery",
        "eval_id": "vgl-bench-v2",
        "dtype": "float32",
        "tolerance": 1e-12,
        "seed": 1701,
        "dataset_digest": "a" * 64,
    }


class TargetSpecTests(unittest.TestCase):
    def test_register_and_get_roundtrip(self):
        spec = register_target(target_spec())
        self.assertEqual(get_target("salad-vgl-bench-r1"), spec)

    def test_register_returns_detached_copy(self):
        spec = register_target(target_spec())
        spec["operator"] = "mutated"
        self.assertNotEqual(get_target("salad-vgl-bench-r1")["operator"], "mutated")

    def test_closed_schema_refused(self):
        bad = target_spec()
        bad["extra"] = 1
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_missing_key_refused(self):
        bad = target_spec()
        del bad["seed"]
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_schema_mismatch_refused(self):
        bad = target_spec()
        bad["schema"] = "other/v1"
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_empty_string_fields_refused(self):
        bad = target_spec()
        bad["operator"] = ""
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_tolerance_above_cap_refused(self):
        bad = target_spec()
        bad["tolerance"] = 1e-6
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_negative_tolerance_refused(self):
        bad = target_spec()
        bad["tolerance"] = -1.0
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_bool_tolerance_refused(self):
        bad = target_spec()
        bad["tolerance"] = True
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_negative_seed_refused(self):
        bad = target_spec()
        bad["seed"] = -1
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_bool_seed_refused(self):
        bad = target_spec()
        bad["seed"] = True
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_short_digest_refused(self):
        bad = target_spec()
        bad["dataset_digest"] = "a" * 63
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_non_hex_digest_refused(self):
        bad = target_spec()
        bad["dataset_digest"] = "z" * 64
        with self.assertRaises(PortabilityError):
            register_target(bad)

    def test_unknown_target_refused(self):
        with self.assertRaises(PortabilityError):
            get_target("never-registered")


class SpecializationTests(unittest.TestCase):
    def setUp(self):
        register_target(target_spec())

    def test_exact_specialization_allowed(self):
        spec = specialize_backend("salad-vgl-bench-r1", "cuda-h100", {"dtype": "float32"})
        self.assertEqual(spec["backend"], "cuda-h100")

    def test_semantic_drift_refused(self):
        with self.assertRaises(PortabilityError):
            specialize_backend("salad-vgl-bench-r1", "cuda-h100", {"seed": 9999})

    def test_key_outside_spec_refused(self):
        with self.assertRaises(PortabilityError):
            specialize_backend("salad-vgl-bench-r1", "cuda-h100", {"backend": "other"})

    def test_empty_backend_refused(self):
        with self.assertRaises(PortabilityError):
            specialize_backend("salad-vgl-bench-r1", "")


class ProbeTests(unittest.TestCase):
    def test_probe_measured_and_closed(self):
        probe = probe_machine()
        self.assertEqual(probe["status"], "MEASURED")
        self.assertEqual(set(probe["machine"]), {"cpu", "gpu", "ram_gb"})

    def test_gpu_unmeasured_is_unavailable(self):
        self.assertEqual(probe_machine()["machine"]["gpu"], "UNAVAILABLE")


class WitnessTests(unittest.TestCase):
    def setUp(self):
        register_target(target_spec())

    def test_genesis_chain_signs_and_verifies(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        self.assertEqual(w["prev_hash"], GENESIS)
        self.assertEqual(w["score_parity"]["verdict"], "PASS")
        self.assertEqual(verify_witnesses([w])["witness_count"], 1)

    def test_chain_links_and_verifies_anywhere(self):
        w1 = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        w2 = sign_witness_receipt([w1], "salad-vgl-bench-r1", "cpu-epyc", 1e-13)
        chain = json.loads(json.dumps([w1, w2]))
        self.assertEqual(verify_witnesses(chain)["tamper_free"], True)

    def test_honest_fail_allowed_within_cap(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cpu-epyc", 1e-10)
        self.assertEqual(w["score_parity"]["verdict"], "FAIL")
        verify_witnesses([w])

    def test_manufactured_pass_refused(self):
        with self.assertRaises(PortabilityError):
            sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 1e-3)

    def test_non_finite_delta_refused(self):
        with self.assertRaises(PortabilityError):
            sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", float("nan"))

    def test_bool_delta_refused(self):
        with self.assertRaises(PortabilityError):
            sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", True)

    def test_unknown_backend_spec_refused(self):
        with self.assertRaises(PortabilityError):
            sign_witness_receipt([], "no-such-target", "cuda-h100", 0.0)

    def test_timing_reported_never_gates(self):
        w_fast = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0, timing={"wall_ms": 1.0})
        w_slow = sign_witness_receipt([], "salad-vgl-bench-r1", "cpu-epyc", 0.0, timing={"wall_ms": 100000.0})
        self.assertEqual(w_fast["score_parity"]["verdict"], w_slow["score_parity"]["verdict"])
        self.assertEqual(w_fast["timing_status"], "REPORTED")

    def test_timing_extra_key_refused(self):
        with self.assertRaises(PortabilityError):
            sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0, timing={"wall_ms": 1.0, "gpu_ms": 1.0})

    def test_negative_timing_refused(self):
        with self.assertRaises(PortabilityError):
            sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0, timing={"wall_ms": -1.0})

    def test_tampered_field_detected(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        w["backend"] = "cpu-epyc"
        with self.assertRaises(PortabilityError):
            verify_witnesses([w])

    def test_reordering_detected(self):
        w1 = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        w2 = sign_witness_receipt([w1], "salad-vgl-bench-r1", "cpu-epyc", 0.0)
        with self.assertRaises(PortabilityError):
            verify_witnesses([w2, w1])

    def test_extra_witness_key_detected(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        w["note"] = "added"
        with self.assertRaises(PortabilityError):
            verify_witnesses([w])

    def test_closed_witness_keys(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        self.assertEqual(set(w), set(WITNESS_KEYS))

    def test_hash_is_whole_record(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        body = dict(w)
        claimed = body.pop("hash")
        self.assertEqual(canonical_sha256(body), claimed)

    def test_cap_is_sane(self):
        self.assertGreater(SCORE_PARITY_TOL, 0)


class StrictLoadTests(unittest.TestCase):
    def setUp(self):
        register_target(target_spec())

    def test_roundtrip(self):
        w1 = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        w2 = sign_witness_receipt([w1], "salad-vgl-bench-r1", "cpu-epyc", 1e-13)
        text = json.dumps([w1, w2])
        loaded = strict_load_receipts(text)
        self.assertEqual(len(loaded), 2)

    def test_duplicate_key_refused(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        text = json.dumps([w])[:-2] + ', "backend": "cpu-epyc"}]'
        with self.assertRaises(PortabilityError):
            strict_load_receipts(text)

    def test_nan_refused(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        text = json.dumps([w]).replace("0.0", "NaN", 1)
        with self.assertRaises(PortabilityError):
            strict_load_receipts(text)

    def test_infinity_refused(self):
        w = sign_witness_receipt([], "salad-vgl-bench-r1", "cuda-h100", 0.0)
        text = json.dumps([w]).replace("0.0", "Infinity", 1)
        with self.assertRaises(PortabilityError):
            strict_load_receipts(text)


if __name__ == "__main__":
    unittest.main()