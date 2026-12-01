"""Landed signed witness receipts verify anywhere (FA4/TK portability contract).

The receipts file and the target specs it references are landed evidence:
the chain must re-verify on any machine, and every verdict must be
derivable from its measured delta under the landed tolerance gate.
"""
import json
import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from portability.reference import (  # noqa: E402
    SCORE_PARITY_TOL,
    PortabilityError,
    register_target,
    specialize_backend,
    strict_load_receipts,
    verify_witnesses,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS_PATH = os.path.join(ROOT, "portability", "targets-20261201.json")
RECEIPTS_PATH = os.path.join(ROOT, "portability", "receipts", "device-cpu-20261201.json")
EXPECTED_BACKENDS = {"win64-cpython312-kahan", "win64-cpython312-naive-ltr"}


def _targets():
    with open(TARGETS_PATH, "r", encoding="utf-8") as f:
        return {spec["target_id"]: spec for spec in json.load(f)}


def _register_all():
    for spec in _targets().values():
        register_target(dict(spec))


def _records():
    with open(RECEIPTS_PATH, "r", encoding="utf-8") as f:
        return strict_load_receipts(f.read())


class LandedWitnessReceipts(unittest.TestCase):
    def test_landed_targets_register_under_the_closed_schema(self):
        for spec in _targets().values():
            registered = register_target(dict(spec))
            self.assertLessEqual(registered["tolerance"], SCORE_PARITY_TOL)

    def test_landed_chain_verifies_anywhere(self):
        records = _records()
        report = verify_witnesses(records)
        self.assertTrue(report["verified"])
        self.assertTrue(report["tamper_free"])
        self.assertEqual(report["witness_count"], len(records))
        self.assertGreaterEqual(len(records), 5)

    def test_every_verdict_derives_from_its_measured_delta(self):
        targets = _targets()
        for record in _records():
            delta = record["score_parity"]["delta_vs_reference"]
            tolerance = targets[record["target_id"]]["tolerance"]
            expected = "PASS" if abs(delta) <= tolerance else "FAIL"
            self.assertEqual(record["score_parity"]["verdict"], expected)
            self.assertLessEqual(abs(delta), SCORE_PARITY_TOL)

    def test_witnesses_cover_every_landed_target(self):
        targets = _targets()
        seen = {record["target_id"] for record in _records()}
        self.assertEqual(seen, set(targets))

    def test_every_witness_gates_on_the_same_tolerance(self):
        tolerances = {spec["tolerance"] for spec in _targets().values()}
        self.assertEqual(len(tolerances), 1)
        self.assertLessEqual(tolerances.pop(), SCORE_PARITY_TOL)

    def test_landed_chain_shape_is_pinned(self):
        # Honest contract boundary: a tail-truncated prefix chain still
        # verifies in isolation (append-only chains detect tamper and
        # reorder, not truncation); the exact count pin below is the
        # anti-truncation gate for this landed file, and the externally
        # published chain hash is the durable reference.
        records = _records()
        per_target = {}
        for record in records:
            per_target.setdefault(record["target_id"], set()).add(record["backend"])
        self.assertEqual(len(records), 2 * len(_targets()))
        for target_id, backends in per_target.items():
            self.assertEqual(backends, EXPECTED_BACKENDS)

    def test_timing_is_reported_and_never_gates(self):
        for record in _records():
            if record["timing_status"] == "REPORTED":
                self.assertEqual(set(record["timing"]), {"wall_ms"})
            else:
                self.assertEqual(record["timing_status"], "NOT_SUPPLIED")
                self.assertEqual(record["timing"], {})

    def test_machine_profile_is_honest(self):
        for record in _records():
            machine = record["machine"]
            self.assertEqual(set(machine), {"cpu", "gpu", "ram_gb"})

    def test_tampered_delta_fails_closed(self):
        records = _records()
        tampered = json.loads(json.dumps(records))
        tampered[0]["score_parity"]["delta_vs_reference"] = 0.5
        with self.assertRaises(PortabilityError):
            verify_witnesses(tampered)

    def test_replaced_hash_fails_closed(self):
        records = _records()
        tampered = json.loads(json.dumps(records))
        tampered[-1]["hash"] = "0" * 64
        with self.assertRaises(PortabilityError):
            verify_witnesses(tampered)

    def test_dropped_head_witness_fails_closed(self):
        records = _records()
        if len(records) < 2:
            self.skipTest("chain too short")
        tampered = json.loads(json.dumps(records))[1:]
        with self.assertRaises(PortabilityError):
            verify_witnesses(tampered)

    def test_backend_specialization_cannot_drift(self):
        _register_all()
        targets = _targets()
        record = _records()[0]
        target_id = record["target_id"]
        spec = specialize_backend(target_id, "any-backend-name")
        self.assertEqual(spec["operator"], targets[target_id]["operator"])
        with self.assertRaises(PortabilityError):
            specialize_backend(target_id, "drifting-backend", {"seed": targets[target_id]["seed"] + 1})


if __name__ == "__main__":
    unittest.main()