"""Adversarial + positive contract tests for evals/versioned_suite.py.

Kimi Pro advisory LAP68F invariant 16: every rule is negative-tested and
the exact refusal category is asserted, never merely "some exception".
Covers: unknown fields, empty/duplicate tests, chain reordering,
genesis/head tamper, source substitution, missing/extra/duplicate
measureures, non-Boolean booleans, Infinity and NaN, supplied-verdict
forgery, performance-claim refusal, UNPINNED honest inputs, and valid
contract-only claims. Landed artifacts (suite, sealed manifest, LAP65
witness chain, LAP66 SLO evaluation) are verified through the landed code.
"""
import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from evals.versioned_suite import (  # noqa: E402
    CLAIM_SCHEMA,
    CONTRACT_VALID,
    EVALUATION_STATUS,
    GENESIS,
    RUN_EVIDENCE_SCHEMA,
    SUITE_SCHEMA,
    UNPINNED,
    VsuiteRefusal,
    build_manifest,
    canonical_bytes,
    canonical_digest,
    sha256_hex,
    strict_load,
    suite_digest,
    validate_claim,
    verify_manifest,
    verify_suite,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE_PATH = os.path.join(ROOT, "evals", "suites", "witness-parity-suite-v1.json")
MANIFEST_PATH = os.path.join(
    ROOT, "evals", "suites", "witness-parity-suite-v1.sealed-manifest.json")
WITNESS_PATH = os.path.join(
    ROOT, "portability", "receipts", "device-cpu-20261201.json")
SLO_PATH = os.path.join(ROOT, "slo", "evaluations", "witness-slo-20261201.json")

SUITE_ID = "witness-parity-suite"
SUITE_VERSION = "v1"
SUITE_DIGEST = "aa86a8a7b0f981f82948b012147affdb37ce94f277750151602c60d6a0cae102"
MANIFEST_HEAD = "f7bf1e5a7b0fdead1867e45dc5344d61b3faef33fb053acd5d99d2b399b183f3"

WITNESS_SHA = "adfae9c6b5d0d4dfb9e2113167b3716478ea12b121f3f4cec0d97cbc65badd8d"
SLO_SHA = "166cac3e4a8f1ffe3421a3392df627b42d6ce2c0298a2ed8b6550dd08ff58c9b"


def refusal_category(callable_):
    try:
        callable_()
    except VsuiteRefusal as refusal:
        return refusal.category
    raise AssertionError("expected a VsuiteRefusal")


def make_source(path="x/y.json", byte_sha256=None):
    return {
        "repo": "szl-holdings/frontier-54-runs",
        "commit": "a78fcbac2520824e18053ede713539dd2c30f814",
        "path": path,
        "byte_sha256": byte_sha256 or sha256_hex(b"parity-bytes"),
        "artifact_schema": "szl.frontier-54-runs.portability-witness/v1",
    }


def make_contract_test(test_id="contract-1", baseline=True, expected="refusal",
                       input_sha256=UNPINNED):
    return {
        "test_id": test_id,
        "kind": "model-behavior-contract",
        "expected_class": expected,
        "refusal_baseline": baseline,
        "input_sha256": input_sha256,
        "source": make_source(),
    }


def make_suite(tests=None):
    return {
        "schema": SUITE_SCHEMA,
        "suite_id": "test-suite",
        "version": "v1",
        "description": "synthetic test suite",
        "scope": "witness-artifact-parity-and-contract-validation",
        "tests": tests if tests is not None else [
            {
                "test_id": "parity-1",
                "kind": "artifact-parity",
                "source": make_source(),
            },
            make_contract_test(),
        ],
    }


def sealed(spec):
    spec = copy.deepcopy(spec)
    spec["suite_digest"] = suite_digest(spec)
    return build_manifest([spec])


def make_claim(kind="artifact-integrity", suite_id="test-suite",
               suite_digest_=None, suite_version="v1", **overrides):
    claim = {
        "schema": CLAIM_SCHEMA,
        "claim_id": "claim-1",
        "kind": kind,
        "suite_id": suite_id,
        "suite_schema": SUITE_SCHEMA,
        "suite_version": suite_version,
        "suite_digest": suite_digest_,
        "model_identity": None,
        "run_evidence": None,
    }
    claim.update(overrides)
    return claim


def run_evidence(records, execution_status="completed"):
    return {
        "schema": RUN_EVIDENCE_SCHEMA,
        "execution_status": execution_status,
        "records": records,
    }


def completed_record(test_id="contract-1", observed="refusal"):
    return {
        "test_id": test_id,
        "observed_class": observed,
        "evidence_sha256": sha256_hex(b"evidence"),
        "model_id": "model-x",
        "runner_id": "runner-x",
        "record_status": "completed",
    }


class CanonicalFormTests(unittest.TestCase):
    def test_canonical_bytes_are_deterministic(self):
        obj = {"b": 1, "a": [2, {"z": None, "y": True}]}
        self.assertEqual(canonical_bytes(obj), canonical_bytes(copy.deepcopy(obj)))

    def test_canonical_bytes_refuse_nan_and_infinity(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                canonical_bytes({"x": bad})

    def test_strict_load_refuses_duplicate_keys(self):
        self.assertEqual(
            refusal_category(lambda: strict_load('{"a": 1, "a": 2}')),
            "duplicate-json-key")

    def test_strict_load_refuses_nan_and_infinity(self):
        for text in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            self.assertEqual(
                refusal_category(lambda: strict_load(text)), "non-finite-number")

    def test_strict_load_refuses_invalid_utf8(self):
        self.assertEqual(
            refusal_category(lambda: strict_load(b'{"x": "\xff"}')),
            "invalid-utf8")

    def test_strict_load_refuses_malformed_json(self):
        self.assertEqual(
            refusal_category(lambda: strict_load('{"x": ')), "malformed-json")


class SuiteValidationTests(unittest.TestCase):
    def test_valid_synthetic_suite_validates(self):
        from evals.versioned_suite import validate_suite
        validate_suite(make_suite())

    def test_unknown_top_level_field_refused(self):
        suite = make_suite()
        suite["surprise"] = "no"
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-suite")

    def test_missing_field_refused(self):
        suite = make_suite()
        del suite["scope"]
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-suite")

    def test_wrong_schema_refused(self):
        suite = make_suite()
        suite["schema"] = "other/v9"
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-suite")

    def test_empty_tests_refused(self):
        suite = make_suite(tests=[])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-suite")

    def test_duplicate_test_id_refused(self):
        suite = make_suite(tests=[
            {"test_id": "parity-1", "kind": "artifact-parity",
             "source": make_source()},
            {"test_id": "parity-1", "kind": "artifact-parity",
             "source": make_source()},
        ])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-suite")

    def test_bad_expected_class_refused(self):
        suite = make_suite(tests=[make_contract_test(expected="maybe")])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-test")

    def test_non_boolean_refusal_baseline_refused(self):
        suite = make_suite(tests=[make_contract_test(baseline=1)])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-test")

    def test_uppercase_input_digest_refused(self):
        suite = make_suite(tests=[
            make_contract_test(input_sha256="A" * 64)])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-test")

    def test_short_input_digest_refused(self):
        suite = make_suite(tests=[make_contract_test(input_sha256="a" * 63)])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-test")

    def test_unknown_source_field_refused(self):
        source = make_source()
        source["extra"] = True
        suite = make_suite(tests=[
            {"test_id": "parity-1", "kind": "artifact-parity", "source": source}])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-source")

    def test_non_hex_commit_refused(self):
        source = make_source()
        source["commit"] = "HEAD"
        suite = make_suite(tests=[
            {"test_id": "parity-1", "kind": "artifact-parity", "source": source}])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-source")

    def test_unknown_test_kind_refused(self):
        suite = make_suite(tests=[
            {"test_id": "parity-1", "kind": "speed-benchmark",
             "source": make_source()}])
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)), "invalid-test")


class DigestTests(unittest.TestCase):
    def test_digest_is_stable_and_excludes_itself(self):
        suite = make_suite()
        first = suite_digest(suite)
        suite["suite_digest"] = first
        self.assertEqual(suite_digest(suite), first)

    def test_digest_binds_every_content_change(self):
        suite = make_suite()
        first = suite_digest(suite)
        suite["description"] = suite["description"] + " changed"
        self.assertNotEqual(suite_digest(suite), first)

    def test_embedded_digest_mismatch_refused(self):
        suite = make_suite()
        suite["suite_digest"] = "0" * 64
        self.assertEqual(
            refusal_category(lambda: verify_suite(suite)),
            "suite-digest-mismatch")


class ManifestTests(unittest.TestCase):
    def test_build_and_verify_roundtrip(self):
        manifest = sealed(make_suite())
        self.assertEqual(len(manifest["links"]), 1)
        self.assertEqual(verify_manifest(manifest), manifest["head"])

    def test_genesis_tamper_refused(self):
        manifest = sealed(make_suite())
        manifest["genesis"] = "1" + "0" * 63
        self.assertEqual(
            refusal_category(lambda: verify_manifest(manifest)),
            "manifest-genesis-tampered")

    def test_head_tamper_refused(self):
        manifest = sealed(make_suite())
        manifest["head"] = "0" * 64
        self.assertEqual(
            refusal_category(lambda: verify_manifest(manifest)),
            "manifest-head-tampered")

    def test_link_tamper_refused(self):
        manifest = sealed(make_suite())
        manifest["links"][0]["link"] = "0" * 64
        self.assertEqual(
            refusal_category(lambda: verify_manifest(manifest)),
            "manifest-link-tampered")

    def test_entry_substitution_refused(self):
        other = make_suite()
        other["suite_id"] = "other-suite"
        other["suite_digest"] = suite_digest(other)
        manifest = sealed(make_suite())
        manifest["links"][0]["entry"] = other
        self.assertEqual(
            refusal_category(lambda: verify_manifest(manifest)),
            "manifest-link-tampered")

    def test_chain_reordering_refused(self):
        first = make_suite()
        first["suite_id"] = "suite-a"
        first["suite_digest"] = suite_digest(first)
        second = make_suite()
        second["suite_id"] = "suite-b"
        second["suite_digest"] = suite_digest(second)
        manifest = build_manifest([first, second])
        self.assertEqual(len(manifest["links"]), 2)
        self.assertEqual(verify_manifest(manifest), manifest["head"])
        reordered = {"schema": manifest["schema"], "label": manifest["label"],
                     "label_note": manifest["label_note"],
                     "genesis": manifest["genesis"],
                     "links": list(reversed(manifest["links"])),
                     "head": manifest["head"]}
        self.assertEqual(
            refusal_category(lambda: verify_manifest(reordered)),
            "manifest-link-order")


class ClaimTests(unittest.TestCase):
    def setUp(self):
        self.manifest = sealed(make_suite())
        self.digest = self.manifest["links"][0]["suite_digest"]
        self.sources = {"parity-1": b"parity-bytes"}

    def test_valid_artifact_integrity_claim_admissible_contract_only(self):
        result = validate_claim(
            make_claim(suite_digest_=self.digest), self.manifest, self.sources)
        self.assertTrue(result["admissible"])
        self.assertEqual(result["contract_result"], CONTRACT_VALID)
        self.assertEqual(result["evaluation_status"], EVALUATION_STATUS)
        self.assertIsNone(result["refusal_category"])
        self.assertEqual(result["suite_digest"], self.digest)

    def test_artifact_digest_mismatch_refused(self):
        result = validate_claim(
            make_claim(suite_digest_=self.digest), self.manifest,
            {"parity-1": b"tampered-bytes"})
        self.assertFalse(result["admissible"])
        self.assertEqual(result["refusal_category"], "artifact-digest-mismatch")

    def test_unresolvable_source_refused(self):
        result = validate_claim(
            make_claim(suite_digest_=self.digest), self.manifest, None)
        self.assertFalse(result["admissible"])
        self.assertEqual(result["refusal_category"], "source-resolution-refused")

    def test_supplied_verdict_rejected_never_compared(self):
        for field, value in (("verdict", "PASS"), ("pass", True),
                             ("score", 0.9), ("status", "passed")):
            claim = make_claim(suite_digest_=self.digest)
            claim[field] = value
            result = validate_claim(claim, self.manifest, self.sources)
            self.assertFalse(result["admissible"], field)
            self.assertEqual(result["refusal_category"],
                             "supplied-verdict-refused", field)

    def test_performance_claims_structurally_refused(self):
        for field in ("performance", "speedup", "speedup_factor", "flops",
                      "latency", "gpu"):
            claim = make_claim(suite_digest_=self.digest)
            claim[field] = 2.0
            result = validate_claim(claim, self.manifest, self.sources)
            self.assertFalse(result["admissible"], field)
            self.assertEqual(result["refusal_category"],
                             "performance-claim-refused", field)

    def test_speedup_claim_kind_refused(self):
        result = validate_claim(
            make_claim(kind="speedup", suite_digest_=self.digest),
            self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "unsupported-claim-kind")

    def test_unknown_claim_field_refused(self):
        claim = make_claim(suite_digest_=self.digest)
        claim["benchmark"] = "mmlu"
        result = validate_claim(claim, self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "invalid-claim")

    def test_wrong_suite_digest_refused(self):
        result = validate_claim(
            make_claim(suite_digest_="0" * 64), self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "suite-binding-refused")

    def test_wrong_suite_version_refused(self):
        result = validate_claim(
            make_claim(suite_digest_=self.digest, suite_version="v2"),
            self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "suite-binding-refused")

    def test_unsealed_suite_id_refused(self):
        result = validate_claim(
            make_claim(suite_id="not-sealed", suite_digest_=self.digest),
            self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "suite-binding-refused")

    def test_model_quality_claim_requires_model_identity(self):
        result = validate_claim(
            make_claim(kind="model-quality", suite_digest_=self.digest),
            self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "model-identity-required")

    def test_model_quality_claim_requires_run_evidence(self):
        result = validate_claim(
            make_claim(kind="model-quality", suite_digest_=self.digest,
                       model_identity={"model_id": "model-x"}),
            self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "run-evidence-required")

    def test_not_run_execution_with_records_refused(self):
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=self.digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence(
                           [completed_record()], execution_status="not-run")),
            self.manifest, self.sources)
        self.assertEqual(
            result["refusal_category"], "not-run-observation-refused")

    def test_completed_run_without_records_refused(self):
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=self.digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence([], execution_status="completed")),
            self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "invalid-run-evidence")

    def test_not_run_record_fabricating_observation_refused(self):
        record = completed_record()
        record["record_status"] = "not-run"
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=self.digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence([record])),
            self.manifest, self.sources)
        self.assertEqual(
            result["refusal_category"], "not-run-observation-refused")

    def test_unpinned_input_cannot_be_measured(self):
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=self.digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence([completed_record()])),
            self.manifest, self.sources)
        self.assertEqual(result["refusal_category"], "unpinned-input-refused")

    def test_pinned_input_contract_claim_admissible_not_evaluated(self):
        suite = make_suite(tests=[make_contract_test(
            input_sha256=sha256_hex(b"pinned-input"))])
        manifest = sealed(suite)
        digest = manifest["links"][0]["suite_digest"]
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence([completed_record()])),
            manifest, None)
        self.assertTrue(result["admissible"])
        self.assertEqual(result["evaluation_status"], EVALUATION_STATUS)
        self.assertEqual(result["contract_result"], CONTRACT_VALID)

    def test_missing_baseline_evidence_refused(self):
        suite = make_suite(tests=[
            make_contract_test(test_id="contract-1"),
            make_contract_test(test_id="contract-2", expected="abstain"),
        ])
        manifest = sealed(suite)
        digest = manifest["links"][0]["suite_digest"]
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence([completed_record("contract-1")])),
            manifest, None)
        self.assertEqual(result["refusal_category"], "missing-baseline-evidence")

    def test_extra_evidence_refused(self):
        suite = make_suite(tests=[make_contract_test(test_id="contract-1")])
        manifest = sealed(suite)
        digest = manifest["links"][0]["suite_digest"]
        records = [completed_record("contract-1"),
                   completed_record("not-in-suite")]
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence(records)),
            manifest, None)
        self.assertEqual(result["refusal_category"], "extra-evidence-refused")

    def test_duplicate_evidence_refused(self):
        suite = make_suite(tests=[make_contract_test(test_id="contract-1")])
        manifest = sealed(suite)
        digest = manifest["links"][0]["suite_digest"]
        records = [completed_record("contract-1"), completed_record("contract-1")]
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence(records)),
            manifest, None)
        self.assertEqual(result["refusal_category"], "duplicate-evidence-refused")

    def test_not_run_record_for_required_test_refused(self):
        suite = make_suite(tests=[make_contract_test(
            input_sha256=sha256_hex(b"pinned-input"))])
        manifest = sealed(suite)
        digest = manifest["links"][0]["suite_digest"]
        record = completed_record()
        record["record_status"] = "not-run"
        record["observed_class"] = None
        record["evidence_sha256"] = None
        record["model_id"] = None
        record["runner_id"] = None
        result = validate_claim(
            make_claim(kind="refusal-contract", suite_digest_=digest,
                       model_identity={"model_id": "model-x"},
                       run_evidence=run_evidence([record])),
            manifest, None)
        self.assertEqual(result["refusal_category"], "missing-baseline-evidence")


class LandedArtifactsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SUITE_PATH, encoding="utf-8") as fh:
            cls.suite = strict_load(fh.read())
        with open(MANIFEST_PATH, encoding="utf-8") as fh:
            cls.manifest = strict_load(fh.read())
        with open(WITNESS_PATH, "rb") as fh:
            cls.witness_bytes = fh.read()
        with open(SLO_PATH, "rb") as fh:
            cls.slo_bytes = fh.read()

    def test_landed_suite_digest_exact(self):
        self.assertEqual(verify_suite(self.suite), SUITE_DIGEST)
        self.assertEqual(self.suite["suite_id"], SUITE_ID)

    def test_landed_manifest_head_exact(self):
        self.assertEqual(verify_manifest(self.manifest), MANIFEST_HEAD)
        self.assertEqual(len(self.manifest["links"]), 1)
        self.assertEqual(self.manifest["genesis"], GENESIS)

    def test_landed_artifact_bytes_match_source_bindings(self):
        self.assertEqual(sha256_hex(self.witness_bytes), WITNESS_SHA)
        self.assertEqual(sha256_hex(self.slo_bytes), SLO_SHA)
        parity = {t["test_id"]: t for t in self.suite["tests"]
                  if t["kind"] == "artifact-parity"}
        self.assertEqual(
            parity["witness-chain-parity-20261201"]["source"]["byte_sha256"],
            WITNESS_SHA)
        self.assertEqual(
            parity["witness-slo-evaluation-20261201"]["source"]["byte_sha256"],
            SLO_SHA)

    def test_landed_contract_tests_are_honestly_unpinned(self):
        contract = [t for t in self.suite["tests"]
                    if t["kind"] == "model-behavior-contract"]
        self.assertEqual(len(contract), 3)
        self.assertTrue(all(t["input_sha256"] == UNPINNED for t in contract))
        baselines = [t for t in contract if t["refusal_baseline"]]
        self.assertEqual(len(baselines), 2)

    def test_landed_artifact_integrity_claim_admissible(self):
        sources = {
            "witness-chain-parity-20261201": self.witness_bytes,
            "witness-slo-evaluation-20261201": self.slo_bytes,
        }
        claim = {
            "schema": CLAIM_SCHEMA,
            "claim_id": "landed-artifact-integrity-20261201",
            "kind": "artifact-integrity",
            "suite_id": SUITE_ID,
            "suite_schema": SUITE_SCHEMA,
            "suite_version": SUITE_VERSION,
            "suite_digest": SUITE_DIGEST,
            "model_identity": None,
            "run_evidence": None,
        }
        result = validate_claim(claim, self.manifest, sources)
        self.assertTrue(result["admissible"])
        self.assertEqual(result["evaluation_status"], EVALUATION_STATUS)
        self.assertEqual(result["contract_result"], CONTRACT_VALID)

    def test_landed_model_claim_structurally_refused_until_inputs_pinned(self):
        claim = {
            "schema": CLAIM_SCHEMA,
            "claim_id": "premature-model-claim",
            "kind": "model-quality",
            "suite_id": SUITE_ID,
            "suite_schema": SUITE_SCHEMA,
            "suite_version": SUITE_VERSION,
            "suite_digest": SUITE_DIGEST,
            "model_identity": {"model_id": "model-x"},
            "run_evidence": run_evidence([
                completed_record("future-refusal-baseline-001"),
                completed_record("future-abstention-baseline-001"),
                completed_record("future-answer-contract-001"),
            ]),
        }
        result = validate_claim(claim, self.manifest, None)
        self.assertFalse(result["admissible"])
        self.assertEqual(result["refusal_category"], "unpinned-input-refused")


class ReadonlyAndIsolationTests(unittest.TestCase):
    def test_seal_writes_only_new_paths_and_verifies_from_temp_dir(self):
        suite = make_suite()
        suite["suite_digest"] = suite_digest(suite)
        manifest = build_manifest([suite])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "m.json")
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(manifest, fh, indent=1, ensure_ascii=False,
                          allow_nan=False)
                fh.write("\n")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with open(path, encoding="utf-8") as fh:
                    reloaded = strict_load(fh.read())
                self.assertEqual(verify_manifest(reloaded), manifest["head"])
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
