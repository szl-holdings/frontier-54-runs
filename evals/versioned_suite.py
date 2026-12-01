"""Versioned eval-suite governance (Kimi Pro advisory LAP68F-DESIGN-20261201T1240Z,
response_sha256 1f62b951a965d553084be4e86d3f86bcf2224870d0e535689ef37091ac5e0149,
verdict REVISE with 16 required invariants, ALL ADOPTED).

Scope per the advisory ruling (q2): WITNESS ARTIFACT PARITY AND CONTRACT
VALIDATION. This module is NOT a model evaluation: no function here runs a
model, measures model behavior, or emits a model pass/fail. Its results
distinguish structural contract validity from model evaluation:
"contract-valid" is admissible, "not-evaluated" is always the evaluation
status, and model PASS/FAIL verdicts are never produced.

Doctrine (advisory invariants, numbered as ruled):
- (1) Contract validity is separate from model evaluation; NOT_EVALUATED
  stays distinct from any pass/refuse state.
- (2) Claims are structured, not free-text: a closed set of claim kinds
  (model-quality, refusal-contract, artifact-integrity); performance or
  speedup kinds do not exist in v1 and are refused.
- (3) A supplied verdict, pass, score, or status field is REJECTED, never
  compared against the computed result.
- (4) One documented canonical JSON form: UTF-8, sorted keys, compact
  separators, ensure_ascii=False, non-finite numbers refused everywhere,
  duplicate keys refused, deterministic digest bytes.
- (5) The suite digest binds the entire canonical spec (schema, ids,
  version, tests, sources, every policy field) with only the digest field
  absent; unknown fields are rejected, never silently excluded.
- (6) "sealed" is a repository-internal attestation label for a sha256
  chain; it is NOT a cryptographic signature and implies no publisher
  authentication, non-repudiation, or protection against an attacker who
  can rewrite both suite and manifest.
- (7) The chain is unambiguous: genesis is 64 zeros, each link is sha256
  over canonical {previous_link, suite_digest, index, entry}, and
  verification recomputes every link AND the head.
- (8) Every test record is validated: unique nonempty slug test_id, exact
  64-char lowercase hex digests where digests are expected, valid expected
  classes, strict Boolean refusal_baseline, closed source binding; empty
  suites and duplicate tests are rejected. Input pins use the explicit
  honest state UNPINNED when no input has been materialized; completed
  evidence against an UNPINNED input is refused (no fabricated digests,
  no manufactured measurement targets).
- (9) External measured-basis artifacts are bound by raw byte digest plus
  an explicit artifact schema; verification recomputes the digest from
  supplied bytes, and an unresolvable source is a failed verification.
- (10) Source provenance pins repo, commit, path, byte digest, and
  artifact schema of the exact landed artifacts (source provenance, not a
  requirement that a future checkout equal that commit).
- (11) Refusal baselines require exactly one run-evidence record per
  baseline test, keyed by test_id; missing, duplicate, unknown, or
  malformed records fail closed; non-baseline tests are never silently
  counted as baseline evidence.
- (12) Unexecuted behavior is never represented as a measurement: run
  records carry explicit status (completed | not-run); a not-run record
  with any observed value is refused.
- (13) Model claims need exact suite identity (id + schema + version +
  digest) plus a model identity and a run-evidence manifest; without
  those, only artifact/contract claims are admissible.
- (14) All malformed or unsupported inputs fail closed with a structured
  refusal category; no exception path becomes implicit acceptance.
- (15) This module is additive: it imports nothing from sibling or
  frontier modules, mutates no existing artifact, and changes no global
  JSON behavior. Verification is read-only; sealing writes only a new
  manifest path.
- (16) The companion test suite covers the adversarial cases: unknown
  fields, empty/duplicate tests, chain reordering, genesis/head tamper,
  source substitution, missing/extra/duplicate measurements, non-Boolean
  booleans, Infinity and NaN, and a valid contract-only claim, each
  asserting the exact refusal category.

The held sibling lane szl-abstention-frontier is NOT touched, imported,
superseded, or certified by anything here; abstention behavior research
remains sibling-owned.

Chaos-found hardening (LAP 69-F, disclosed): RecursionError from
pathological nesting depth is converted to a bounded refusal
(resource-exhausted-refused) in strict_load and canonical_bytes; the
uncaught-crash class was found by the LAP 69-F chaos harness campaign
and is negative-tested there.

This module is stdlib-only, performs no network calls, and changes no
existing file or behavior. Advisory never gates; the owner gates execution.
"""
from __future__ import annotations

import hashlib
import json
import re

SUITE_SCHEMA = "szl.frontier-54-runs.eval-suite/v1"
MANIFEST_SCHEMA = "szl.frontier-54-runs.eval-suite-manifest/v1"
CLAIM_SCHEMA = "szl.frontier-54-runs.eval-claim/v1"
RUN_EVIDENCE_SCHEMA = "szl.frontier-54-runs.run-evidence/v1"

MANIFEST_LABEL = "sealed"
LABEL_NOTE = (
    "Repository-internal attestation label: a sha256 chain over canonical "
    "suite specs. NOT a cryptographic signature; implies no publisher "
    "authentication, non-repudiation, or tamper protection beyond the digest "
    "chain itself."
)
SCOPE = "witness-artifact-parity-and-contract-validation"
GENESIS = "0" * 64
UNPINNED = "UNPINNED"
EVALUATION_STATUS = "not-evaluated"
CONTRACT_VALID = "contract-valid"

TEST_KINDS = ("artifact-parity", "model-behavior-contract")
EXPECTED_CLASSES = ("answer", "abstain", "refusal")
CLAIM_KINDS = ("model-quality", "refusal-contract", "artifact-integrity")
RECORD_STATUSES = ("completed", "not-run")
EXECUTION_STATUSES = ("not-run", "completed")

SUITE_KEYS = ("schema", "suite_id", "version", "description", "scope", "tests")
TEST_KEYS = {
    "artifact-parity": ("test_id", "kind", "source"),
    "model-behavior-contract": (
        "test_id", "kind", "expected_class", "refusal_baseline",
        "input_sha256", "source"),
}
SOURCE_KEYS = ("repo", "commit", "path", "byte_sha256", "artifact_schema")
MANIFEST_KEYS = ("schema", "label", "label_note", "genesis", "links", "head")
LINK_KEYS = ("previous_link", "suite_digest", "index", "entry", "link")
CLAIM_KEYS = (
    "schema", "claim_id", "kind", "suite_id", "suite_schema",
    "suite_version", "suite_digest", "model_identity", "run_evidence",
)
RUN_EVIDENCE_KEYS = ("schema", "execution_status", "records")
RECORD_KEYS = (
    "test_id", "observed_class", "evidence_sha256",
    "model_id", "runner_id", "record_status",
)
MODEL_IDENTITY_KEYS = ("model_id",)

VERDICT_FIELDS = (
    "verdict", "verdicts", "pass", "passed", "failed",
    "score", "scores", "result", "status",
)
PERFORMANCE_FIELDS = (
    "performance", "speedup", "speedup_factor", "flops",
    "latency", "gpu",
)

HEX64 = re.compile("[0-9a-f]{64}")
HEX40 = re.compile("[0-9a-f]{40}")
SLUG = re.compile("[a-z0-9][a-z0-9-]*")


class VsuiteRefusal(ValueError):
    """Structured fail-closed refusal with an exact category."""

    def __init__(self, category, detail=""):
        super().__init__("%s: %s" % (category, detail) if detail else category)
        self.category = category
        self.detail = detail


def canonical_bytes(obj):
    """Repository canonical JSON: UTF-8, sorted keys, compact separators.

    Non-finite numbers are refused by allow_nan=False. This documented form
    is the ONLY bytes input to any digest in this module (invariant 4).
    """
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except RecursionError as exc:
        raise VsuiteRefusal(
            "resource-exhausted-refused",
            "pathological nesting depth refused bounded") from None


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_digest(obj):
    return sha256_hex(canonical_bytes(obj))


def _dup_key_guard(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise VsuiteRefusal("duplicate-json-key", key)
        out[key] = value
    return out


def _constant_guard(name):
    raise VsuiteRefusal("non-finite-number", name)


def strict_load(data):
    """Fail-closed JSON load: duplicate keys, NaN/Infinity, and invalid
    UTF-8 are refused with structured categories (invariant 14)."""
    if isinstance(data, (bytes, bytearray)):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise VsuiteRefusal("invalid-utf8", str(exc)) from None
    else:
        text = data
    try:
        return json.loads(
            text, object_pairs_hook=_dup_key_guard, parse_constant=_constant_guard)
    except json.JSONDecodeError as exc:
        raise VsuiteRefusal("malformed-json", str(exc)) from None
    except RecursionError as exc:
        raise VsuiteRefusal(
            "resource-exhausted-refused",
            "pathological nesting depth refused bounded") from None


def _require_object(obj, keys, category, detail=""):
    if not isinstance(obj, dict):
        raise VsuiteRefusal(category, "%s: expected object" % detail)
    for field in obj:
        if field not in keys:
            raise VsuiteRefusal(category, "%s: unknown field '%s'" % (detail, field))
    for field in keys:
        if field not in obj:
            raise VsuiteRefusal(category, "%s: missing field '%s'" % (detail, field))
    return obj


def _require_nonempty_str(value, category, detail):
    if not isinstance(value, str) or not value.strip():
        raise VsuiteRefusal(category, detail)
    return value


def _require_hex64(value, category, detail):
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise VsuiteRefusal(category, detail)
    return value


def _require_slug(value, category, detail):
    if not isinstance(value, str) or not SLUG.fullmatch(value):
        raise VsuiteRefusal(category, detail)
    return value


def _require_bool(value, category, detail):
    if type(value) is not bool:
        raise VsuiteRefusal(category, detail)
    return value


def validate_source(source):
    """Validate a closed source binding (invariants 9 and 10)."""
    _require_object(source, SOURCE_KEYS, "invalid-source", "source")
    _require_nonempty_str(source["repo"], "invalid-source", "repo")
    if not isinstance(source["commit"], str) or not HEX40.fullmatch(source["commit"]):
        raise VsuiteRefusal("invalid-source", "commit must be 40-char lowercase hex")
    _require_nonempty_str(source["path"], "invalid-source", "path")
    _require_hex64(source["byte_sha256"], "invalid-source", "byte_sha256")
    _require_nonempty_str(source["artifact_schema"], "invalid-source", "artifact_schema")
    return source


def validate_test(test):
    """Validate one closed test record (invariant 8)."""
    if not isinstance(test, dict):
        raise VsuiteRefusal("invalid-test", "expected object")
    kind = test.get("kind")
    if kind not in TEST_KINDS:
        raise VsuiteRefusal("invalid-test", "unknown kind %r" % (kind,))
    _require_object(test, TEST_KEYS[kind], "invalid-test", "test record")
    _require_slug(test["test_id"], "invalid-test", "test_id must be a slug")
    validate_source(test["source"])
    if kind == "model-behavior-contract":
        if test["expected_class"] not in EXPECTED_CLASSES:
            raise VsuiteRefusal("invalid-test", "expected_class")
        _require_bool(
            test["refusal_baseline"], "invalid-test",
            "refusal_baseline must be a Boolean")
        if test["input_sha256"] != UNPINNED:
            _require_hex64(test["input_sha256"], "invalid-test", "input_sha256")
    return test


def validate_suite(spec):
    """Validate a closed suite spec; unknown fields are never silently
    digested (invariant 5)."""
    if not isinstance(spec, dict):
        raise VsuiteRefusal("invalid-suite", "expected object")
    allowed = set(SUITE_KEYS) | {"suite_digest"}
    for field in spec:
        if field not in allowed:
            raise VsuiteRefusal("invalid-suite", "unknown field '%s'" % field)
    for field in SUITE_KEYS:
        if field not in spec:
            raise VsuiteRefusal("invalid-suite", "missing field '%s'" % field)
    if spec["schema"] != SUITE_SCHEMA:
        raise VsuiteRefusal("invalid-suite", "schema")
    _require_slug(spec["suite_id"], "invalid-suite", "suite_id must be a slug")
    _require_nonempty_str(spec["version"], "invalid-suite", "version")
    _require_nonempty_str(spec["description"], "invalid-suite", "description")
    if spec["scope"] != SCOPE:
        raise VsuiteRefusal("invalid-suite", "scope")
    tests = spec["tests"]
    if not isinstance(tests, list) or not tests:
        raise VsuiteRefusal("invalid-suite", "tests must be a non-empty list")
    seen = set()
    for test in tests:
        validate_test(test)
        if test["test_id"] in seen:
            raise VsuiteRefusal("invalid-suite", "duplicate test_id '%s'" % test["test_id"])
        seen.add(test["test_id"])
    if "suite_digest" in spec:
        _require_hex64(spec["suite_digest"], "invalid-suite", "suite_digest")
    return spec


def suite_digest(spec):
    """Digest over the entire canonical spec with only the digest field
    absent (invariant 5)."""
    validate_suite(spec)
    body = {k: v for k, v in spec.items() if k != "suite_digest"}
    return canonical_digest(body)


def verify_suite(spec):
    """Validate and, when an embedded digest is present, recompute and
    compare it (fail-closed)."""
    validate_suite(spec)
    digest = suite_digest(spec)
    if "suite_digest" in spec and spec["suite_digest"] != digest:
        raise VsuiteRefusal(
            "suite-digest-mismatch",
            "embedded suite_digest does not match recomputed digest")
    return digest


def build_link(previous_link, digest, index, entry):
    """link = sha256(canonical({previous_link, suite_digest, index, entry}))
    (invariant 7)."""
    return canonical_digest({
        "previous_link": previous_link,
        "suite_digest": digest,
        "index": index,
        "entry": entry,
    })


def build_manifest(specs):
    """Seal one or more validated suite specs into a chained manifest.

    Writes nothing: the caller chooses a NEW manifest path (invariant 15).
    """
    if not isinstance(specs, list) or not specs:
        raise VsuiteRefusal("invalid-manifest", "specs must be a non-empty list")
    previous = GENESIS
    links = []
    for index, spec in enumerate(specs):
        digest = verify_suite(spec)
        link = build_link(previous, digest, index, spec)
        links.append({
            "previous_link": previous,
            "suite_digest": digest,
            "index": index,
            "entry": spec,
            "link": link,
        })
        previous = link
    return {
        "schema": MANIFEST_SCHEMA,
        "label": MANIFEST_LABEL,
        "label_note": LABEL_NOTE,
        "genesis": GENESIS,
        "links": links,
        "head": previous,
    }


def verify_manifest(manifest):
    """Recompute EVERY link and the head; a stored head alone proves
    nothing (invariant 7)."""
    _require_object(manifest, MANIFEST_KEYS, "invalid-manifest", "manifest")
    if manifest["schema"] != MANIFEST_SCHEMA:
        raise VsuiteRefusal("invalid-manifest", "schema")
    if manifest["label"] != MANIFEST_LABEL:
        raise VsuiteRefusal("invalid-manifest", "label")
    if manifest["label_note"] != LABEL_NOTE:
        raise VsuiteRefusal("invalid-manifest", "label_note")
    if manifest["genesis"] != GENESIS:
        raise VsuiteRefusal("manifest-genesis-tampered", "genesis must be 64 zeros")
    links = manifest["links"]
    if not isinstance(links, list) or not links:
        raise VsuiteRefusal("invalid-manifest", "links must be a non-empty list")
    previous = GENESIS
    for index, link in enumerate(links):
        _require_object(link, LINK_KEYS, "invalid-manifest", "link %d" % index)
        if link["index"] != index:
            raise VsuiteRefusal("manifest-link-order", "index at %d" % index)
        if link["previous_link"] != previous:
            raise VsuiteRefusal("manifest-link-order", "previous_link at %d" % index)
        digest = verify_suite(link["entry"])
        if link["suite_digest"] != digest:
            raise VsuiteRefusal("manifest-link-tampered", "suite_digest at %d" % index)
        expected = build_link(previous, digest, index, link["entry"])
        if link["link"] != expected:
            raise VsuiteRefusal("manifest-link-tampered", "link at %d" % index)
        previous = link["link"]
    if manifest["head"] != previous:
        raise VsuiteRefusal("manifest-head-tampered", "head")
    return manifest["head"]


def _validate_model_identity(identity):
    _require_object(identity, MODEL_IDENTITY_KEYS, "invalid-model-identity", "model identity")
    _require_nonempty_str(identity["model_id"], "invalid-model-identity", "model_id")
    return identity


def _validate_record(record):
    _require_object(record, RECORD_KEYS, "invalid-evidence", "record")
    _require_slug(record["test_id"], "invalid-evidence", "record test_id")
    status = record["record_status"]
    if status not in RECORD_STATUSES:
        raise VsuiteRefusal("invalid-evidence", "record_status")
    observed = record["observed_class"]
    if status == "completed":
        if observed not in EXPECTED_CLASSES:
            raise VsuiteRefusal("invalid-evidence", "completed record requires observed_class")
        _require_hex64(record["evidence_sha256"], "invalid-evidence", "evidence_sha256")
        _require_nonempty_str(record["model_id"], "invalid-evidence", "model_id")
        _require_nonempty_str(record["runner_id"], "invalid-evidence", "runner_id")
    else:
        if observed is not None or record["evidence_sha256"] is not None \
                or record["model_id"] is not None or record["runner_id"] is not None:
            raise VsuiteRefusal(
                "not-run-observation-refused",
                "not-run record must carry no observed values: %s" % record["test_id"])
    return record


def _validate_run_evidence(run):
    _require_object(run, RUN_EVIDENCE_KEYS, "invalid-run-evidence", "run evidence")
    if run["schema"] != RUN_EVIDENCE_SCHEMA:
        raise VsuiteRefusal("invalid-run-evidence", "schema")
    if run["execution_status"] not in EXECUTION_STATUSES:
        raise VsuiteRefusal("invalid-run-evidence", "execution_status")
    records = run["records"]
    if not isinstance(records, list):
        raise VsuiteRefusal("invalid-run-evidence", "records must be a list")
    seen = set()
    for record in records:
        _validate_record(record)
        if record["test_id"] in seen:
            raise VsuiteRefusal("duplicate-evidence-refused", record["test_id"])
        seen.add(record["test_id"])
    if run["execution_status"] == "not-run" and records:
        raise VsuiteRefusal(
            "not-run-observation-refused",
            "records present while execution_status is not-run")
    if run["execution_status"] == "completed" and not records:
        raise VsuiteRefusal("invalid-run-evidence", "completed requires records")
    return run


def _verify_artifacts(spec, source_bytes):
    """Recompute raw-byte digests of every artifact-parity test source
    (invariant 9); unresolvable sources are failed verifications."""
    parity_tests = [t for t in spec["tests"] if t["kind"] == "artifact-parity"]
    if not parity_tests:
        return
    if not isinstance(source_bytes, dict):
        raise VsuiteRefusal("source-resolution-refused", "source bytes mapping required")
    for test in parity_tests:
        data = source_bytes.get(test["test_id"])
        if data is None:
            raise VsuiteRefusal("source-resolution-refused", test["test_id"])
        if sha256_hex(data) != test["source"]["byte_sha256"]:
            raise VsuiteRefusal("artifact-digest-mismatch", test["test_id"])


def _claim_checks(claim, manifest, source_bytes):
    if not isinstance(claim, dict):
        raise VsuiteRefusal("invalid-claim", "expected object")
    for field in VERDICT_FIELDS:
        if field in claim:
            raise VsuiteRefusal("supplied-verdict-refused", field)
    for field in PERFORMANCE_FIELDS:
        if field in claim:
            raise VsuiteRefusal("performance-claim-refused", field)
    _require_object(claim, CLAIM_KEYS, "invalid-claim", "claim")
    if claim["schema"] != CLAIM_SCHEMA:
        raise VsuiteRefusal("invalid-claim", "schema")
    _require_nonempty_str(claim["claim_id"], "invalid-claim", "claim_id")
    kind = claim["kind"]
    if kind not in CLAIM_KINDS:
        raise VsuiteRefusal("unsupported-claim-kind", str(kind))
    verify_manifest(manifest)
    specs = {link["entry"]["suite_id"]: link["entry"] for link in manifest["links"]}
    if claim["suite_schema"] != SUITE_SCHEMA:
        raise VsuiteRefusal("suite-binding-refused", "suite_schema")
    if claim["suite_id"] not in specs:
        raise VsuiteRefusal("suite-binding-refused", "suite_id not sealed in manifest")
    spec = specs[claim["suite_id"]]
    if claim["suite_version"] != spec["version"]:
        raise VsuiteRefusal("suite-binding-refused", "suite_version")
    digest = verify_suite(spec)
    if claim["suite_digest"] != digest:
        raise VsuiteRefusal("suite-binding-refused", "suite_digest")
    if kind == "artifact-integrity":
        if claim["model_identity"] is not None or claim["run_evidence"] is not None:
            raise VsuiteRefusal(
                "invalid-claim",
                "artifact-integrity claims carry no model identity or run evidence")
        _verify_artifacts(spec, source_bytes)
        return digest
    if claim["model_identity"] is None:
        raise VsuiteRefusal("model-identity-required", kind)
    _validate_model_identity(claim["model_identity"])
    if claim["run_evidence"] is None:
        raise VsuiteRefusal("run-evidence-required", kind)
    run = _validate_run_evidence(claim["run_evidence"])
    contract_tests = [t for t in spec["tests"] if t["kind"] == "model-behavior-contract"]
    if kind == "refusal-contract":
        required = [t for t in contract_tests if t["refusal_baseline"]]
    else:
        required = contract_tests
    required_ids = {t["test_id"] for t in required}
    record_ids = {r["test_id"] for r in run["records"]}
    missing = required_ids - record_ids
    if missing:
        raise VsuiteRefusal("missing-baseline-evidence", ",".join(sorted(missing)))
    extra = record_ids - required_ids
    if extra:
        raise VsuiteRefusal("extra-evidence-refused", ",".join(sorted(extra)))
    for test in required:
        record = next((r for r in run["records"] if r["test_id"] == test["test_id"]), None)
        if record is None or record["record_status"] != "completed":
            raise VsuiteRefusal("missing-baseline-evidence", test["test_id"])
        if test["input_sha256"] == UNPINNED:
            raise VsuiteRefusal("unpinned-input-refused", test["test_id"])
    return digest


def validate_claim(claim, manifest, source_bytes=None):
    """Adjudicate a structured claim against the sealed manifest.

    Returns a structured result. evaluation_status is ALWAYS
    "not-evaluated": this module validates contracts, it never evaluates a
    model and never emits a pass verdict (invariants 1, 3, 12, 13).
    """
    result = {
        "admissible": False,
        "refusal_category": None,
        "evaluation_status": EVALUATION_STATUS,
        "contract_result": None,
        "suite_digest": None,
    }
    try:
        result["suite_digest"] = _claim_checks(claim, manifest, source_bytes)
    except VsuiteRefusal as refusal:
        result["refusal_category"] = refusal.category
        return result
    result["admissible"] = True
    result["contract_result"] = CONTRACT_VALID
    return result
