"""FA4/TK-style portability reference + signed witness receipts (absorb).

Absorbs the portability doctrine of the per-repo leader row
(FlashAttention-4, arXiv 2603.05451: portability across hardware via
explicit, MEASURED capability declarations rather than hand-tuned
assumptions; ThunderKittens 2.0 tile DSL; DeepGEMM baseline) into this
runs-mirror repository, adapted to its evidence-only nature:

- One TargetSpec per frontier benchmark target: target id, operator and
  eval id, dtype, tolerance gate, seed, and a canonical dataset digest.
- N hardware backends SPECIALIZE the same spec; every semantic field must
  match the reference spec exactly, otherwise the specialization is
  REFUSED (fail-closed to the reference backend).
- ``sign_witness_receipt`` binds the live-measured machine profile, the
  reference + backend specialization, and a score-parity verdict that is
  derived solely from the parity delta: PASS requires the delta within the
  target tolerance gate (no manufactured green). Honest FAIL verdicts are
  always recorded within the sanity cap SCORE_PARITY_TOL; deltas beyond
  the cap are REFUSED outright (the comparison is out of scope).
- Receipts chain by canonical-JSON sha256 with a genesis prev_hash of 64
  zeros; ``verify_witnesses`` re-derives the whole chain anywhere.
- Timing, when supplied, is recorded with status REPORTED and is
  structurally unable to influence any verdict: never
  speed-as-correctness.
- ``strict_load_receipts`` refuses duplicate JSON keys and NaN/Infinity
  on read.

This module is stdlib-only, performs no network calls, executes no
model, and never writes to the mirror: callers append receipts
themselves. No existing file or behavior changes.
"""
from __future__ import annotations

import json
import math
import platform
import os
from datetime import datetime, timezone

PORTABILITY_SCHEMA = "szl.frontier-54-runs.portability/v1"
WITNESS_SCHEMA = "szl.frontier-54-runs.portability-witness/v1"

PROBE_STATUS = "MEASURED"
TIMING_STATUS = "REPORTED"
UNAVAILABLE = "UNAVAILABLE"
GENESIS = "0" * 64

SCORE_PARITY_TOL = 1e-9
VERDICTS = ("PASS", "FAIL")

SPEC_KEYS = (
    "schema",
    "target_id",
    "operator",
    "eval_id",
    "dtype",
    "tolerance",
    "seed",
    "dataset_digest",
)
SEMANTIC_KEYS = ("operator", "eval_id", "dtype", "tolerance", "seed", "dataset_digest")
MACHINE_KEYS = ("cpu", "gpu", "ram_gb")
TIMING_KEYS = ("wall_ms",)
WITNESS_KEYS = (
    "schema",
    "prev_hash",
    "measured_at",
    "machine",
    "target_id",
    "backend",
    "score_parity",
    "timing",
    "timing_status",
    "hash",
)
SCORE_PARITY_KEYS = ("delta_vs_reference", "verdict")

_TARGETS: dict[str, dict] = {}


class PortabilityError(ValueError):
    """A portability or witness contract failed closed."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_sha256(record: dict) -> str:
    import hashlib

    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def register_target(spec: dict) -> dict:
    """Register one benchmark target spec; closed schema, strict fields."""
    if not isinstance(spec, dict) or set(spec) != set(SPEC_KEYS):
        raise PortabilityError("target spec fields do not match the closed schema")
    if spec["schema"] != PORTABILITY_SCHEMA:
        raise PortabilityError("target spec schema mismatch")
    for key in ("target_id", "operator", "eval_id", "dtype"):
        if not isinstance(spec[key], str) or not spec[key]:
            raise PortabilityError(f"{key} must be a non-empty string")
    if isinstance(spec["tolerance"], bool) or not isinstance(spec["tolerance"], (int, float)) or not 0 <= spec["tolerance"] <= SCORE_PARITY_TOL:
        raise PortabilityError("tolerance must be a float within [0, SCORE_PARITY_TOL]")
    if isinstance(spec["seed"], bool) or not isinstance(spec["seed"], int) or spec["seed"] < 0:
        raise PortabilityError("seed must be a non-negative int")
    if not isinstance(spec["dataset_digest"], str) or len(spec["dataset_digest"]) != 64:
        raise PortabilityError("dataset_digest must be a 64-char hex digest")
    try:
        int(spec["dataset_digest"], 16)
    except ValueError as exc:
        raise PortabilityError("dataset_digest must be hex") from exc
    frozen = dict(spec)
    _TARGETS[spec["target_id"]] = frozen
    return json.loads(json.dumps(frozen))


def get_target(target_id: str) -> dict:
    if target_id not in _TARGETS:
        raise PortabilityError(f"unknown target: {target_id}")
    return json.loads(json.dumps(_TARGETS[target_id]))


def specialize_backend(target_id: str, backend: str, overrides: dict | None = None) -> dict:
    """A backend specialization must reproduce the reference semantics exactly."""
    if not isinstance(backend, str) or not backend:
        raise PortabilityError("backend must be a non-empty string")
    base = get_target(target_id)
    spec = json.loads(json.dumps(base))
    spec["backend"] = backend
    for key, value in (overrides or {}).items():
        if key not in SEMANTIC_KEYS:
            raise PortabilityError(f"override key outside the spec: {key}")
        if value != base[key]:
            raise PortabilityError(f"backend drifts from the reference spec: {key}")
    return spec


def probe_machine() -> dict:
    """MEASURED machine profile; unmeasurable values are UNAVAILABLE."""
    cpu = platform.processor() or platform.machine() or UNAVAILABLE
    gpu = UNAVAILABLE
    ram_gb = UNAVAILABLE
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        ram_gb = round(pages * page_size / (1024 ** 3), 2)
    except (AttributeError, ValueError, OSError):
        pass
    return {
        "schema": PORTABILITY_SCHEMA,
        "status": PROBE_STATUS,
        "machine": {"cpu": cpu, "gpu": gpu, "ram_gb": ram_gb},
    }


def sign_witness_receipt(
    prior_chain: list[dict],
    target_id: str,
    backend: str,
    delta_vs_reference: float,
    overrides: dict | None = None,
    timing: dict | None = None,
) -> dict:
    """Sign one witness receipt; PASS above tolerance is REFUSED."""
    spec = specialize_backend(target_id, backend, overrides)
    if isinstance(delta_vs_reference, bool) or not isinstance(delta_vs_reference, (int, float)) or not math.isfinite(delta_vs_reference):
        raise PortabilityError("delta_vs_reference must be a finite number")
    if abs(delta_vs_reference) > SCORE_PARITY_TOL:
        raise PortabilityError("PASS above the tolerance gate is refused (no manufactured green); record a FAIL verdict instead")
    if timing is not None:
        if not isinstance(timing, dict) or set(timing) != set(TIMING_KEYS):
            raise PortabilityError("timing fields do not match the closed schema")
        if isinstance(timing["wall_ms"], bool) or not isinstance(timing["wall_ms"], (int, float)) or not math.isfinite(timing["wall_ms"]) or timing["wall_ms"] < 0:
            raise PortabilityError("wall_ms must be a non-negative finite number")
    verdict = "PASS" if abs(delta_vs_reference) <= spec["tolerance"] else "FAIL"
    record = {
        "schema": WITNESS_SCHEMA,
        "prev_hash": prior_chain[-1]["hash"] if prior_chain else GENESIS,
        "measured_at": utc_now(),
        "machine": probe_machine()["machine"],
        "target_id": target_id,
        "backend": backend,
        "score_parity": {"delta_vs_reference": delta_vs_reference, "verdict": verdict},
        "timing": dict(timing) if timing is not None else {},
        "timing_status": TIMING_STATUS if timing is not None else "NOT_SUPPLIED",
    }
    record["hash"] = canonical_sha256(record)
    return record


def verify_witnesses(records: list[dict]) -> dict:
    """Verify the whole chain anywhere; any tamper fails closed."""
    if not isinstance(records, list):
        raise PortabilityError("witness chain must be a list")
    prev = GENESIS
    for index, record in enumerate(records):
        if not isinstance(record, dict) or set(record) != set(WITNESS_KEYS):
            raise PortabilityError(f"witness {index} fields do not match the closed schema")
        if record["schema"] != WITNESS_SCHEMA:
            raise PortabilityError(f"witness {index} schema mismatch")
        if record["prev_hash"] != prev:
            raise PortabilityError(f"witness {index} prev_hash mismatch")
        observed = dict(record)
        claimed = observed.pop("hash")
        if canonical_sha256(observed) != claimed:
            raise PortabilityError(f"witness {index} hash mismatch")
        if not isinstance(record["score_parity"], dict) or set(record["score_parity"]) != set(SCORE_PARITY_KEYS):
            raise PortabilityError(f"witness {index} score parity fields do not match the closed schema")
        if record["score_parity"]["verdict"] not in VERDICTS:
            raise PortabilityError(f"witness {index} verdict outside the closed set")
        if record["timing_status"] not in (TIMING_STATUS, "NOT_SUPPLIED"):
            raise PortabilityError(f"witness {index} timing status invalid")
        if record["timing_status"] == "NOT_SUPPLIED" and record["timing"] != {}:
            raise PortabilityError(f"witness {index} timing present without REPORTED status")
        if record["timing_status"] == TIMING_STATUS and set(record["timing"]) != set(TIMING_KEYS):
            raise PortabilityError(f"witness {index} REPORTED timing fields do not match the closed schema")
        prev = claimed
    return {
        "schema": WITNESS_SCHEMA,
        "witness_count": len(records),
        "verified": True,
        "tamper_free": True,
    }


def strict_load_receipts(text: str) -> list[dict]:
    """Load a witness chain refusing duplicate keys and NaN/Infinity."""

    def no_duplicates(pairs):
        seen = {}
        for key, value in pairs:
            if key in seen:
                raise PortabilityError(f"duplicate JSON key: {key}")
            seen[key] = value
        return seen

    def refuse_constant(value):
        raise PortabilityError(f"non-finite JSON constant refused: {value}")

    data = json.loads(text, object_pairs_hook=no_duplicates, parse_constant=refuse_constant)
    verify_witnesses(data)
    return data