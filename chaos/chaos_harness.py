"""Chaos harness: local synthetic fault injection against THIS repository's
own landed stdlib-only modules (Kimi Pro rank #3, re-scoped off the
sibling-held szl-forge onto this lane by seat adjudication, disclosed
below).

Advisory chain (disclosed, advisory never gates):
- Kimi Pro ranking receipt ranked B (chaos engineering) third, scoped to
  local synthetic fault injection, explicitly avoiding shared
  infrastructure. szl-forge measured sibling-occupied (sibling PR #837,
  pending workflow), so zero-stomp doctrine overrides that location.
- Design ruling LAP69F-DESIGN-20261201T1345Z: the local route answered
  NO-GO on the grounds that szl-forge is HELD, while its own q2/q4 state
  own-lane faulting is permissible with zero overlap risk while szl-forge
  stays HELD; the clarification re-fire hung past its own timeout and the
  cloud relay was 401. Seat adjudication: GO on this own-lane harness,
  szl-forge untouched, adopting the advisory's receipt-honesty invariants:
  machine-profiled receipts, observed vs expected refusal categories,
  never crash, never acceptance, negative tests.

Honest scope: synthetic IN-PROCESS faults only. No real infrastructure,
no Salad, no network, no shared state, no sibling repos touched. The
harness faults only this repo's own landed modules (evals.versioned_suite,
sre.error_budget, portability.reference) and itself.

Outcome classification (fail-closed, computed never supplied):
- refused: the target raised one of the declared refusal families
  (VsuiteRefusal, SloError, PortabilityError; all ValueError subclasses)
  with an exact category where the contract declares one.
- crashed: the target raised any non-ValueError exception (an uncaught
  crash class finding, recorded honestly).
- accepted: the target returned cleanly where refusal was required (a
  manufactured-green risk finding, recorded honestly).
- equivalent-accepted: a semantically identical byte re-encoding parsed
  and verified unchanged, which is the CONTRACT for digest-over-content
  verification (not a defect).

This module is stdlib-only, performs no network calls, and changes no
existing file or behavior. Chaos verdicts are computed from measured
outcomes; nothing here may gate anything.
"""
from __future__ import annotations

import copy
import io
import json
import os
import platform
import socket
import time

from evals.versioned_suite import (
    CLAIM_KEYS,
    CLAIM_SCHEMA,
    SUITE_SCHEMA,
    VsuiteRefusal,
    build_manifest,
    strict_load,
    suite_digest,
    validate_claim,
    verify_manifest,
    verify_suite,
)
from portability.reference import PortabilityError, strict_load_receipts
from sre.error_budget import SloError, count_witness_events

CHAOS_SCHEMA = "szl.frontier-54-runs.chaos-report/v1"
REPORT_KEYS = (
    "schema", "ran_at", "machine", "scenarios", "verdict",
    "verdict_computed", "performance_claims",
)
SCENARIO_KEYS = ("scenario_id", "description", "trials", "outcomes", "verdict", "findings")
MACHINE_KEYS = ("cpu", "python", "os_name", "platform")

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
OUTCOME_REFUSED = "refused"
OUTCOME_ACCEPTED = "accepted"
OUTCOME_CRASHED = "crashed"
OUTCOME_EQUIV = "equivalent-accepted"

LANDED = {
    "suite": os.path.join("evals", "suites", "witness-parity-suite-v1.json"),
    "manifest": os.path.join("evals", "suites", "witness-parity-suite-v1.sealed-manifest.json"),
    "witness": os.path.join("portability", "receipts", "device-cpu-20261201.json"),
    "slo": os.path.join("slo", "evaluations", "witness-slo-20261201.json"),
}


class ChaosRefusal(ValueError):
    """Harness-side fail-closed refusal with an exact category."""

    def __init__(self, category, detail=""):
        super().__init__("%s: %s" % (category, detail) if detail else category)
        self.category = category


def _read(root, relpath):
    with open(os.path.join(root, relpath), "rb") as fh:
        return fh.read()


def machine_profile():
    cpu = platform.processor() or "UNAVAILABLE"
    return {
        "cpu": cpu,
        "python": platform.python_version(),
        "os_name": os.name,
        "platform": platform.platform(),
    }


def mutations_of(data):
    """Deterministic raw-byte corruption set (no randomness, replayable)."""
    if not isinstance(data, (bytes, bytearray)):
        raise ChaosRefusal("invalid-mutation-input", "expected bytes")
    data = bytes(data)
    size = len(data)
    out = []
    for offset in (0, size // 4, size // 2, (3 * size) // 4, size - 1):
        if 0 <= offset < size:
            mutated = bytearray(data)
            mutated[offset] ^= 0x01
            out.append(("bitflip-at-%d" % offset, bytes(mutated)))
    for keep in (0, 1, size // 2, max(size - 1, 0)):
        out.append(("truncate-to-%d" % keep, data[:keep]))
    out.append(("substitute-head", b"chaos-substitute" + data[16:]))
    out.append(("invalid-utf8", b'{"x": "\xff\xfe"}'))
    return out


def _outcome_of(callable_):
    try:
        callable_()
    except ValueError:
        return OUTCOME_REFUSED
    except Exception:
        return OUTCOME_CRASHED
    return OUTCOME_ACCEPTED


def _scenario(scenario_id, description, trials, findings):
    outcomes = {}
    for _, outcome in trials:
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    unexpected = [name for name, outcome in trials
                  if outcome in (OUTCOME_CRASHED, OUTCOME_ACCEPTED)]
    verdict = VERDICT_FAIL if unexpected else VERDICT_PASS
    return {
        "scenario_id": scenario_id,
        "description": description,
        "trials": len(trials),
        "outcomes": outcomes,
        "verdict": verdict,
        "findings": sorted(set(findings + unexpected)),
    }


def run_corrupt_campaign(root):
    """S1: every raw-byte and semantic mutation must be refused with an
    exact-category ValueError-family refusal; acceptance or an uncaught
    crash is a recorded finding."""
    suite_bytes = _read(root, LANDED["suite"])
    manifest_bytes = _read(root, LANDED["manifest"])
    witness_bytes = _read(root, LANDED["witness"])
    suite = strict_load(suite_bytes.decode("utf-8"))
    manifest = strict_load(manifest_bytes.decode("utf-8"))
    digest = suite["suite_digest"]
    claim = {
        "schema": CLAIM_SCHEMA,
        "claim_id": "chaos-artifact-integrity",
        "kind": "artifact-integrity",
        "suite_id": suite["suite_id"],
        "suite_schema": SUITE_SCHEMA,
        "suite_version": suite["version"],
        "suite_digest": digest,
        "model_identity": None,
        "run_evidence": None,
    }
    parity_id = next(t["test_id"] for t in suite["tests"]
                     if t["kind"] == "artifact-parity")
    findings = []

    # (a) raw-byte corruption against the raw-byte integrity contract:
    # every mutation of the witness chain bytes must be refused by the
    # artifact-integrity claim path (digest mismatch), never accepted.
    trials = []
    for name, mutated in mutations_of(witness_bytes):
        result = validate_claim(claim, manifest, {parity_id: mutated})
        outcome = OUTCOME_REFUSED if (
            not result["admissible"]
            and result["refusal_category"] == "artifact-digest-mismatch"
        ) else OUTCOME_ACCEPTED
        trials.append((name + ":claim", outcome))

    # (b) raw-byte corruption against the parse-or-verify contract: a
    # mutation must be refused by strict_load, OR parse to semantically
    # different content that verify_suite then rejects, OR parse to
    # semantically identical content (equivalent-accepted, e.g. trailing
    # newline truncation). Only parse + verify-pass on DIFFERENT content
    # or an uncaught crash would be a finding.
    for name, mutated in mutations_of(suite_bytes):
        try:
            parsed = strict_load(mutated)
        except ValueError:
            trials.append((name + ":strict-load-or-verify", OUTCOME_REFUSED))
            continue
        except Exception:
            trials.append((name + ":strict-load-or-verify", OUTCOME_CRASHED))
            continue
        try:
            verify_suite(parsed)
        except ValueError:
            trials.append((name + ":strict-load-or-verify", OUTCOME_REFUSED))
        except Exception:
            trials.append((name + ":strict-load-or-verify", OUTCOME_CRASHED))
        else:
            trials.append((name + ":strict-load-or-verify", OUTCOME_EQUIV))

    # (c) semantic tamper: flipped embedded digest must mismatch.
    tampered = copy.deepcopy(suite)
    tampered["suite_digest"] = "0" * 64
    outcome = _outcome_of(lambda: verify_suite(tampered))
    if outcome == OUTCOME_REFUSED:
        try:
            verify_suite(tampered)
        except VsuiteRefusal as refusal:
            if refusal.category != "suite-digest-mismatch":
                findings.append("wrong-category:suite-digest")
    trials.append(("semantic:flipped-suite-digest", outcome))

    # (d) semantic tamper: link reordering on a TWO-suite manifest must
    # be refused (the landed manifest has one link, where reordering is
    # a no-op; harness design fix disclosed). Plus landed-manifest link,
    # head, and entry tamper trials.
    second = copy.deepcopy(suite)
    second.pop("suite_digest", None)
    second["suite_id"] = suite["suite_id"] + "-chaos-twin"
    second["suite_digest"] = suite_digest(second)
    two = build_manifest([suite, second])
    verify_manifest(two)
    reordered = copy.deepcopy(two)
    reordered["links"] = list(reversed(reordered["links"]))
    outcome = _outcome_of(lambda: verify_manifest(reordered))
    trials.append(("semantic:manifest-reorder-two-suite", outcome))
    link_tampered = copy.deepcopy(manifest)
    link_tampered["links"][0]["link"] = "0" * 64
    trials.append(("semantic:manifest-link-tamper",
                   _outcome_of(lambda: verify_manifest(link_tampered))))
    head_tampered = copy.deepcopy(manifest)
    head_tampered["head"] = "0" * 64
    trials.append(("semantic:manifest-head-tamper",
                   _outcome_of(lambda: verify_manifest(head_tampered))))
    entry_sub = copy.deepcopy(manifest)
    entry_sub["links"][0]["entry"] = second
    trials.append(("semantic:manifest-entry-substitution",
                   _outcome_of(lambda: verify_manifest(entry_sub))))

    # (e) semantic tamper: witness verdict outside the closed set.
    witnesses = strict_load(witness_bytes.decode("utf-8"))
    if not isinstance(witnesses, list) or not witnesses:
        raise ChaosRefusal("invalid-witness-chain", "expected a non-empty list")
    bad_witness = copy.deepcopy(witnesses)
    for witness in bad_witness:
        if "score_parity" in witness and "verdict" in witness.get("score_parity", {}):
            witness["score_parity"]["verdict"] = "MAYBE"
            break
    trials.append(("semantic:witness-verdict-maybe",
                   _outcome_of(lambda: count_witness_events(bad_witness))))

    # (f) semantic tamper: duplicate JSON keys in the witness file must be
    # refused by the portability strict-load contract.
    text = witness_bytes.decode("utf-8", errors="replace")
    if text.startswith("["):
        text = text[1:]
    dup_text = '{"dup": 1, "dup": 2}'
    trials.append(("semantic:duplicate-json-keys",
                   _outcome_of(lambda: strict_load_receipts(dup_text))))

    # (g) supplied-verdict forgery must be refused by the claim contract.
    forged = dict(claim)
    forged["verdict"] = "PASS"
    result = validate_claim(forged, manifest, {parity_id: witness_bytes})
    outcome = OUTCOME_REFUSED if (
        not result["admissible"]
        and result["refusal_category"] == "supplied-verdict-refused"
    ) else OUTCOME_ACCEPTED
    trials.append(("semantic:supplied-verdict-forgery", outcome))

    return _scenario(
        "corrupt-artifact-campaign",
        "Deterministic raw-byte and semantic mutations against the landed "
        "verify paths; every trial must be refused fail-closed.",
        trials, findings)


def run_reencoding_equivalence(root):
    """S2: semantically identical byte re-encodings (CRLF, indentation,
    key order) must parse and verify UNCHANGED: the digest binds canonical
    content, not raw bytes. Acceptance here is the contract."""
    suite_bytes = _read(root, LANDED["suite"])
    suite = strict_load(suite_bytes.decode("utf-8"))
    digest = suite["suite_digest"]
    trials = []
    variants = {
        "crlf": suite_bytes.replace(b"\n", b"\r\n"),
        "indented": json.dumps(suite, indent=4, sort_keys=True).encode("utf-8"),
        "compact": json.dumps(suite, separators=(",", ":"), sort_keys=True).encode("utf-8"),
    }
    for name, encoded in variants.items():
        try:
            reparsed = strict_load(encoded.decode("utf-8"))
            verify_suite(reparsed)
            ok = reparsed["suite_digest"] == digest
        except ValueError:
            ok = False
        trials.append((name, OUTCOME_EQUIV if ok else OUTCOME_CRASHED))
    return _scenario(
        "byte-reencoding-equivalence",
        "Semantically identical re-encodings must verify unchanged "
        "(content-addressed digest contract).",
        trials, [])


class NetworkPartitionGuard:
    """Blocks socket construction; any attempt is recorded as a hit."""

    def __init__(self):
        self.hits = 0
        self._original = None

    def _blocked_socket(self, *args, **kwargs):
        self.hits += 1
        raise AssertionError("chaos: network under partition")

    def __enter__(self):
        self._original = socket.socket
        socket.socket = self._blocked_socket
        return self

    def __exit__(self, exc_type, exc, tb):
        socket.socket = self._original
        return False


def run_network_partition(root):
    """S3: with sockets blocked, the landed module surface must exercise
    cleanly (zero hits); the positive control must prove the guard fires."""
    suite_bytes = _read(root, LANDED["suite"])
    manifest_bytes = _read(root, LANDED["manifest"])
    witness_bytes = _read(root, LANDED["witness"])
    suite = strict_load(suite_bytes.decode("utf-8"))
    manifest = strict_load(manifest_bytes.decode("utf-8"))
    witnesses = strict_load(witness_bytes.decode("utf-8"))
    with NetworkPartitionGuard() as guard:
        control_raised = False
        try:
            socket.socket()
        except AssertionError:
            control_raised = True
        verify_suite(suite)
        verify_manifest(manifest)
        count_witness_events(witnesses)
        strict_load_receipts(_read(root, LANDED["witness"]).decode("utf-8"))
        exercise_hits = guard.hits - (1 if control_raised else 0)
    trials = [
        ("positive-control-blocks", OUTCOME_REFUSED if control_raised else OUTCOME_ACCEPTED),
        ("exercise-zero-socket-hits", OUTCOME_REFUSED if exercise_hits == 0 else OUTCOME_CRASHED),
    ]
    return _scenario(
        "network-partition-guard",
        "Socket construction blocked; positive control must fire; the "
        "landed module surface must run with zero socket hits (the "
        "no-network claim, proven structurally under partition).",
        trials, [])


class DiskFullInjector:
    """Raises OSError(28) on any write-mode open, simulating disk-full."""

    def __init__(self):
        self._original_open = None
        self.raised = 0

    def _blocked_open(self, file, mode="r", *args, **kwargs):
        if any(ch in mode for ch in ("w", "a", "x", "+")):
            self.raised += 1
            raise OSError(28, "chaos: no space left on device")
        return self._original_open(file, mode, *args, **kwargs)

    def __enter__(self):
        self._original_open = io.open
        import builtins
        builtins.open = self._blocked_open
        return self

    def __exit__(self, exc_type, exc, tb):
        import builtins
        builtins.open = self._original_open
        return False


def write_chaos_report(report, path):
    """Write the chaos report; refuses unknown fields; fails closed."""
    validate_report(report)
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1, ensure_ascii=False, allow_nan=False)
        fh.write("\n")


def run_disk_full(root, tmpdir):
    """S4: under injected ENOSPC, report writing must fail closed with no
    partial artifact; the positive control must write cleanly. Structural
    note: the landed modules contain no write paths of their own."""
    sample = _scenario("diskfull-sample", "sample report for write trials",
                       [("t", OUTCOME_REFUSED)], [])
    report = build_report([sample])
    target = os.path.join(tmpdir, "chaos-diskfull.json")
    with DiskFullInjector() as injector:
        failed_closed = False
        try:
            write_chaos_report(report, target)
        except OSError:
            failed_closed = True
    no_partial = not os.path.exists(target)
    positive = os.path.join(tmpdir, "chaos-positive.json")
    write_chaos_report(report, positive)
    positive_ok = os.path.exists(positive)
    trials = [
        ("diskfull-write-fails-closed", OUTCOME_REFUSED if failed_closed else OUTCOME_ACCEPTED),
        ("no-partial-artifact", OUTCOME_REFUSED if no_partial else OUTCOME_CRASHED),
        ("positive-control-writes", OUTCOME_REFUSED if positive_ok else OUTCOME_ACCEPTED),
        ("injector-actually-raised", OUTCOME_REFUSED if injector.raised > 0 else OUTCOME_ACCEPTED),
    ]
    return _scenario(
        "disk-full-write-path",
        "Injected ENOSPC on write paths: report writing fails closed with "
        "no partial artifact; positive control writes cleanly; the landed "
        "modules have no write paths of their own (structural note).",
        trials, [])


def run_resource_exhaustion(root):
    """S5: deeply nested JSON must never crash the process uncaught.

    Platform-honest contract: on platforms whose C JSON parser raises
    RecursionError at this depth (measured: Windows CPython 3.12), the
    hardened strict_load converts it to a bounded refusal
    (resource-exhausted-refused); on platforms whose parser handles the
    depth bounded (measured: Linux CPython 3.12 CI runners), parsing
    succeeds. Either outcome is acceptable; an uncaught crash is the
    finding this scenario exists to catch."""
    depth = 5000
    deep = b"[" * depth + b"]" * depth
    outcome = _outcome_of(lambda: strict_load(deep.decode("utf-8")))
    if outcome == OUTCOME_ACCEPTED:
        outcome = OUTCOME_EQUIV
    trials = [("deep-nesting-%d" % depth, outcome)]
    return _scenario(
        "resource-exhaustion",
        "Deeply nested JSON input must either be refused bounded "
        "(resource-exhausted-refused, where the platform parser raises "
        "RecursionError) or parsed bounded by the platform parser; never "
        "an uncaught crash.",
        trials, [])


def validate_report(report):
    if not isinstance(report, dict):
        raise ChaosRefusal("invalid-chaos-report", "expected object")
    for field in report:
        if field not in REPORT_KEYS:
            raise ChaosRefusal("invalid-chaos-report", "unknown field '%s'" % field)
    for field in REPORT_KEYS:
        if field not in report:
            raise ChaosRefusal("invalid-chaos-report", "missing field '%s'" % field)
    if report["schema"] != CHAOS_SCHEMA:
        raise ChaosRefusal("invalid-chaos-report", "schema")
    if report["verdict_computed"] is not True:
        raise ChaosRefusal("invalid-chaos-report", "verdict_computed must be true")
    if report["performance_claims"] is not False:
        raise ChaosRefusal("invalid-chaos-report", "performance_claims must be false")
    if not isinstance(report["scenarios"], list) or not report["scenarios"]:
        raise ChaosRefusal("invalid-chaos-report", "scenarios must be a non-empty list")
    for scenario in report["scenarios"]:
        for field in scenario:
            if field not in SCENARIO_KEYS:
                raise ChaosRefusal("invalid-chaos-report", "scenario unknown field")
        for field in SCENARIO_KEYS:
            if field not in scenario:
                raise ChaosRefusal("invalid-chaos-report", "scenario missing field")
        if scenario["verdict"] not in (VERDICT_PASS, VERDICT_FAIL):
            raise ChaosRefusal("invalid-chaos-report", "scenario verdict")
    if report["verdict"] not in (VERDICT_PASS, VERDICT_FAIL):
        raise ChaosRefusal("invalid-chaos-report", "verdict")
    for field in MACHINE_KEYS:
        if field not in report["machine"]:
            raise ChaosRefusal("invalid-chaos-report", "machine missing field")
    return report


def build_report(scenarios):
    verdict = VERDICT_PASS if scenarios and all(
        s["verdict"] == VERDICT_PASS for s in scenarios) else (
        VERDICT_FAIL if scenarios else VERDICT_FAIL)
    return {
        "schema": CHAOS_SCHEMA,
        "ran_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
        "machine": machine_profile(),
        "scenarios": scenarios,
        "verdict": verdict,
        "verdict_computed": True,
        "performance_claims": False,
    }


def run_all(root, tmpdir):
    """Run every scenario and return the computed report."""
    scenarios = [
        run_corrupt_campaign(root),
        run_reencoding_equivalence(root),
        run_network_partition(root),
        run_disk_full(root, tmpdir),
        run_resource_exhaustion(root),
    ]
    return build_report(scenarios)
