"""Estate secrets hygiene gate (OUROBOROS LAP 71-F).

Design: Kimi Pro (kimi-k3.1-pro:cloud, receipt kimi_l71_design.json,
response_sha256 0de35eca). Executor: solo seat, integrator only.

Fail-closed semantics:
- Self-scan: only provider-anchored high-confidence rules gate; generic
  entropy annotates only. Matched values are never logged, only a
  salted fingerprint (rule id + value digest). Oversized files are NOT
  skipped (Kimi q1): they are scanned in overlapping windows with full
  coverage (LAP71 implementation choice, disclosed); only a genuine
  OSError marks the scan incomplete and fails.
- Estate alerts: any open alert fails; resolved alerts are not clean
  (revoked/wont_fix fail, false_positive/used_in_tests fail without a
  signed waiver; none exist yet); disabled/unknown scanning or refused or
  incomplete API state is UNKNOWN and blocks the estate verdict. No
  manufactured green: UNKNOWN is never relabeled PASS.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

SCHEMA_VERSION = 1
GATE_ID = "szl-estate-secrets-v1"
POLICY_VERSION = "lap71-f-v1"

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VERDICT_UNKNOWN = "UNKNOWN"

NONBLOCKING_RESOLUTIONS = ("false_positive", "used_in_tests")
MAX_FILE_BYTES = 2_000_000
CHUNK_BYTES = 1_000_000
CHUNK_OVERLAP = 512  # comfortably larger than every pattern
PATTERNS_PATH = os.path.join(os.path.dirname(__file__), "secret_patterns.json")
EXPECTED_REPO_COUNT = 100


class SecretsRefusal(Exception):
    """Fail-closed refusal: malformed state must never parse green."""


def load_patterns(path=PATTERNS_PATH):
    with open(path, "r", encoding="utf-8-sig") as fh:
        obj = json.load(fh)
    if obj.get("schema_version") != SCHEMA_VERSION:
        raise SecretsRefusal("pattern schema version mismatch")
    rules = obj.get("rules")
    if not isinstance(rules, list) or not rules:
        raise SecretsRefusal("pattern rules must be a non-empty list")
    seen = set()
    compiled = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise SecretsRefusal("rule must be an object")
        for key in ("id", "regex", "mode", "rationale"):
            if key not in rule:
                raise SecretsRefusal("rule missing key: " + key)
        if rule["id"] in seen:
            raise SecretsRefusal("duplicate rule id: " + rule["id"])
        seen.add(rule["id"])
        if rule["mode"] not in ("gate", "annotate"):
            raise SecretsRefusal("bad mode for " + rule["id"])
        try:
            rx = re.compile(rule["regex"])
        except re.error as exc:
            raise SecretsRefusal("bad regex for " + rule["id"] + ": " + str(exc))
        compiled.append({"id": rule["id"], "mode": rule["mode"], "regex": rx,
                         "context": rule.get("context")})
    return compiled


def _fingerprint(rule_id, value):
    return hashlib.sha256((rule_id + ":" + value).encode("utf-8")).hexdigest()[:16]


def tracked_files(root):
    proc = subprocess.run(["git", "ls-files", "-z"], cwd=root,
                          capture_output=True)
    if proc.returncode != 0:
        raise SecretsRefusal("git ls-files failed")
    names = [n.decode("utf-8", "surrogateescape") for n in proc.stdout.split(b"\x00") if n]
    return names


def scan_tree(root, patterns):
    """Scan tracked files byte-wise; ASCII patterns also match binaries."""
    findings = []
    incomplete = []
    seen = set()
    newline = chr(10)
    for name in tracked_files(root):
        path = os.path.join(root, name)
        chunk_start = 0
        lines_before = 0
        try:
            with open(path, "rb") as fh:
                while True:
                    fh.seek(chunk_start)
                    data = fh.read(CHUNK_BYTES)
                    if not data:
                        break
                    text = data.decode("latin-1")
                    for rule in patterns:
                        for match in rule["regex"].finditer(text):
                            value = match.group(0)
                            line = lines_before + text.count(newline, 0, match.start()) + 1
                            fp = _fingerprint(rule["id"], value)
                            key = (rule["id"], fp, name, line)
                            if key not in seen:
                                seen.add(key)
                                findings.append({
                                    "rule": rule["id"], "mode": rule["mode"],
                                    "path": name, "line": line, "fingerprint": fp,
                                })
                    lines_before += text.count(newline)
                    if len(data) < CHUNK_BYTES:
                        break
                    chunk_start += CHUNK_BYTES - CHUNK_OVERLAP
        except OSError as exc:
            incomplete.append((name, "unreadable:" + str(exc)[:60]))
            continue
    status = "scan_incomplete" if incomplete else "complete"
    return {"status": status, "findings": findings, "incomplete": incomplete}


def tree_verdict(scan):
    if scan["status"] != "complete":
        return {"verdict": VERDICT_FAIL, "reasons": ["SCAN_INCOMPLETE"],
                "gate_findings": [f for f in scan["findings"] if f["mode"] == "gate"]}
    gate = [f for f in scan["findings"] if f["mode"] == "gate"]
    annotate = [f for f in scan["findings"] if f["mode"] == "annotate"]
    if gate:
        return {"verdict": VERDICT_FAIL,
                "reasons": ["GATE_FINDING:" + f["rule"] + ":" + f["fingerprint"] for f in gate],
                "gate_findings": gate}
    return {"verdict": VERDICT_PASS, "reasons": [], "gate_findings": [],
            "annotations": annotate}


def repo_verdict(entry):
    """Kimi q2 semantics on one secret-scanning sweep entry."""
    if not isinstance(entry, dict):
        raise SecretsRefusal("repo entry must be an object")
    if entry.get("scan_capability") != "enabled" or entry.get("api_status") != "ok":
        return {"verdict": VERDICT_UNKNOWN,
                "reasons": ["scanning:" + str(entry.get("scan_capability")),
                            "api:" + str(entry.get("api_status"))]}
    if entry.get("api_complete") is False:
        return {"verdict": VERDICT_UNKNOWN, "reasons": ["pagination_incomplete"]}
    states = entry.get("alerts_by_state") or {}
    if states.get("open", 0) > 0:
        return {"verdict": VERDICT_FAIL, "reasons": ["open_alerts:" + str(states["open"])]}
    resolutions = entry.get("alerts_by_resolution") or {}
    blocked = {k: v for k, v in resolutions.items()
               if k not in NONBLOCKING_RESOLUTIONS and v}
    waived = {k: v for k, v in resolutions.items()
              if k in NONBLOCKING_RESOLUTIONS and v}
    if blocked:
        return {"verdict": VERDICT_FAIL,
                "reasons": ["resolved_unremediated:" + json.dumps(blocked, sort_keys=True)]}
    if waived:
        # no signed waivers exist in the estate yet, so these stay blocking
        return {"verdict": VERDICT_FAIL,
                "reasons": ["unwaived_nonsecret_resolution:" + json.dumps(waived, sort_keys=True)]}
    if entry.get("alert_total"):
        raise SecretsRefusal("alert_total nonzero but no state/resolution counts")
    return {"verdict": VERDICT_PASS, "reasons": []}


def estate_verdict(entries):
    if not isinstance(entries, list) or not entries:
        raise SecretsRefusal("entries must be a non-empty list")
    verdicts = []
    reasons = []
    counts = {VERDICT_PASS: 0, VERDICT_FAIL: 0, VERDICT_UNKNOWN: 0}
    for entry in entries:
        rv = repo_verdict(entry)
        counts[rv["verdict"]] += 1
        if rv["verdict"] != VERDICT_PASS:
            reasons.append(str(entry.get("repo")) + ":" + ",".join(rv["reasons"]))
        verdicts.append(rv)
    verdict = VERDICT_PASS if counts[VERDICT_FAIL] == 0 and counts[VERDICT_UNKNOWN] == 0 else VERDICT_FAIL
    return {"verdict": verdict, "counts": counts, "blocking_reasons": reasons}


def validate_receipt(obj, patterns_path=PATTERNS_PATH):
    for key in ("schema_version", "gate_id", "policy_version", "run_id",
                "pattern_set_sha256", "repos", "estate_verdict", "blocking_reasons"):
        if key not in obj:
            raise SecretsRefusal("receipt missing key: " + key)
    if obj["schema_version"] != SCHEMA_VERSION or obj["gate_id"] != GATE_ID:
        raise SecretsRefusal("receipt schema mismatch")
    with open(patterns_path, "rb") as fh:
        digest = hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()
    if obj["pattern_set_sha256"] != digest:
        raise SecretsRefusal("pattern_set_sha256 drift")
    names = [r.get("repo") for r in obj["repos"]]
    if len(names) != EXPECTED_REPO_COUNT:
        raise SecretsRefusal("expected " + str(EXPECTED_REPO_COUNT) + " repos, got " + str(len(names)))
    if len(set(names)) != len(names):
        raise SecretsRefusal("duplicate repos in receipt")
    computed = estate_verdict(obj["repos"])
    if obj["estate_verdict"] != computed["verdict"]:
        raise SecretsRefusal("estate verdict mismatch: stored " + str(obj["estate_verdict"]) +
                              " computed " + computed["verdict"])
    if obj.get("repo_counts") != computed["counts"]:
        raise SecretsRefusal("repo counts mismatch")
    return computed


def load_receipt(path, patterns_path=PATTERNS_PATH):
    with open(path, "r", encoding="utf-8-sig") as fh:
        obj = json.load(fh)
    return obj, validate_receipt(obj, patterns_path)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--scan-tree"]:
        scan = scan_tree(os.getcwd(), load_patterns())
        verdict = tree_verdict(scan)
        print("scan_status:", scan["status"])
        print("gate_findings:", len(verdict.get("gate_findings", [])))
        print("annotations:", len(verdict.get("annotations", [])))
        for reason in verdict["reasons"]:
            print("reason:", reason)
        return 0 if verdict["verdict"] == VERDICT_PASS else 1
    if len(argv) == 2 and argv[0] == "--validate-receipt":
        # CI contract (Kimi q3): a VALID receipt is not a CLEAN estate.
        # Validation passes on internal consistency; the estate verdict
        # is printed, never asserted green.
        _, computed = load_receipt(argv[1])
        print("receipt_valid: true")
        print("estate_gate_verdict:", computed["verdict"])
        print("repo_counts:", json.dumps(computed["counts"], sort_keys=True))
        return 0
    if len(argv) == 2 and argv[0] == "--receipt":
        _, computed = load_receipt(argv[1])
        print("estate_verdict:", computed["verdict"])
        print("repo_counts:", json.dumps(computed["counts"], sort_keys=True))
        return 0 if computed["verdict"] == VERDICT_PASS else 1
    raise SystemExit("usage: python -m governance.secrets_hygiene --scan-tree | --receipt RECEIPT.json")


if __name__ == "__main__":
    raise SystemExit(main())
