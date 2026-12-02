"""Estate secrets hygiene gate v2 (OUROBOROS LAP 72-F).

Design: Kimi Pro (kimi-k3.1-pro:cloud, receipts kimi_l71_design.json and
kimi_l72_design.json). Executor: solo seat, integrator only.

v2 semantics (LAP 72-F, Kimi q4):
- Receipts carry per-alert references (repo, number, secret_type, state,
  resolution). NEVER the secret value or secret-bearing content.
- An active, valid, unexpired waiver prevents a resolved nonblocking alert
  from failing, but it does not count as PASS-clean: the repo verdict is
  PASS_WITH_WAIVERS and the estate verdict may be PASS_WITH_WAIVERS,
  never collapsed to PASS.
- Open alerts and revoked/wont_fix/unresolved alerts are never waivable.
- Expired, malformed, orphaned, or out-of-scope waivers fail closed.
- Waiver expiry is enforced offline against CI time (datetime now UTC).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

SCHEMA_VERSION = 2
GATE_ID = "szl-estate-secrets-v1"
POLICY_VERSION = "lap72-f-v2"

VERDICT_PASS = "PASS"
VERDICT_PASS_WITH_WAIVERS = "PASS_WITH_WAIVERS"
VERDICT_FAIL = "FAIL"
VERDICT_UNKNOWN = "UNKNOWN"

NONBLOCKING_RESOLUTIONS = ("false_positive", "used_in_tests")
MAX_FILE_BYTES = 2_000_000
CHUNK_BYTES = 1_000_000
CHUNK_OVERLAP = 512
PATTERNS_PATH = os.path.join(os.path.dirname(__file__), "secret_patterns.json")
WAIVERS_PATH = os.path.join(os.path.dirname(__file__), "waivers", "secrets-waivers-20261202.json")
EXPECTED_REPO_COUNT = 100
V1_RECEIPT_DIGEST = "37328ef00e454cfd7a7a76053f0cb4a4397dcdd7f8fa4fff9015dbd3d13c1b82"

WAIVER_DISCLOSURE = ("Reviewed under owner-approved, time-limited waivers. "
                     "No open alerts were observed in the measured API response. "
                     "This does not assert that no credential exposure occurred, "
                     "that historical exposure was absent, or that waived "
                     "material was valid, invalid, revoked, or safe unless "
                     "separately verified.")


class SecretsRefusal(Exception):
    """Fail-closed refusal: malformed state must never parse green."""


def load_patterns(path=PATTERNS_PATH):
    with open(path, "r", encoding="utf-8-sig") as fh:
        obj = json.load(fh)
    if obj.get("schema_version") != 1:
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


def _parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def load_waivers(path=WAIVERS_PATH):
    """Load and validate waiver records. Fail closed on malformed entries."""
    with open(path, "r", encoding="utf-8-sig") as fh:
        obj = json.load(fh)
    if not isinstance(obj, dict) or not isinstance(obj.get("waivers"), list):
        raise SecretsRefusal("waivers file must be an object with a waivers list")
    records = []
    seen_ids = set()
    for w in obj["waivers"]:
        if not isinstance(w, dict):
            raise SecretsRefusal("waiver must be an object")
        for key in ("waiver_id", "repo", "alert_number", "secret_type",
                    "created_at", "expires_at", "status", "provenance"):
            if key not in w:
                raise SecretsRefusal("waiver missing key: " + key)
        if w["waiver_id"] in seen_ids:
            raise SecretsRefusal("duplicate waiver id: " + str(w["waiver_id"]))
        seen_ids.add(w["waiver_id"])
        if not isinstance(w["alert_number"], int):
            raise SecretsRefusal("waiver alert_number must be int: " + str(w["waiver_id"]))
        prov = w["provenance"]
        if not isinstance(prov, dict) or not prov.get("owner_directive_verbatim") \
                or not isinstance(prov.get("approvers"), list) or not prov["approvers"]:
            raise SecretsRefusal("waiver provenance incomplete: " + str(w["waiver_id"]))
        try:
            _parse_iso(w["created_at"])
            _parse_iso(w["expires_at"])
        except (ValueError, TypeError):
            raise SecretsRefusal("waiver timestamps unparseable: " + str(w["waiver_id"]))
        records.append(w)
    return records


def _waiver_matches(w, repo, alert):
    return (w["repo"] == repo and w["alert_number"] == alert.get("number")
            and w["secret_type"] == alert.get("secret_type"))


def repo_verdict(entry, waivers=None, now=None):
    """Kimi q4 semantics on one sweep entry with per-alert references."""
    if not isinstance(entry, dict):
        raise SecretsRefusal("repo entry must be an object")
    if entry.get("scan_capability") != "enabled" or entry.get("api_status") != "ok":
        return {"verdict": VERDICT_UNKNOWN,
                "reasons": ["scanning:" + str(entry.get("scan_capability")),
                            "api:" + str(entry.get("api_status"))]}
    if entry.get("api_complete") is False:
        return {"verdict": VERDICT_UNKNOWN, "reasons": ["pagination_incomplete"]}
    now = now or datetime.now(timezone.utc)
    waivers = waivers or []
    alerts = entry.get("alerts")
    if alerts is None:
        return _repo_verdict_counts(entry)
    open_fail = []
    blocking_fail = []
    unwaived = []
    waived = []
    for alert in alerts:
        if not isinstance(alert, dict) or "number" not in alert:
            raise SecretsRefusal("malformed alert reference")
        if alert.get("state") == "open":
            open_fail.append(alert)
            continue
        resolution = alert.get("resolution")
        if resolution not in NONBLOCKING_RESOLUTIONS:
            blocking_fail.append(alert)
            continue
        match = None
        for w in waivers:
            if _waiver_matches(w, entry.get("repo"), alert) and w["status"] == "active":
                if _parse_iso(w["created_at"]) <= now < _parse_iso(w["expires_at"]):
                    match = w
                    break
                return {"verdict": VERDICT_FAIL,
                        "reasons": ["waiver_expired:" + str(w["waiver_id"])]}
        if match is None:
            unwaived.append(alert)
        else:
            waived.append({"alert": alert, "waiver_id": match["waiver_id"],
                           "expires_at": match["expires_at"]})
    if open_fail or blocking_fail or unwaived:
        reasons = []
        if open_fail:
            reasons.append("open_alerts:" + str(len(open_fail)))
        if blocking_fail:
            reasons.append("resolved_unremediated:" + str(len(blocking_fail)))
        if unwaived:
            reasons.append("unwaived_nonsecret_resolution:" + str(len(unwaived)))
        return {"verdict": VERDICT_FAIL, "reasons": reasons}
    if waived:
        return {"verdict": VERDICT_PASS_WITH_WAIVERS,
                "waived": waived, "reasons": []}
    return {"verdict": VERDICT_PASS, "reasons": []}


def _repo_verdict_counts(entry):
    """LAP 71 v1 fallback for count-only entries (receipts v1)."""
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
        return {"verdict": VERDICT_FAIL,
                "reasons": ["unwaived_nonsecret_resolution:" + json.dumps(waived, sort_keys=True)]}
    return {"verdict": VERDICT_PASS, "reasons": []}


def estate_verdict(entries, waivers=None, now=None):
    if not isinstance(entries, list) or not entries:
        raise SecretsRefusal("entries must be a non-empty list")
    now = now or datetime.now(timezone.utc)
    waivers = waivers or []
    counts = {VERDICT_PASS: 0, VERDICT_PASS_WITH_WAIVERS: 0, VERDICT_FAIL: 0,
              VERDICT_UNKNOWN: 0}
    reasons = []
    used_waiver_ids = set()
    for entry in entries:
        rv = repo_verdict(entry, waivers, now)
        counts[rv["verdict"]] += 1
        if rv["verdict"] != VERDICT_PASS:
            reasons.append(str(entry.get("repo")) + ":" + ",".join(rv.get("reasons") or [rv["verdict"]]))
        for wv in rv.get("waived", []):
            used_waiver_ids.add(wv["waiver_id"])
    orphaned = [w["waiver_id"] for w in waivers
                if w["waiver_id"] not in used_waiver_ids]
    if orphaned:
        reasons.append("ORPHANED_WAIVERS:" + ",".join(sorted(orphaned)))
    if counts[VERDICT_FAIL] or counts[VERDICT_UNKNOWN] or orphaned:
        verdict = VERDICT_FAIL
    elif counts[VERDICT_PASS_WITH_WAIVERS]:
        verdict = VERDICT_PASS_WITH_WAIVERS
    else:
        verdict = VERDICT_PASS
    return {"verdict": verdict, "counts": counts, "blocking_reasons": reasons,
            "waived_count": len(used_waiver_ids), "orphaned": sorted(orphaned)}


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
    waivers = load_waivers() if os.path.exists(WAIVERS_PATH) else []
    computed = estate_verdict(obj["repos"], waivers,
                              now=_parse_iso(obj["completed_at"]) if obj.get("completed_at") else None)
    if obj["estate_verdict"] != computed["verdict"]:
        raise SecretsRefusal("estate verdict mismatch: stored " + str(obj["estate_verdict"]) +
                              " computed " + computed["verdict"])
    if obj.get("repo_counts") != computed["counts"]:
        raise SecretsRefusal("repo counts mismatch")
    pp = obj.get("push_protection") or {}
    if pp:
        enabled = sum(1 for r in obj["repos"] if r.get("push_protection") == "enabled")
        if pp.get("enabled_and_verified") != enabled:
            raise SecretsRefusal("push protection counts mismatch")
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
        _, computed = load_receipt(argv[1])
        print("receipt_valid: true")
        print("estate_gate_verdict:", computed["verdict"])
        print("repo_counts:", json.dumps(computed["counts"], sort_keys=True))
        if computed.get("waived_count"):
            print("waived_count:", computed["waived_count"])
            print("waiver_disclosure:", WAIVER_DISCLOSURE)
        return 0
    if len(argv) == 2 and argv[0] == "--receipt":
        _, computed = load_receipt(argv[1])
        print("estate_verdict:", computed["verdict"])
        print("repo_counts:", json.dumps(computed["counts"], sort_keys=True))
        return 0 if computed["verdict"] in (VERDICT_PASS, VERDICT_PASS_WITH_WAIVERS) else 1
    raise SystemExit("usage: python -m governance.secrets_hygiene --scan-tree | --validate-receipt RECEIPT.json | --receipt RECEIPT.json")


if __name__ == "__main__":
    raise SystemExit(main())
