"""Secrets coverage expansion gate (LAP 74-F).

Kimi Pro design receipt kimi_l74_nextwork.json (response_sha256
b40b94bfcc56db743a516c83cfc7e052b155259e5a36efcc17ee84c61cb3dff6),
verdict NEXT_WORK_LAP74_SECRETS_EXPANSION. Extends secrets-gate coverage
to the 99 out-of-scope repos under delegated owner sign-off: the owner is
approver of record under explicit delegation, Kimi Pro is designer, the
executor is solely instrument and recorder. Never claims an independent
owner signature, ownership transfer, executor self-approval, or that the
cohort previously had measured controls. Authorization is LAP74-specific
and creates no blanket precedent.
"""

import json
import sys

SCHEMA_VERSION = 1
GATE_ID = "szl-secrets-expansion-v1"
POLICY_VERSION = "lap74-f-v1"
STANDQ_ID = "STANDQ-20261203-l74"
NONCE = "LAP74-NEXTWORK-20261203-a7d42e"
SIGNOFF_LABEL = "delegated owner sign-off"
APPROVER = "stephenlutar2-hash"
DESIGNER_SHA = "b40b94bfcc56db743a516c83cfc7e052b155259e5a36efcc17ee84c61cb3dff6"

VERDICT_COVERAGE_EXPANDED = "COVERAGE_EXPANDED"
VERDICT_PARTIAL_COVERAGE = "PARTIAL_COVERAGE"
VERDICT_FAIL = "FAIL"

REQUIRED_KEYS = ("schema_version", "gate_id", "policy_version", "run_id",
                  "inventory", "enablement", "repos", "provenance",
                  "verdict", "blocking_reasons", "disclosures")


class ExpansionRefusal(Exception):
    """Raised when an expansion receipt is malformed or dishonest."""


def _require(cond, msg):
    if not cond:
        raise ExpansionRefusal(msg)


def compute_verdict(obj):
    en = obj["enablement"]
    reasons = []
    if en.get("not_verified"):
        reasons.append("not_verified:" + str(len(en["not_verified"])))
    if en.get("api_errors"):
        reasons.append("api_errors:" + str(len(en["api_errors"])))
    if reasons:
        return VERDICT_FAIL, reasons
    if en.get("enabled_and_verified") != en.get("targeted"):
        return VERDICT_PARTIAL_COVERAGE, [
            "refused_or_failed:" + str(len(en.get("refused_or_failed") or []))]
    return VERDICT_COVERAGE_EXPANDED, []


def validate_receipt(obj):
    for key in REQUIRED_KEYS:
        _require(key in obj, "receipt missing key: " + key)
    _require(obj["schema_version"] == SCHEMA_VERSION, "schema mismatch")
    _require(obj["gate_id"] == GATE_ID, "gate mismatch")
    _require(obj["policy_version"] == POLICY_VERSION, "policy mismatch")
    p = obj["provenance"]
    _require(p.get("standq_id") == STANDQ_ID, "standq id mismatch")
    _require(p.get("nonce") == NONCE, "nonce mismatch")
    _require(p.get("signoff_label") == SIGNOFF_LABEL,
             "sign-off must be labeled delegated, never independent")
    _require(p.get("approver_of_record") == APPROVER, "approver mismatch")
    _require(p.get("designer_sha256") == DESIGNER_SHA, "designer digest mismatch")
    _require(bool(p.get("owner_directive_verbatim")), "owner verbatim required")
    _require(p.get("executor_role") == "instrument and recorder",
             "executor must be recorded as instrument only")
    _require("no blanket precedent" in (p.get("scope_note") or ""),
             "scope note must deny blanket precedent")
    inv = obj["inventory"]
    en = obj["enablement"]
    cohort = inv.get("cohort_total", -1)
    arch = inv.get("archived", [])
    _require(cohort == len(obj.get("repos") or {}), "repos must cover cohort")
    _require(en.get("targeted") == cohort - len(arch),
             "targeted must equal non-archived cohort size")
    _require(en.get("skipped_archived_count", -1) == len(arch),
             "skipped archived count must match archived list")
    _require(en.get("enabled_and_verified") + len(en.get("refused_or_failed") or [])
             == en.get("targeted", -1),
             "enabled + refused must equal targeted")
    verdict, reasons = compute_verdict(obj)
    _require(obj["verdict"] == verdict,
             "verdict mismatch: stored " + str(obj["verdict"]) +
             " computed " + verdict)
    _require(obj["blocking_reasons"] == reasons, "reasons mismatch")
    return verdict


def load_receipt(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 2 and argv[0] == "--validate-receipt":
        obj = load_receipt(argv[1])
        verdict = validate_receipt(obj)
        print("receipt_valid: true")
        print("expansion_verdict: " + verdict)
        print("cohort: " + str(obj["inventory"]["cohort_total"]) +
              " targeted: " + str(obj["enablement"]["targeted"]) +
              " enabled_and_verified: " + str(obj["enablement"]["enabled_and_verified"]))
        print("disclosure: the cohort previously had no measured controls; sign-off is delegated, never independent; no blanket precedent")
        return 0
    raise SystemExit("usage: python -m governance.secrets_expansion --validate-receipt RECEIPT.json")


if __name__ == "__main__":
    raise SystemExit(main())