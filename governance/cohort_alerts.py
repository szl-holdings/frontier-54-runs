"""Cohort secret-scanning alert measurement gate (LAP 75-F).

Kimi Pro design receipt kimi_l75_nextwork.json (response_sha256
86eb8adb60d08431daecca284277df71a1ef402849c07c274c6a171db9bb657c),
verdict NEXT_WORK_LAP75_COHORT_ALERT_MEASUREMENT, nonce
LAP75-NEXTWORK-20261204-9c41f7 echoed exact. First-ever alert
measurement of the 99-repo expansion cohort. Strictly read-only:
settings receipts never imply alert state, security cleanliness,
credential validity, or waiver eligibility. The 3 GHSA advisory
repos are platform-ineligible (HTTP 404), evidenced, never counted
clean or measured. Fail-closed: no verdict without complete
measurement. No secret values are stored, only alert metadata.
"""

import hashlib
import json
import sys

SCHEMA_VERSION = 1
GATE_ID = "szl-cohort-alerts-v1"
POLICY_VERSION = "lap75-f-v1"
STANDQ_ID = "STANDQ-20261204-l75"
NONCE = "LAP75-NEXTWORK-20261204-9c41f7"
DESIGNER_SHA = ("86eb8adb60d08431daecca284277df71a1ef402849c07c274c6a"
                 "171db9bb657c")

VERDICT_MEASURED_CLEAN = "MEASURED_CLEAN"
VERDICT_MEASURED_WITH_ALERTS = "MEASURED_WITH_ALERTS"
VERDICT_FAIL = "FAIL"

REQUIRED_KEYS = ("schema_version", "gate_id", "policy_version", "run_id",
                  "inventory", "measurement", "repos", "provenance",
                  "verdict", "blocking_reasons", "disclosures")


class MeasurementRefusal(Exception):
    """Raised when a cohort alert receipt is malformed or dishonest."""


def _require(cond, msg):
    if not cond:
        raise MeasurementRefusal(msg)


def _scope_hash(names):
    return hashlib.sha256(chr(10).join(sorted(names)).encode()).hexdigest()


def compute_verdict(obj):
    inv = obj["inventory"]
    meas = obj["measurement"]
    repos = obj["repos"]
    reasons = []
    errors = meas.get("api_errors") or []
    if errors:
        reasons.append("api_errors:" + str(len(errors)))
    ghsa = inv.get("ghsa") or []
    for n in ghsa:
        e = repos.get(n) or {}
        if e.get("api_status") != "platform_ineligible_404" or not e.get("evidence"):
            reasons.append("ghsa_evidence:" + str(n))
    accounted = set(meas.get("measured_ok") or []) | set(ghsa) | set(errors)
    missing = [n for n in repos if n not in accounted]
    if missing:
        reasons.append("unaccounted:" + str(len(missing)))
    incomplete = [n for n in (meas.get("measured_ok") or [])
                   if not (repos.get(n) or {}).get("api_complete")]
    if incomplete:
        reasons.append("incomplete:" + str(len(incomplete)))
    open_sum = sum((repos.get(n) or {}).get("alerts_by_state", {}).get("open", 0)
                   for n in (meas.get("measured_ok") or []))
    resolved_sum = sum((repos.get(n) or {}).get("alerts_by_state", {}).get("resolved", 0)
                       for n in (meas.get("measured_ok") or []))
    if meas.get("open_total") != open_sum:
        reasons.append("open_total_mismatch")
    if meas.get("resolved_total") != resolved_sum:
        reasons.append("resolved_total_mismatch")
    if reasons:
        return VERDICT_FAIL, reasons
    if meas.get("open_total", 0) == 0:
        return VERDICT_MEASURED_CLEAN, []
    return VERDICT_MEASURED_WITH_ALERTS, ["open_alerts:" + str(meas["open_total"])]


def validate_receipt(obj):
    for key in REQUIRED_KEYS:
        _require(key in obj, "receipt missing key: " + key)
    _require(obj["schema_version"] == SCHEMA_VERSION, "schema mismatch")
    _require(obj["gate_id"] == GATE_ID, "gate mismatch")
    _require(obj["policy_version"] == POLICY_VERSION, "policy mismatch")
    p = obj["provenance"]
    _require(p.get("standq_id") == STANDQ_ID, "standq id mismatch")
    _require(p.get("nonce") == NONCE, "nonce mismatch")
    _require(p.get("designer_sha256") == DESIGNER_SHA, "designer digest mismatch")
    _require(bool(p.get("owner_directive_verbatim")), "owner verbatim required")
    _require(p.get("executor_role") == "instrument and recorder",
             "executor must be recorded as instrument only")
    _require("read-only" in (p.get("scope_note") or "").lower(),
             "scope note must state read-only")
    _require("no blanket precedent" in (p.get("scope_note") or ""),
             "scope note must deny blanket precedent")
    inv = obj["inventory"]
    meas = obj["measurement"]
    repos = obj["repos"]
    _require(inv.get("cohort_total", -1) == len(repos),
             "repos must cover the full cohort")
    archived = inv.get("archived") or []
    _require(inv.get("non_archived", -1) == inv["cohort_total"] - len(archived),
             "non_archived must equal cohort minus archived")
    for n in archived:
        _require((repos.get(n) or {}).get("archived") is True,
                 "archived repo must be flagged archived: " + n)
        _require(bool((repos.get(n) or {}).get("settings")),
                 "archived repo must have settings readback: " + n)
    ghsa = inv.get("ghsa") or []
    for n in ghsa:
        e = repos.get(n) or {}
        _require(e.get("api_status") == "platform_ineligible_404" and e.get("evidence"),
                 "ghsa entry must be evidenced platform-ineligible: " + n)
    evidenced_404 = sorted(n for n, e in repos.items()
                            if e.get("api_status") == "platform_ineligible_404")
    _require(sorted(ghsa) == evidenced_404,
             "ghsa list must exactly match the evidenced 404 repos")
    measurable = inv["cohort_total"] - len(ghsa)
    _require(len(meas.get("measured_ok") or []) == measurable,
             "measured_ok must equal the alert-measurable denominator")
    _require(len(meas.get("measured_ok") or []) + len(ghsa) +
             len(meas.get("api_errors") or []) == inv["cohort_total"],
             "measured + ghsa + errors must account for the full cohort")
    _require(meas.get("scope_hash") == _scope_hash(repos.keys()),
             "scope hash must bind the receipt to the measured repo list")
    for n in (meas.get("measured_ok") or []):
        e = repos.get(n) or {}
        _require(e.get("api_status") == "ok", "measured repo must be ok: " + n)
        _require(e.get("api_complete") is True,
                 "measured repo must be pagination-complete: " + n)
        _require(bool(e.get("settings")), "measured repo must have settings readback: " + n)
        for a in e.get("alerts") or []:
            _require(all(k != "secret" for k in a),
                     "alert entries must carry metadata only, never secret values")
    verdict, reasons = compute_verdict(obj)
    _require(obj["verdict"] == verdict,
             "verdict mismatch: stored " + str(obj["verdict"]) +
             " computed " + verdict)
    _require(obj["blocking_reasons"] == reasons, "reasons mismatch")
    _require(isinstance(obj.get("disclosures"), list) and
             any("first" in d for d in obj["disclosures"]),
             "must disclose first-ever cohort measurement")
    return verdict


def load_receipt(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def build_receipt(measure_path, owner_verbatim, extra_disclosures=None):
    with open(measure_path, "r", encoding="utf-8") as fh:
        m = json.load(fh)
    repos = m["repos"]
    import email.utils
    try:
        dt = email.utils.parsedate_to_datetime(m.get("server_date") or "")
        run_id = "lap75f-measure-" + dt.strftime("%Y%m%dT%H%M%SZ")
    except Exception:
        run_id = m["run_id"]
    ghsa = m["platform_ineligible_ghsa"]
    archived = m["archived"]
    receipt = {
        "schema_version": SCHEMA_VERSION,
        "gate_id": GATE_ID,
        "policy_version": POLICY_VERSION,
        "run_id": run_id,
        "inventory": {
            "org_total": m["org_total"],
            "cohort_total": m["cohort_total"],
            "cohort_definition": ("szl-holdings org repos outside the 100-repo "
                                 "secrets-gate baseline (secrets-estate-20261202.json)"),
            "archived": archived,
            "non_archived": m["cohort_total"] - len(archived),
            "ghsa": ghsa,
            "alert_measurable": m["cohort_total"] - len(ghsa),
        },
        "measurement": {
            "measured_ok": m["measured_ok"],
            "api_errors": m["api_errors"],
            "open_total": m["open_total"],
            "resolved_total": m["resolved_total"],
            "scope_hash": _scope_hash(repos.keys()),
        },
        "repos": repos,
        "provenance": {
            "owner_directive_verbatim": owner_verbatim,
            "standq_id": STANDQ_ID,
            "nonce": NONCE,
            "scope_note": ("Read-only first-ever alert measurement of the 99-repo "
                            "expansion cohort under the standing owner green light. "
                            "No mutation, no waiver, no owner-gated action exercised. "
                            "Authorization is LAP75-specific and creates no blanket "
                            "precedent. Settings receipts never imply alert state."),
            "designer": "kimi-k3.1-pro:cloud",
            "designer_sha256": DESIGNER_SHA,
            "designer_receipt": "kimi_l75_nextwork.json",
            "executor_role": "instrument and recorder",
        },
        "verdict": None,
        "blocking_reasons": None,
        "disclosures": [
            "this is the first-ever alert measurement of the cohort; the cohort previously had no measured alerts",
            "settings enablement receipts never imply alert state, security cleanliness, credential validity, or waiver eligibility",
            "3 GHSA advisory repos are platform-ineligible (HTTP 404), evidenced, excluded only from the alert denominator with full disclosure",
            "21 archived cohort repos are included with read-only settings readback; the 28 archived push-protection debt (7 baseline + 21 cohort) remains owner-gated and unchanged",
            "alert metadata only: no secret values are stored, printed, or collected",
            "fail-closed: no verdict without complete measurement of every measurable repo",
        ],
    }
    if extra_disclosures:
        receipt["disclosures"].extend(extra_disclosures)
    verdict, reasons = compute_verdict(receipt)
    receipt["verdict"] = verdict
    receipt["blocking_reasons"] = reasons
    return receipt


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 2 and argv[0] == "--validate-receipt":
        obj = load_receipt(argv[1])
        verdict = validate_receipt(obj)
        print("receipt_valid: true")
        print("cohort_alerts_verdict: " + verdict)
        print("cohort: " + str(obj["inventory"]["cohort_total"]) +
              " alert_measurable: " + str(obj["inventory"]["alert_measurable"]) +
              " open_total: " + str(obj["measurement"]["open_total"]) +
              " resolved_total: " + str(obj["measurement"]["resolved_total"]))
        print("disclosure: first-ever cohort measurement; settings receipts never imply alert state; read-only; no blanket precedent")
        return 0
    if len(argv) == 3 and argv[0] == "--build-receipt":
        receipt = build_receipt(argv[1], argv[2])
        verdict = validate_receipt(receipt)
        with open(argv[1].replace(".json", "") + "-receipt.json", "w",
                  encoding="utf-8") as fh:
            json.dump(receipt, fh, indent=2)
            fh.write(chr(10))
        print("receipt_built: " + verdict)
        return 0
    raise SystemExit("usage: python -m governance.cohort_alerts --validate-receipt RECEIPT.json | --build-receipt MEASURE.json VERBATIM")


if __name__ == "__main__":
    raise SystemExit(main())