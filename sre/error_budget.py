"""Google SRE error-budget + multiwindow burn-rate alerting (leader absorb).

Absorbs the error-budget doctrine of Google SRE (SRE Book ch. 3-4;
SRE Workbook ch. 5, table 5-8, verified public observable) into this
evidence-mirror repository, tweaked to estate doctrine:

- One closed-schema SLO per reliability indicator: id, indicator,
  target (the error budget is 1 - target), and the canonical 720h
  (30-day) window.
- The burn rate is the observed bad-event ratio divided by the error
  budget; the alert rules table is VERBATIM Google's: PAGE at burn
  14.4 (1h long / 5m short), PAGE at 6 (6h / 30m), TICKET at 3
  (1d / 2h), TICKET at 1 (3d / 6h). A rule fires only when BOTH the
  long and the short window burn at or above the threshold.
- Alerts are ADVISORY and structurally unable to gate anything: no
  alert state appears in any verdict, and no function here returns a
  pass/fail claim. Alerting is never evidence.
- Bad events are RECEIPT-ANCHORED: counting helpers accept landed
  witness receipts and count FAIL verdicts as bad, PASS as good, and
  REFUSE anything else (fail-closed).
- Evaluating an empty population is refused (honest NOT-evaluable,
  never a manufactured green).

This module is stdlib-only, performs no network calls, and changes no
existing file or behavior.
"""
from __future__ import annotations

import json
import math

SLO_SCHEMA = "szl.frontier-54-runs.slo/v1"
EVAL_SCHEMA = "szl.frontier-54-runs.slo-evaluation/v1"

ALERT_STATUS = "ADVISORY"
EVAL_STATUS = "EVALUATED"
WINDOW_HOURS = 720.0
VERDICT_GOOD = "PASS"
VERDICT_BAD = "FAIL"

SLO_KEYS = ("schema", "slo_id", "indicator", "target", "window_hours")
EVAL_KEYS = (
    "schema",
    "slo_id",
    "events_total",
    "events_bad",
    "observed_bad_ratio",
    "budget",
    "budget_consumed_ratio",
    "burn_rate",
    "status",
)

# Google SRE Workbook ch. 5, table 5-8 (verbatim): severity, long
# window hours, short window hours (1/12 of long), burn-rate
# threshold, and the share of a 720h budget the rule guards.
ALERT_RULES = (
    ("PAGE", 1.0, 5.0 / 60.0, 14.4, 0.02),
    ("PAGE", 6.0, 0.5, 6.0, 0.05),
    ("TICKET", 24.0, 2.0, 3.0, 0.10),
    ("TICKET", 72.0, 6.0, 1.0, 0.10),
)

_SLOS: dict[str, dict] = {}


class SloError(ValueError):
    """An SLO or error-budget contract failed closed."""


def register_slo(spec: dict) -> dict:
    """Register one SLO; closed schema, strict fields."""
    if not isinstance(spec, dict) or set(spec) != set(SLO_KEYS):
        raise SloError("slo fields do not match the closed schema")
    if spec["schema"] != SLO_SCHEMA:
        raise SloError("slo schema mismatch")
    for key in ("slo_id", "indicator"):
        if not isinstance(spec[key], str) or not spec[key]:
            raise SloError(f"{key} must be a non-empty string")
    target = spec["target"]
    if isinstance(target, bool) or not isinstance(target, (int, float)) or not math.isfinite(target) or not 0.0 <= target < 1.0:
        raise SloError("target must be a finite float in [0, 1)")
    window = spec["window_hours"]
    if isinstance(window, bool) or not isinstance(window, (int, float)) or not math.isfinite(window) or window <= 0:
        raise SloError("window_hours must be a positive finite number")
    frozen = dict(spec)
    _SLOS[spec["slo_id"]] = frozen
    return json.loads(json.dumps(frozen))


def get_slo(slo_id: str) -> dict:
    if slo_id not in _SLOS:
        raise SloError(f"unknown slo: {slo_id}")
    return json.loads(json.dumps(_SLOS[slo_id]))


def error_budget(slo_id: str) -> float:
    """The error budget is 1 - target (Google SRE Book ch. 3)."""
    return 1.0 - get_slo(slo_id)["target"]


def burn_rate(slo_id: str, observed_bad_ratio: float) -> float:
    """Burn rate = observed bad ratio / error budget."""
    if isinstance(observed_bad_ratio, bool) or not isinstance(observed_bad_ratio, (int, float)) or not math.isfinite(observed_bad_ratio) or not 0.0 <= observed_bad_ratio <= 1.0:
        raise SloError("observed_bad_ratio must be a finite float in [0, 1]")
    budget = error_budget(slo_id)
    return observed_bad_ratio / budget


def count_witness_events(receipts: list) -> tuple[int, int]:
    """Receipt-anchored event counting: FAIL is bad, PASS is good,
    anything else is refused (fail-closed)."""
    if not isinstance(receipts, list) or not receipts:
        raise SloError("witness event population cannot be empty")
    bad = 0
    for index, record in enumerate(receipts):
        if not isinstance(record, dict) or "score_parity" not in record or "verdict" not in record["score_parity"]:
            raise SloError(f"witness {index} carries no verdict")
        verdict = record["score_parity"]["verdict"]
        if verdict == VERDICT_BAD:
            bad += 1
        elif verdict != VERDICT_GOOD:
            raise SloError(f"witness {index} verdict outside the closed set: {verdict}")
    return len(receipts), bad


def evaluate_slo(slo_id: str, events_total: int, events_bad: int) -> dict:
    """Evaluate an SLO over a measured event population.

    Empty populations are refused (honest NOT-evaluable), verdict
    state lives in the receipts themselves, and this evaluation makes
    no pass/fail claim: it reports ratios only.
    """
    get_slo(slo_id)
    if isinstance(events_total, bool) or not isinstance(events_total, int) or events_total <= 0:
        raise SloError("events_total must be a positive int")
    if isinstance(events_bad, bool) or not isinstance(events_bad, int) or events_bad < 0 or events_bad > events_total:
        raise SloError("events_bad must be an int in [0, events_total]")
    observed = events_bad / events_total
    budget = error_budget(slo_id)
    return {
        "schema": EVAL_SCHEMA,
        "slo_id": slo_id,
        "events_total": events_total,
        "events_bad": events_bad,
        "observed_bad_ratio": observed,
        "budget": budget,
        "budget_consumed_ratio": observed / budget,
        "burn_rate": observed / budget,
        "status": EVAL_STATUS,
    }


def alert_decisions(slo_id: str, long_ratio: float, short_ratio: float) -> list[dict]:
    """Multiwindow multi-burn-rate decisions, verbatim Google table.

    A rule fires only when BOTH windows burn at or above the rule
    threshold; every decision is ADVISORY and gates nothing. Boundary
    behavior is pinned and negative-tested: at-threshold fires.
    """
    long_burn = burn_rate(slo_id, long_ratio)
    short_burn = burn_rate(slo_id, short_ratio)
    decisions = []
    for severity, long_h, short_h, threshold, share in ALERT_RULES:
        fires = long_burn >= threshold and short_burn >= threshold
        decisions.append(
            {
                "severity": severity,
                "long_window_h": long_h,
                "short_window_h": short_h,
                "burn_threshold": threshold,
                "budget_share_guarded": share,
                "long_burn": long_burn,
                "short_burn": short_burn,
                "fires": fires,
                "status": ALERT_STATUS,
            }
        )
    return decisions


def rule_table_is_self_consistent() -> bool:
    """The verbatim table must satisfy burn = share * 720 / long_h."""
    for severity, long_h, short_h, threshold, share in ALERT_RULES:
        if abs(threshold - share * WINDOW_HOURS / long_h) > 1e-9:
            return False
        if abs(short_h - long_h / 12.0) > 1e-9:
            return False
    return True