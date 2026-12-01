"""Estate T2 coverage gate: SECURITY.md/CODEOWNERS coverage across the
szl-holdings org, computed fail-closed.

Doctrine (LAP 70-F): a writable repo lacking a T2 file is a gap unless an
open sibling PR already adds the files (sibling-covered, disclosed, never
stomped). A writable repo whose open sibling PRs do NOT add the files is a
blocked gap: it fails the gate honestly until the owner or the sibling
resolves the lane. Archived repos are frozen and cannot receive files
(owner-gated unarchive decision).

verdict FAIL iff any uncovered-writable or blocked-gap repo exists. No
manufactured green: gaps pending sibling merges are disclosed by category,
never counted as covered.
"""
from __future__ import annotations

import hashlib
import json
import sys

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"

CATEGORY_COVERED = "covered"
CATEGORY_ARCHIVED = "archived-frozen"
CATEGORY_SIBLING = "sibling-covered"
CATEGORY_BLOCKED = "blocked-gap"
CATEGORY_UNCOVERED = "uncovered-writable"

CATEGORIES = (CATEGORY_COVERED, CATEGORY_ARCHIVED, CATEGORY_SIBLING,
              CATEGORY_BLOCKED, CATEGORY_UNCOVERED)

REQUIRED_ROW_KEYS = ("name", "archived", "security", "codeowners",
                     "t2_pr_open", "other_prs_open")


class CoverageRefusal(Exception):
    """Fail-closed refusal: malformed coverage state must never parse green."""


def classify_repo(row):
    if not isinstance(row, dict):
        raise CoverageRefusal("row must be an object")
    for key in REQUIRED_ROW_KEYS:
        if key not in row:
            raise CoverageRefusal("missing key: " + key)
    for key in ("archived", "security", "codeowners", "t2_pr_open", "other_prs_open"):
        if not isinstance(row[key], bool):
            raise CoverageRefusal("non-boolean " + key + " for " + str(row.get("name")))
    if not isinstance(row["name"], str) or not row["name"]:
        raise CoverageRefusal("invalid name")
    if row["security"] and row["codeowners"]:
        return CATEGORY_COVERED
    if row["archived"]:
        return CATEGORY_ARCHIVED
    if row["t2_pr_open"]:
        return CATEGORY_SIBLING
    if row["other_prs_open"]:
        return CATEGORY_BLOCKED
    return CATEGORY_UNCOVERED


def sweep_verdict(rows):
    if not isinstance(rows, list) or not rows:
        raise CoverageRefusal("rows must be a non-empty list")
    seen = set()
    categories = {}
    failing = []
    for row in rows:
        name = row["name"] if isinstance(row, dict) else None
        if name in seen:
            raise CoverageRefusal("duplicate repo: " + str(name))
        seen.add(name)
        category = classify_repo(row)
        categories[category] = categories.get(category, 0) + 1
        if category in (CATEGORY_UNCOVERED, CATEGORY_BLOCKED):
            failing.append(name)
    counts = {k: categories.get(k, 0) for k in CATEGORIES}
    verdict = VERDICT_FAIL if failing else VERDICT_PASS
    return {"verdict": verdict, "counts": counts, "failing_gaps": sorted(failing),
            "total": len(rows)}


def validate_receipt(obj):
    for key in ("generated_utc", "measured_by", "scope", "template", "rows", "verdict"):
        if key not in obj:
            raise CoverageRefusal("receipt missing key: " + key)
    template = obj["template"]
    for key in ("security_sha256", "codeowners_sha256"):
        if key not in template or not isinstance(template[key], str) or len(template[key]) != 64:
            raise CoverageRefusal("bad template digest: " + key)
    computed = sweep_verdict(obj["rows"])
    if obj["verdict"] != computed["verdict"]:
        raise CoverageRefusal("verdict mismatch: stored " + str(obj["verdict"]) +
                              " computed " + computed["verdict"])
    if obj.get("counts") != computed["counts"]:
        raise CoverageRefusal("counts mismatch: stored " + str(obj.get("counts")) +
                              " computed " + str(computed["counts"]))
    return computed


def load_receipt(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        obj = json.load(fh)
    return obj, validate_receipt(obj)


def file_sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2 or argv[0] != "--receipt":
        raise SystemExit("usage: python -m governance.t2_coverage --receipt RECEIPT.json")
    _, computed = load_receipt(argv[1])
    print("verdict:", computed["verdict"])
    print("counts:", json.dumps(computed["counts"], sort_keys=True))
    if computed["failing_gaps"]:
        print("failing_gaps:", ", ".join(computed["failing_gaps"]))
    return 0 if computed["verdict"] == VERDICT_PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
