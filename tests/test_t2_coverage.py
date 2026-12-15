"""Contract tests for the estate T2 coverage gate: classification,
fail-closed refusal on malformed state, verdict computation, and
validation of the committed measured receipt. No manufactured green:
a writable gap must compute FAIL whether it is fixable or blocked, and a
corrupted receipt must be refused, never silently passed."""
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from governance.t2_coverage import (  # noqa: E402
    CATEGORY_ARCHIVED,
    CATEGORY_BLOCKED,
    CATEGORY_COVERED,
    CATEGORY_SIBLING,
    CATEGORY_UNCOVERED,
    CoverageRefusal,
    VERDICT_FAIL,
    VERDICT_PASS,
    classify_repo,
    file_sha256,
    load_receipt,
    sweep_verdict,
    validate_receipt,
)

REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")
RECEIPT_PATH = os.path.join(REPO_ROOT, "governance", "receipts",
                            "t2-coverage-20261201.json")


PIN_PATH = os.path.join(REPO_ROOT, "governance", "pins", "template-pin-20261215.json")
HISTORICAL_RECEIPT_SHA256 = "52c37fe216255cd79840a5447ac234dfa79f077b5e398c0e1869ce6013615cf0"
HISTORICAL_SECURITY_SHA256 = "723e21aad82c0b62fbecf8050af5ff8a21fef623708e5e81bf3b7ce0d8afeca0"


def lf_sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def row(name="r", archived=False, security=True, codeowners=True,
        t2=False, other=False):
    return {"name": name, "archived": archived, "security": security,
            "codeowners": codeowners, "t2_pr_open": t2,
            "other_prs_open": other}


class ClassifyTests(unittest.TestCase):
    def test_both_files_covered(self):
        self.assertEqual(classify_repo(row()), CATEGORY_COVERED)

    def test_archived_frozen(self):
        self.assertEqual(classify_repo(row(archived=True, security=False,
                                          codeowners=False)),
                         CATEGORY_ARCHIVED)

    def test_sibling_t2_pr_covered(self):
        self.assertEqual(classify_repo(row(security=False, codeowners=False,
                                           t2=True)),
                         CATEGORY_SIBLING)

    def test_non_t2_sibling_prs_block(self):
        self.assertEqual(classify_repo(row(security=False, codeowners=False,
                                           other=True)),
                         CATEGORY_BLOCKED)

    def test_uncovered_writable(self):
        self.assertEqual(classify_repo(row(security=False, codeowners=False)),
                         CATEGORY_UNCOVERED)

    def test_security_only_still_a_gap(self):
        self.assertEqual(classify_repo(row(security=True, codeowners=False)),
                         CATEGORY_UNCOVERED)

    def test_covered_beats_archived_label(self):
        self.assertEqual(classify_repo(row(archived=True)), CATEGORY_COVERED)


class RefusalTests(unittest.TestCase):
    def test_missing_key_refused(self):
        with self.assertRaises(CoverageRefusal):
            classify_repo({"name": "r", "archived": False})

    def test_non_boolean_refused(self):
        with self.assertRaises(CoverageRefusal):
            classify_repo({"name": "r", "archived": "no", "security": True,
                           "codeowners": True, "t2_pr_open": False,
                           "other_prs_open": False})

    def test_empty_rows_refused(self):
        with self.assertRaises(CoverageRefusal):
            sweep_verdict([])

    def test_duplicate_repo_refused(self):
        with self.assertRaises(CoverageRefusal):
            sweep_verdict([row("dup"), row("dup")])

    def test_receipt_verdict_mismatch_refused(self):
        obj = {"generated_utc": "x", "measured_by": "x", "scope": "x",
               "template": {"security_sha256": "a" * 64,
                             "codeowners_sha256": "b" * 64},
               "rows": [row("uncovered", security=False, codeowners=False)],
               "verdict": VERDICT_PASS}
        with self.assertRaises(CoverageRefusal):
            validate_receipt(obj)


class VerdictTests(unittest.TestCase):
    def test_uncovered_fails(self):
        result = sweep_verdict([row("a"), row("b", security=False, codeowners=False)])
        self.assertEqual(result["verdict"], VERDICT_FAIL)
        self.assertEqual(result["failing_gaps"], ["b"])

    def test_blocked_gap_fails_not_greens(self):
        # a writable gap behind non-T2 sibling PRs must FAIL honestly
        result = sweep_verdict([row("a"), row("b", security=False,
                                              codeowners=False, other=True)])
        self.assertEqual(result["verdict"], VERDICT_FAIL)
        self.assertEqual(result["failing_gaps"], ["b"])

    def test_all_categories_accounted(self):
        result = sweep_verdict([
            row("covered"),
            row("frozen", archived=True, security=False, codeowners=False),
            row("sib", security=False, codeowners=False, t2=True),
        ])
        self.assertEqual(result["verdict"], VERDICT_PASS)
        self.assertEqual(result["counts"], {CATEGORY_COVERED: 1,
                                            CATEGORY_ARCHIVED: 1,
                                            CATEGORY_SIBLING: 1,
                                            CATEGORY_BLOCKED: 0,
                                            CATEGORY_UNCOVERED: 0})


class CommittedReceiptTests(unittest.TestCase):
    def test_measured_receipt_valid(self):
        obj, computed = load_receipt(RECEIPT_PATH)
        self.assertEqual(computed["total"], 100)
        # immediately fixable gaps must be zero: every writable uncovered
        # repo is either covered, sibling-covered, or disclosed blocked
        self.assertEqual(computed["counts"][CATEGORY_UNCOVERED], 0)
        # stored verdict must equal the recomputed one (no drift)
        self.assertEqual(obj["verdict"], computed["verdict"])

    def test_historical_receipt_is_unmodified_evidence(self):
        # The 2026-12-01 receipt is a historical measurement. It must stay
        # byte-identical (LF-normalized): a template change is recorded in a
        # new pin, never by rewriting this receipt.
        self.assertEqual(lf_sha256(RECEIPT_PATH), HISTORICAL_RECEIPT_SHA256)
        obj, _ = load_receipt(RECEIPT_PATH)
        self.assertEqual(obj["template"]["security_sha256"], HISTORICAL_SECURITY_SHA256)

    def test_current_pin_matches_landed_pattern(self):
        # LAP68 doctrine: pin the committed blob semantics, not CRLF-smudged
        # worktree bytes. The current pin supersedes the historical receipt's
        # template digests; any later SECURITY.md or CODEOWNERS change fails
        # here until a new, approved pin is recorded.
        with open(PIN_PATH, "r", encoding="utf-8") as fh:
            pin = json.load(fh)
        self.assertEqual(pin["supersedes"]["receipt"], "governance/receipts/t2-coverage-20261201.json")
        self.assertEqual(pin["supersedes"]["security_sha256"], HISTORICAL_SECURITY_SHA256)
        self.assertEqual(pin["change"]["commit"], "3abcfa3a44f4322717823a0c19b8e4c73d07916d")
        self.assertEqual(pin["approval"]["at"], "2026-12-15T08:03:00-05:00")
        self.assertEqual(pin["template"]["security_sha256"],
                         lf_sha256(os.path.join(REPO_ROOT, "SECURITY.md")))
        self.assertEqual(pin["template"]["codeowners_sha256"],
                         lf_sha256(os.path.join(REPO_ROOT, "CODEOWNERS")))


if __name__ == "__main__":
    unittest.main()
