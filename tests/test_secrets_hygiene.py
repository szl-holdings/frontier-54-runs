"""Contract tests for the estate secrets hygiene gate (LAP 71-F,
Kimi Pro design). Fixtures are built at runtime from concatenated
fragments so this file contains no literal gate pattern; the tracked
tree therefore needs no waiver. Fail-closed everywhere: malformed
patterns, incomplete scans, unwaived resolutions, and receipt drift
must all refuse or FAIL, never parse green."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from governance.secrets_hygiene import (  # noqa: E402
    GATE_ID,
    SCHEMA_VERSION,
    POLICY_VERSION,
    SecretsRefusal,
    VERDICT_FAIL,
    VERDICT_PASS,
    VERDICT_PASS_WITH_WAIVERS,
    VERDICT_UNKNOWN,
    estate_verdict,
    load_patterns,
    repo_verdict,
    scan_tree,
    tree_verdict,
    validate_receipt,
)

REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")
PATTERNS_PATH = os.path.join(REPO_ROOT, "governance", "secret_patterns.json")


def build_rule_map():
    return load_patterns(PATTERNS_PATH)


def aws_key():
    return "AK" + "IA" + "A" * 16


def gcp_key():
    return "AI" + "za" + "a" * 35


def github_tok():
    return "gh" + "p_" + "a" * 24


def openai_tok():
    return "sk" + "-" + "a" * 24


def anthropic_tok():
    return "sk-ant" + "-" + "a" * 24


def hf_tok():
    return "hf" + "_" + "a" * 24


def jwt_bearer():
    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(b'{"sub":"u"}').decode().rstrip("=")
    return "Authorization: Bearer ey" + "J" + header[2:] + "." + payload + "." + "a" * 24


class PatternLoadTests(unittest.TestCase):
    def test_patterns_load_and_all_have_mode(self):
        rules = load_patterns(PATTERNS_PATH)
        self.assertTrue(rules)
        for rule in rules:
            self.assertIn(rule["mode"], ("gate", "annotate"))

    def test_bad_rule_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "p.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema_version": 1, "rules": [{"id": "x", "regex": "(", "mode": "gate", "rationale": "r"}]}, fh)
            with self.assertRaises(SecretsRefusal):
                load_patterns(path)

    def test_missing_rationale_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "p.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema_version": 1, "rules": [{"id": "x", "regex": "a", "mode": "gate"}]}, fh)
            with self.assertRaises(SecretsRefusal):
                load_patterns(path)


class ScanTests(unittest.TestCase):
    def _scan_tmp(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "f.txt"), "w", encoding="utf-8") as fh:
                fh.write(content)
            subprocess.run(["git", "init", "-q"], cwd=tmp, capture_output=True)
            subprocess.run(["git", "add", "f.txt"], cwd=tmp, capture_output=True)
            return scan_tree(tmp, build_rule_map())

    def test_aws_key_gates(self):
        scan = self._scan_tmp("key = " + aws_key())
        verdict = tree_verdict(scan)
        self.assertEqual(verdict["verdict"], VERDICT_FAIL)

    def test_provider_tokens_gate(self):
        for tok in (gcp_key(), github_tok(), openai_tok(), anthropic_tok(), hf_tok()):
            scan = self._scan_tmp("t = " + tok)
            self.assertEqual(tree_verdict(scan)["verdict"], VERDICT_FAIL, tok[:8])

    def test_private_key_block_gates(self):
        # fixture built at runtime: the tracked file must not itself
        # contain a complete PEM header (CI self-scan covers tests too)
        pem = "-----BEGIN RSA PRIVATE" + " KEY-----" + chr(10) + "abc" + chr(10) + "-----END RSA PRIVATE" + " KEY-----"
        scan = self._scan_tmp(pem)
        self.assertEqual(tree_verdict(scan)["verdict"], VERDICT_FAIL)

    def test_mistral_context_gates(self):
        scan = self._scan_tmp('MISTRAL_API_KEY = "' + "a" * 32 + '"')
        self.assertEqual(tree_verdict(scan)["verdict"], VERDICT_FAIL)

    def test_jwt_bearer_gates(self):
        scan = self._scan_tmp(jwt_bearer())
        self.assertEqual(tree_verdict(scan)["verdict"], VERDICT_FAIL)

    def test_negative_and_annotate(self):
        scan = self._scan_tmp("subscription id 12345678 not a secret, " + "sk" + "-" + "a" * 8 + " short")
        verdict = tree_verdict(scan)
        self.assertEqual(verdict["verdict"], VERDICT_PASS)

    def test_fingerprint_not_value(self):
        scan = self._scan_tmp(aws_key())
        finding = tree_verdict(scan)["gate_findings"][0]
        self.assertNotIn("AK", json.dumps(finding))
        self.assertEqual(len(finding["fingerprint"]), 16)

    def test_oversized_file_fully_scanned_not_skipped(self):
        # Kimi q1: never silently skip oversized files; they are scanned
        # in overlapping windows with full coverage (LAP71 implementation
        # choice, disclosed: chunked scan instead of incomplete-fail).
        from governance.secrets_hygiene import MAX_FILE_BYTES
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q"], cwd=tmp, capture_output=True)
            with open(os.path.join(tmp, "big.txt"), "wb") as fh:
                fh.write(b"x" * (MAX_FILE_BYTES + 100))
                fh.write((" key = " + aws_key()).encode())
            subprocess.run(["git", "add", "big.txt"], cwd=tmp, capture_output=True)
            scan = scan_tree(tmp, build_rule_map())
            self.assertEqual(scan["status"], "complete")
            verdict = tree_verdict(scan)
            self.assertEqual(verdict["verdict"], VERDICT_FAIL)
            self.assertTrue(verdict["gate_findings"])



class RepoVerdictTests(unittest.TestCase):
    def entry(self, **kw):
        base = {"repo": "r", "scan_capability": "enabled", "api_status": "ok",
                "api_complete": True, "alerts_by_state": {"open": 0, "resolved": 0},
                "alerts_by_resolution": {}, "alert_total": 0}
        base.update(kw)
        return base

    def test_clean_passes(self):
        self.assertEqual(repo_verdict(self.entry())["verdict"], VERDICT_PASS)

    def test_open_fails(self):
        rv = repo_verdict(self.entry(alerts_by_state={"open": 2, "resolved": 0}, alert_total=2))
        self.assertEqual(rv["verdict"], VERDICT_FAIL)

    def test_revoked_still_fails(self):
        rv = repo_verdict(self.entry(alerts_by_resolution={"revoked": 1}, alert_total=1,
                                     alerts_by_state={"open": 0, "resolved": 1}))
        self.assertEqual(rv["verdict"], VERDICT_FAIL)

    def test_unwaived_used_in_tests_fails(self):
        rv = repo_verdict(self.entry(alerts_by_resolution={"used_in_tests": 1}, alert_total=1,
                                     alerts_by_state={"open": 0, "resolved": 1}))
        self.assertEqual(rv["verdict"], VERDICT_FAIL)

    def test_unknown_capability_blocks(self):
        rv = repo_verdict(self.entry(scan_capability="disabled"))
        self.assertEqual(rv["verdict"], VERDICT_UNKNOWN)
        rv2 = repo_verdict(self.entry(api_status="refused"))
        self.assertEqual(rv2["verdict"], VERDICT_UNKNOWN)


class EstateVerdictTests(unittest.TestCase):
    def test_all_pass(self):
        result = estate_verdict([{"repo": "a", "scan_capability": "enabled", "api_status": "ok",
                                  "api_complete": True, "alerts_by_state": {"open": 0, "resolved": 0},
                                  "alerts_by_resolution": {}, "alert_total": 0}])
        self.assertEqual(result["verdict"], VERDICT_PASS)

    def test_unknown_blocks_estate_fail_closed(self):
        result = estate_verdict([
            {"repo": "a", "scan_capability": "enabled", "api_status": "ok", "api_complete": True,
             "alerts_by_state": {"open": 0, "resolved": 0}, "alerts_by_resolution": {}, "alert_total": 0},
            {"repo": "b", "scan_capability": "unknown", "api_status": "refused", "api_complete": False},
        ])
        self.assertEqual(result["verdict"], VERDICT_FAIL)
        self.assertEqual(result["counts"][VERDICT_UNKNOWN], 1)


class ReceiptValidationTests(unittest.TestCase):
    def _receipt(self):
        return {"schema_version": SCHEMA_VERSION, "gate_id": GATE_ID,
                "policy_version": POLICY_VERSION, "run_id": "test",
                "pattern_set_sha256": "x" * 64,
                "repos": [], "estate_verdict": VERDICT_FAIL,
                "repo_counts": {}, "blocking_reasons": []}

    def test_pattern_digest_drift_refused(self):
        with self.assertRaises(SecretsRefusal):
            validate_receipt(self._receipt(), PATTERNS_PATH)

    def test_verdict_mismatch_refused(self):
        obj = self._receipt()
        import hashlib
        digest = hashlib.sha256(open(PATTERNS_PATH, "rb").read().replace(b"\r\n", b"\n")).hexdigest()
        obj["pattern_set_sha256"] = digest
        with self.assertRaises(SecretsRefusal):
            validate_receipt(obj, PATTERNS_PATH)

class WaiverTests(unittest.TestCase):
    def entry(self, alerts, **kw):
        base = {"repo": "r", "scan_capability": "enabled", "api_status": "ok",
                "api_complete": True, "alerts": alerts, "alert_total": len(alerts)}
        base.update(kw)
        return base

    def waiver(self, wid="w1", repo="r", number=1, st="stripe_api_key"):
        return {"waiver_id": wid, "repo": repo, "alert_number": number,
                "secret_type": st, "status": "active",
                "created_at": "2026-12-02T00:00:00Z",
                "expires_at": "2027-03-02T00:00:00Z",
                "provenance": {"owner_directive_verbatim": "GO ON ALL OF THEM",
                               "approvers": ["stephenlutar2-hash"]}}

    def test_open_alert_never_waivable(self):
        w = self.waiver(st="stripe_api_key")
        rv = repo_verdict(self.entry([{"number": 1, "secret_type": "stripe_api_key",
                                        "state": "open", "resolution": None}]), waivers=[w])
        self.assertEqual(rv["verdict"], VERDICT_FAIL)

    def test_blocking_resolution_never_waivable(self):
        w = self.waiver(st="stripe_api_key")
        rv = repo_verdict(self.entry([{"number": 1, "secret_type": "stripe_api_key",
                                        "state": "resolved", "resolution": "revoked"}]), waivers=[w])
        self.assertEqual(rv["verdict"], VERDICT_FAIL)

    def test_valid_waiver_gives_pass_with_waivers_not_pass(self):
        from datetime import datetime, timezone
        w = self.waiver()
        rv = repo_verdict(self.entry([{"number": 1, "secret_type": "stripe_api_key",
                                        "state": "resolved", "resolution": "used_in_tests"}]),
                          waivers=[w],
                          now=datetime(2026, 12, 3, tzinfo=timezone.utc))
        self.assertEqual(rv["verdict"], VERDICT_PASS_WITH_WAIVERS)
        self.assertEqual(rv["waived"][0]["waiver_id"], "w1")

    def test_expired_waiver_fails_closed(self):
        from datetime import datetime, timezone
        w = self.waiver()
        rv = repo_verdict(self.entry([{"number": 1, "secret_type": "stripe_api_key",
                                        "state": "resolved", "resolution": "false_positive"}]),
                          waivers=[w],
                          now=datetime(2027, 6, 1, tzinfo=timezone.utc))
        self.assertEqual(rv["verdict"], VERDICT_FAIL)

    def test_scope_mismatch_not_applied(self):
        w = self.waiver(repo="other")
        rv = repo_verdict(self.entry([{"number": 1, "secret_type": "stripe_api_key",
                                        "state": "resolved", "resolution": "false_positive"}]), waivers=[w])
        self.assertEqual(rv["verdict"], VERDICT_FAIL)

    def test_orphaned_waiver_fails_estate(self):
        from datetime import datetime, timezone
        w = self.waiver(repo="nowhere")
        entry = self.entry([], repo="r")
        result = estate_verdict([entry], waivers=[w],
                                now=datetime(2026, 12, 3, tzinfo=timezone.utc))
        self.assertEqual(result["verdict"], VERDICT_FAIL)
        self.assertIn("ORPHANED_WAIVERS:w1", result["blocking_reasons"][0])

    def test_estate_pass_with_waivers_never_collapsed(self):
        from datetime import datetime, timezone
        w = self.waiver()
        entry = self.entry([{"number": 1, "secret_type": "stripe_api_key",
                              "state": "resolved", "resolution": "used_in_tests"}])
        result = estate_verdict([entry], waivers=[w],
                                now=datetime(2026, 12, 3, tzinfo=timezone.utc))
        self.assertEqual(result["verdict"], VERDICT_PASS_WITH_WAIVERS)

    def test_malformed_waiver_refused(self):
        import tempfile
        bad = {"waivers": [{"waiver_id": "x", "repo": "r"}]}
        import governance.secrets_hygiene as sh
        with tempfile.TemporaryDirectory() as tmp:
            p2 = os.path.join(tmp, "w.json")
            with open(p2, "w", encoding="utf-8") as fh:
                json.dump(bad, fh)
            with self.assertRaises(SecretsRefusal):
                sh.load_waivers(p2)


if __name__ == "__main__":
    unittest.main()
