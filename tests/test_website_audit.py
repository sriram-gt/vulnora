"""Exercise the actual rules and CLI with one synthetic response, never a live target."""
from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[1] / "cli"
sys.path.insert(0, str(CLI))

from vulnora_cli.website import audit
from vulnora_cli.website.model import PageObservation, WebsiteFinding

URL = "https://APP.example:443/account/private-path-marker"
PAGE = PageObservation(
    url=URL, status=200, headers=(("Content-Type", "text/html"),
                                  ("X-Private-Test", "private-header-marker")),
    body="<p>private-body-marker</p>", tls_protocol="TLSv1.3",
    tls_expires="Jan 01 00:00:00 2037 GMT",
)


class AuditTests(unittest.TestCase):
    def run_audit(self, page):
        with patch.object(audit.transport, "observe", return_value=page) as observe:
            report = audit.audit_website(page.url, authorized=True)
        observe.assert_called_once_with(page.url)
        return report

    def test_authorization_requires_literal_true_before_any_transport(self):
        with patch.object(audit.transport, "observe") as observe:
            for value in (False, None, 1, "true", ["true"]):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    audit.audit_website(URL, authorized=value)
            with self.assertRaises(ValueError):
                audit.audit_website(URL)
            observe.assert_not_called()

    def test_invalid_target_is_not_echoed(self):
        with patch.object(audit.transport, "observe", side_effect=ValueError("private-path-marker")):
            with self.assertRaises(ValueError) as error:
                audit.audit_website(URL, authorized=True)
        self.assertNotIn("private-path-marker", str(error.exception))

    def test_complete_means_completed_passive_checks_not_secure_site(self):
        report = self.run_audit(PAGE)
        self.assertEqual(set(report), {
            "target", "mode", "checked_at", "status", "http_status",
            "findings", "coverage", "limitations",
        })
        self.assertEqual(report["target"], "https://app.example")
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["mode"], "passive-website")
        self.assertEqual(report["http_status"], 200)
        self.assertEqual(datetime.fromisoformat(report["checked_at"]).tzinfo, timezone.utc)
        self.assertEqual({r["status"] for r in report["coverage"]}, {"observed"})
        self.assertIn("TLS 1.3", report["coverage"][1]["detail"])
        self.assertIn("2037-01-01", report["coverage"][1]["detail"])
        self.assertIn("does not prove", " ".join(report["limitations"]))
        self.assertGreater(len(report["findings"]), 0)
        for finding in report["findings"]:
            self.assertEqual(set(finding), {"rule_id", "title", "severity", "evidence", "remediation", "confidence"})
        for secret in ("private-header-marker", "private-body-marker", "private-path-marker"):
            self.assertNotIn(secret, json.dumps(report))

    def test_canonical_ip_origins_never_include_url_paths(self):
        for url, origin in (
            ("https://[2001:4860:0000:0000:0000:0000:0000:0001]:443/private-path-marker",
             "https://[2001:4860::1]"),
            ("http://[2606:4700:0000:ABCD:0000:0000:0000:1234]:80/private-path-marker",
             "http://[2606:4700:0:abcd::1234]"),
            ("http://8.8.8.8:80/private-path-marker", "http://8.8.8.8"),
        ):
            with self.subTest(url=url):
                # Pure synthetic observations: these literal addresses are never contacted.
                report = self.run_audit(dataclasses.replace(PAGE, url=url))
                self.assertEqual(report["target"], origin)
                self.assertNotIn("private-path-marker", json.dumps(report))

    def test_no_response_is_failed_not_zero_findings_success(self):
        for error in ("dns_failure", "tls_verification_failed", None, "private-error-marker"):
            with self.subTest(error=error):
                report = self.run_audit(dataclasses.replace(PAGE, status=None, error=error))
                self.assertEqual(report["status"], "failed")
                self.assertIsNone(report["http_status"])
                self.assertEqual(report["findings"], [])
                self.assertEqual([r["status"] for r in report["coverage"]], ["failed"] + ["not_checked"] * 3)
                self.assertNotIn("private-error-marker", json.dumps(report))

    def test_partial_coverage_is_honest(self):
        for change in (
            {"status": 302}, {"status": 401}, {"status": 500}, {"status": 206},
            {"body": ""}, {"body_truncated": True}, {"tls_protocol": None},
            {"tls_expires": "not-a-date"}, {"tls_protocol": "unrecognized"},
            {"headers": (("content-type", "image/png"),)},
            {"headers": (("content-type", "text/html"), ("content-encoding", "gzip"))},
        ):
            with self.subTest(change=change):
                report = self.run_audit(dataclasses.replace(PAGE, **change))
                self.assertEqual(report["status"], "partial")
                self.assertTrue(any(r["status"] != "observed" for r in report["coverage"]))

    def test_rule_failure_does_not_leak_or_mask_other_findings(self):
        result = WebsiteFinding("rule-1", "Title", "low", "Evidence", "Fix")
        with patch.object(audit.headers, "check_headers", return_value=[result]), \
             patch.object(audit.html, "check_html", side_effect=RuntimeError("private-error-marker")):
            report = self.run_audit(PAGE)
        self.assertEqual(report["status"], "partial")
        self.assertEqual([r["rule_id"] for r in report["findings"]], ["rule-1"])
        self.assertEqual(report["coverage"][-1]["status"], "failed")
        self.assertNotIn("private-error-marker", json.dumps(report))

    def test_actual_module_entrypoint_without_outbound_network_or_storage(self):
        # sys.argv and run_module exercise the same parser, command handler, stdout
        # formatting and exit status as "python -m vulnora_cli".
        bootstrap = """
import runpy, sys
from unittest.mock import patch
from vulnora_cli.website import transport
from vulnora_cli.website.model import PageObservation
page = PageObservation(sys.argv[2], 200,
                       (("content-type", "text/html"),), "<p>private-body-marker</p>",
                       tls_protocol="TLSv1.3", tls_expires="Jan 01 00:00:00 2037 GMT")
with patch.object(transport, "observe", return_value=page), patch("socket.socket", side_effect=AssertionError("network not allowed")):
    runpy.run_module("vulnora_cli", run_name="__main__", alter_sys=True)
"""
        env = {**os.environ, "PYTHONPATH": str(CLI), "PYTHONDONTWRITEBYTECODE": "1"}
        with tempfile.TemporaryDirectory() as cwd:
            base = [sys.executable, "-c", bootstrap, "website-audit", URL]
            result = subprocess.run([*base, "--authorized", "--json"], env=env, cwd=cwd,
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["status"], "complete")
            self.assertNotIn("marker", result.stdout + result.stderr)
            result = subprocess.run([*base, "--authorized"], env=env, cwd=cwd,
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Coverage:", result.stdout)
            self.assertIn("Fix:", result.stdout)
            self.assertIn("Limits:", result.stdout)
            self.assertEqual(list(Path(cwd).iterdir()), [])
            result = subprocess.run(base, env=env, cwd=cwd, text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertIn("permission", result.stderr)
            self.assertNotIn("marker", result.stdout + result.stderr)

    def test_cli_incomplete_exit(self):
        from vulnora_cli.__main__ import main
        from contextlib import redirect_stdout
        from io import StringIO

        for change, expected in (({"status": 302}, "partial"), ({"status": None}, "failed")):
            stream = StringIO()
            with patch.object(audit.transport, "observe", return_value=dataclasses.replace(PAGE, **change)), redirect_stdout(stream):
                self.assertEqual(main(["website-audit", URL, "--authorized", "--json"]), 3)
            self.assertEqual(json.loads(stream.getvalue())["status"], expected)


    def test_markup_gap_gives_one_actionable_response_specific_reason(self):
        examples = (
            ({"status": 302}, "not a successful page"),
            ({"status": 204}, "does not carry page content"),
            ({"headers": (("content-type", "text/plain/PRIVATE"),)}, "text/html content type"),
            ({"headers": (("content-type", "text/html"), ("content-type", "text/html"))}, "unambiguous"),
            ({"headers": (*PAGE.headers, ("Content-Encoding", "PRIVATE"))}, "encoded"),
            ({"headers": (*PAGE.headers, ("Content-Disposition", "attachment; filename=PRIVATE"))}, "download"),
            ({"body": ""}, "No static HTML body"),
            ({"body_truncated": True}, "size cap"),
            ({"status": 206}, "HTTP 206"),
        )
        for change, reason in examples:
            with self.subTest(change=change):
                report = self.run_audit(dataclasses.replace(PAGE, **change))
                gap = next(row for row in report["coverage"] if row["check"] == "page_markup")
                self.assertEqual(report["status"], "partial")
                self.assertIn(gap["status"], {"not_checked", "partial"})
                self.assertIn(reason, gap["detail"])
                self.assertNotIn("PRIVATE", json.dumps(report))

    def test_partial_transport_keeps_only_individually_verified_metadata(self):
        for change, known, unknown in (
            ({"tls_expires": "PRIVATE"}, "TLS 1.3", "expiry is unavailable"),
            ({"tls_protocol": "PRIVATE"}, "2037-01-01", "protocol is unavailable"),
        ):
            with self.subTest(change=change):
                report = self.run_audit(dataclasses.replace(PAGE, **change))
                transport = next(row for row in report["coverage"] if row["check"] == "transport")
                self.assertEqual(transport["status"], "partial")
                self.assertIn(known, transport["detail"])
                self.assertIn(unknown, transport["detail"])
                self.assertNotIn("PRIVATE", json.dumps(report))

    def test_partial_parse_preserves_prior_positive_without_assuming_full_coverage(self):
        prior = WebsiteFinding("TEST-STATIC", "Static finding", "low", "Earlier markup", "Review")
        with patch.object(audit.html, "check_html",
                          side_effect=audit.html.HTMLInspectionIncomplete([prior])):
            report = self.run_audit(PAGE)
        self.assertEqual(report["status"], "partial")
        self.assertIn(prior.rule_id, [f["rule_id"] for f in report["findings"]])
        self.assertEqual(report["coverage"][-1]["status"], "partial")
        self.assertIn("parser stopped early", report["coverage"][-1]["detail"])

    def cli(self, page, *opts):
        from contextlib import redirect_stdout
        from io import StringIO
        from vulnora_cli.__main__ import main
        output = StringIO()
        with patch.object(audit.transport, "observe", return_value=page) as observe, redirect_stdout(output):
            code = main(["website-audit", page.url, "--authorized", *opts])
        observe.assert_called_once_with(page.url)
        self.assertNotIn("private-", output.getvalue())
        return code, output.getvalue()

    def test_threshold_is_inclusive_and_changes_only_exit_not_evidence(self):
        # Fixed sample containing a medium finding and several lower findings.
        page = dataclasses.replace(PAGE, body='<script src="http://external.example/private-asset"></script>')
        code, default = self.cli(page, "--json")
        self.assertEqual(code, 0)
        reference = json.loads(default)
        self.assertTrue(any(f["severity"] == "medium" for f in reference["findings"]))
        for level, expected in (("info", 1), ("low", 1), ("medium", 1), ("high", 0), ("critical", 0)):
            with self.subTest(level=level):
                code, output = self.cli(page, "--fail-on", level, "--json")
                self.assertEqual(code, expected)
                gated = json.loads(output)
                self.assertEqual(set(gated), set(reference))
                for k in reference.keys() - {"checked_at"}:
                    self.assertEqual(gated[k], reference[k])
        code, output = self.cli(page, "--fail-on", "medium")
        self.assertEqual(code, 1)
        self.assertIn("Checked at:", output)
        self.assertIn("medium: 1", output)
        self.assertIn("Evidence (observed):", output)
        self.assertIn("1 matching finding(s)", output)

    def test_coverage_failure_always_precedes_finding_threshold(self):
        for change, status in (({"body_truncated": True}, "partial"), ({"status": None}, "failed")):
            with self.subTest(status=status):
                page = dataclasses.replace(PAGE, **change)
                code, output = self.cli(page, "--fail-on", "info", "--json")
                report = json.loads(output)
                self.assertEqual(code, 3)
                self.assertEqual(report["status"], status)
                if status == "partial":
                    self.assertTrue(report["findings"])  # Present, not hidden by threshold.
                code, output = self.cli(page, "--fail-on", "info")
                self.assertEqual(code, 3)
                self.assertIn("threshold not evaluated", output)
                if status == "failed":
                    self.assertIn("not a clean result", output)

    def test_complete_empty_report_never_fails_threshold_or_certifies_site(self):
        with patch.object(audit.headers, "check_headers", return_value=[]), \
             patch.object(audit.html, "check_html", return_value=[]):
            code, output = self.cli(PAGE, "--fail-on", "info")
        self.assertEqual(code, 0)
        self.assertIn("0 matching finding(s)", output)
        self.assertIn("by these passive checks on this response", output)
        self.assertIn("does not prove", output)


    def test_http_206_does_not_upgrade_positive_markup_evidence_to_complete(self):
        page = dataclasses.replace(PAGE, status=206, body='<script src="http://assets.example/private-js"></script>')
        code, output = self.cli(page, "--json", "--fail-on", "medium")
        self.assertEqual(code, 3)
        report = json.loads(output)
        self.assertEqual(report["status"], "partial")
        finding = next(f for f in report["findings"] if f["rule_id"] == "WEB-HTML-MIXED-ACTIVE")
        self.assertEqual(finding["confidence"], "limited-sample")
        self.assertIn("confirm the declaration in the full document", finding["evidence"])
        self.assertEqual(next(c["status"] for c in report["coverage"] if c["check"] == "page_markup"), "partial")


    def test_cli_does_not_emit_inconsistent_or_private_report(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from vulnora_cli.__main__ import main

        baseline = self.run_audit(PAGE)
        for corrupted in (
            {**baseline, "target": URL},
            {**baseline, "coverage": []},
            {**baseline, "findings": [{**baseline["findings"][0], "severity": "private-marker"}]},
        ):
            for output in ([], ["--json"]):
                with self.subTest(output=output):
                    stdout, stderr = StringIO(), StringIO()
                    with patch.object(audit, "audit_website", return_value=corrupted), \
                            redirect_stdout(stdout), redirect_stderr(stderr):
                        code = main(["website-audit", URL, "--authorized", "--fail-on", "low", *output])
                    self.assertEqual(code, 3)
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertEqual(stderr.getvalue(), "error: website audit could not produce a report\n")
