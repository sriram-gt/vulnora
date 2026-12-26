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
page = PageObservation("https://example.org/a/private-path-marker", 200,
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
