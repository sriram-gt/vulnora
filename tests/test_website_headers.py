"""One-response configuration evidence only. All observations here are synthetic."""
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli.website.headers import check_headers
from vulnora_cli.website.model import PageObservation
from vulnora_cli.website.transport import _headers


def observation(*headers, **overrides):
    return replace(PageObservation(url="https://test.example/", status=200, headers=tuple(_headers(headers)),
                                   body="", body_truncated=False, tls_protocol="TLSv1.3",
                                   tls_expires=None, error=None), **overrides)


def ids(item):
    return {f.rule_id for f in check_headers(item)}


HTML = ("Content-Type", "TEXT/HTML; charset=UTF-8")
HSTS = ("Strict-Transport-Security", "max-age=86400; includeSubDomains")
NOSNIFF = ("X-Content-Type-Options", "noSniff")
CSP = ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")


class HeaderReviewTests(unittest.TestCase):
    def test_recommended_headers_and_flags(self):
        headers = (HTML, HSTS, CSP, NOSNIFF, ("Set-Cookie", "test=value; secure; HttpOnly; SameSite=Lax"))
        self.assertEqual(check_headers(observation(*headers)), [])

    def test_empty_observation_means_no_evidence(self):
        self.assertEqual(check_headers(observation(HTML, status=None)), [])
        self.assertEqual(check_headers(observation(HTML, error="failed")), [])

    def test_csp_report_only_never_enforces_framing(self):
        item = observation(HTML, HSTS, NOSNIFF, ("Content-Security-Policy-Report-Only", "frame-ancestors 'none'"))
        self.assertEqual(ids(item), {"website.csp.report_only", "website.framing.missing"})

    def test_empty_csp_fields_do_not_count(self):
        item = observation(HTML, HSTS, NOSNIFF, ("Content-Security-Policy", "  "),
                           ("Content-Security-Policy-Report-Only", ""), ("X-Frame-Options", "SAMEORIGIN"))
        self.assertEqual(ids(item), {"website.csp.missing"})

    def test_frame_ancestors_across_multiple_enforced_policies(self):
        item = observation(HTML, HSTS, NOSNIFF, ("Content-Security-Policy", "default-src 'self'"),
                           ("content-security-policy", "default-src 'none', FRAME-ANCESTORS 'self'"))
        self.assertEqual(check_headers(item), [])

    def test_frame_ancestors_is_a_directive_not_a_substring(self):
        item = observation(HTML, HSTS, NOSNIFF, ("Content-Security-Policy", "report-uri /frame-ancestors"),
                           ("X-Frame-Options", "ALLOW-FROM https://test.example"))
        self.assertEqual(ids(item), {"website.framing.missing"})

    def test_missing_html_headers_are_contextual_only(self):
        result = check_headers(observation(HTML, HSTS))
        self.assertEqual({f.rule_id for f in result}, {"website.csp.missing", "website.framing.missing",
                                                      "website.mime.nosniff"})
        self.assertTrue(all(f.severity in {"low", "info"} for f in result))

    def test_non_document_and_errors_skip_document_policy(self):
        for item in (observation(("Content-Type", "application/json"), HSTS), observation(HSTS),
                     observation(HTML, ("Content-Type", "application/json"), HSTS),
                     observation(HTML, HSTS, ("Content-Disposition", 'ATTACHMENT; filename="test.html"')),
                     *(observation(HTML, status=status) for status in (204, 205, 206, 302, 401, 404, 500))):
            with self.subTest(item=item):
                self.assertEqual(check_headers(item), [])

    def test_hsts_absence_is_not_a_sitewide_claim(self):
        result = check_headers(observation())
        self.assertEqual([f.rule_id for f in result], ["website.hsts.missing"])
        self.assertIn("preloaded policies were not checked", result[0].evidence)
        self.assertNotIn("website.hsts.missing", ids(observation(url="https://192.0.2.1/")))

    def test_hsts_grammar(self):
        for value, rule in (("max-age=000", "disabled"), ('maX-agE="0"', "disabled"),
                            ("IncludeSubDomains", "invalid"), ("max-age=1; Max-Age=2", "invalid"),
                            ("max-age=-3", "invalid"), ("max-age=", "invalid")):
            with self.subTest(value=value):
                self.assertIn("website.hsts." + rule, ids(observation(("Strict-Transport-Security", value))))
        self.assertEqual(check_headers(observation(("Strict-Transport-Security", 'mAx-AgE="0001"'))), [])

    def test_first_hsts_field_is_authoritative(self):
        item = observation(("Strict-Transport-Security", "max-age=0"), HSTS)
        self.assertEqual(ids(item), {"website.hsts.disabled"})

    def test_redirect_observes_first_hop_only(self):
        item = observation(HTML, ("Location", "https://private-destination.example/"),
                           ("Set-Cookie", "cookie=v; Secure; SameSite=Lax"), status=301, url="http://example.test/")
        self.assertEqual(ids(item), {"website.http.cleartext", "website.cookie.httponly"})
        self.assertNotIn("private-destination", str(check_headers(item)))

    def test_single_negotiated_tls_protocol_only(self):
        self.assertEqual(ids(observation(HSTS, tls_protocol=None)), set())
        self.assertEqual(ids(observation(HSTS, tls_protocol="TLSv1.1")), {"website.tls.legacy"})

    def test_cookie_flags_case_insensitive_duplicate_fields_not_folded(self):
        item = observation(HSTS, ("Set-Cookie", "a=PRIVATE; Expires=Wed, 30 Dec 2037 12:00:00 GMT"),
                           ("Set-Cookie", "b=PRIVATE; sAMeSiTe=NONE; HttpOnly"),
                           ("Set-Cookie", "c=PRIVATE; sAmEsItE=invalid; sEcUrE; hTtPoNlY"))
        result = {f.rule_id: f for f in check_headers(item)}
        self.assertEqual(set(result), {"website.cookie.httponly", "website.cookie.samesite", "website.cookie.secure",
                                       "website.cookie.none_without_secure"})
        self.assertIn("2 Set-Cookie", result["website.cookie.samesite"].evidence)
        self.assertIn("1 Set-Cookie", result["website.cookie.secure"].evidence)
        self.assertNotIn("PRIVATE", str(result))

    def test_cookie_deletions_and_malformed_pairs(self):
        fields = [("Set-Cookie", v) for v in ("missing_pair", " =x", "bad name=x", "old=", 'old=""',
                                              "old=x; Max-Age=00", "old=x; mAx-aGe=-1")]
        self.assertEqual(check_headers(observation(HSTS, *fields)), [])

    def test_never_echo_user_supplied_text(self):
        marker = "PRIVATE_EVIDENCE_MARKER"
        item = observation(HTML, HSTS, ("Set-Cookie", f"{marker}={marker}; Path=/{marker}"),
                           ("Content-Security-Policy-Report-Only", f"report-uri /{marker}"),
                           ("X-Frame-Options", marker), ("Location", marker),
                           url=f"https://test.example/{marker}", body=marker)
        self.assertNotIn(marker, repr(check_headers(item)))

    def test_referrer_only_explicit_cross_origin_url_policies(self):
        for value in ("unsafe-url", "No-Referrer-When-Downgrade"):
            result = check_headers(observation(HTML, HSTS, CSP, NOSNIFF, ("Referrer-Policy", value)))
            with self.subTest(value=value):
                self.assertEqual([f.rule_id for f in result], ["website.referrer.cross_origin_url"])
                self.assertIn("No outgoing request", result[0].evidence)
                self.assertEqual(result[0].confidence, "observed")
        for value in ("", "not-a-policy", "strict-origin", "origin", "same-origin", "no-referrer",
                      "strict-origin-when-cross-origin", "origin-when-cross-origin"):
            with self.subTest(value=value):
                self.assertFalse(check_headers(observation(HTML, HSTS, CSP, NOSNIFF, ("Referrer-Policy", value))))

    def test_referrer_fallback_order_across_fields_and_lists(self):
        for fields, flagged in [
            (["unsafe-url", "no-referrer"], False),
            (["strict-origin, unknown", "unsafe-url, future-token"], True),
            (["unsafe-url, same-origin", ""], False),
            (['"broken,unsafe-url,future"'], False),
            (["not-unsafe-url"], False),
        ]:
            item = observation(HTML, HSTS, CSP, NOSNIFF, *(("Referrer-Policy", field) for field in fields))
            with self.subTest(fields=fields):
                self.assertEqual("website.referrer.cross_origin_url" in ids(item), flagged)

    def test_referrer_review_not_applied_to_downloads_errors_or_non_html(self):
        for item in [
            observation(HTML, HSTS, ("Content-Disposition", "other"), ("Referrer-Policy", "unsafe-url")),
            observation(HTML, HSTS, ("Content-Disposition", "inline"), ("Content-Disposition", "inline"),
                        ("Referrer-Policy", "unsafe-url")),
            observation(HTML, HSTS, ("Referrer-Policy", "unsafe-url"), status=302),
            observation(("Content-Type", "application/json"), HSTS, ("Referrer-Policy", "unsafe-url")),
        ]:
            with self.subTest(item=item):
                self.assertFalse(check_headers(item))

    def test_first_nosniff_value_controls_observation(self):
        for values, missing in [
            (["nosniff", "junk"], False), (["junk", "nosniff"], True),
            (["nOSnIfF,other"], False), (["other,nosniff"], True), (['"nosniff"'], True),
        ]:
            item = observation(HTML, HSTS, CSP, *(("X-Content-Type-Options", value) for value in values))
            with self.subTest(values=values):
                self.assertEqual("website.mime.nosniff" in ids(item), missing)

    def test_partitioned_cookie_without_secure_redacted_and_deletion_skipped(self):
        flags = "; SameSite=Lax; HttpOnly; pArTiTiOnEd"
        item = observation(HSTS, ("Set-Cookie", "private-name=private-value" + flags),
                           ("Set-Cookie", "deleted=private-value" + flags + "; Max-Age=0"),
                           ("Set-Cookie", "ok=private-value" + flags + "; Secure"))
        findings = [f for f in check_headers(item) if f.rule_id == "website.cookie.partitioned_without_secure"]
        self.assertEqual(len(findings), 1)
        self.assertIn("1 Set-Cookie", findings[0].evidence)
        self.assertNotIn("private-", repr(findings))
        self.assertFalse(check_headers(observation(HSTS, ("Set-Cookie", "a=b" + flags + "; Secure"))))

    def test_certificate_renewal_window_on_verified_https_only(self):
        from unittest.mock import patch
        import ssl

        end = "Jun 30 12:00:00 2030 GMT"
        seconds = ssl.cert_time_to_seconds(end)
        for remaining, flagged in ((14*86400 + 1, False), (14*86400, True), (1, True), (0, False), (-1, False)):
            with self.subTest(remaining=remaining), patch("vulnora_cli.website.headers.time.time",
                                                        return_value=seconds - remaining):
                self.assertEqual("website.tls.expiring_soon" in ids(observation(HSTS, tls_expires=end)), flagged)
                self.assertNotIn("website.tls.expiring_soon", ids(observation(HSTS, tls_expires=end,
                                                                               url="http://test.example/")))
        for invalid in (None, "", "PRIVATE_CERT_MARKER"):
            with self.subTest(invalid=invalid):
                self.assertFalse(check_headers(observation(HSTS, tls_expires=invalid)))
        self.assertFalse(check_headers(observation(HSTS, tls_expires=end, error="tls_verification_failed")))

    def test_canonical_cookie_prefixes_report_attribute_contract_not_storage(self):
        suffix = "; HttpOnly; SameSite=Lax"
        for declaration, expected in (
            ("__Host-secret=value; Secure; Path=/", set()),
            ("__Secure-secret=value; Secure", set()),
            ("__Host-secret=value; sECurE; paTH=/", set()),
            ("__Host-secret=value; Path=/", {"website.cookie.host_prefix"}),
            ("__Host-secret=value; Secure", {"website.cookie.host_prefix"}),
            ("__Host-secret=value; Secure; Path=/area", {"website.cookie.host_prefix"}),
            ("__Host-secret=value; Secure; Path=/; Domain=secret.example", {"website.cookie.host_prefix"}),
            ("__Secure-secret=value", {"website.cookie.secure_prefix"}),
            ("ordinary__Host-secret=value; Secure", set()),
            ("__host-secret=value; Secure", set()),  # canonical server-side declarations only
        ):
            with self.subTest(declaration=declaration):
                item = observation(HSTS, ("Set-Cookie", declaration + suffix))
                self.assertEqual(ids(item), expected)
                self.assertNotIn("secret", repr(check_headers(item)))

    def test_prefixed_cookie_counts_do_not_include_explicit_deletions(self):
        fields = [("Set-Cookie", value) for value in (
            "__Host-private=x; Secure; HttpOnly; SameSite=Strict",
            "__Host-private2=x; Secure; Domain=private; Path=/; HttpOnly; SameSite=Strict",
            "__Host-private3=x; Max-Age=0",
        )]
        result = check_headers(observation(HSTS, *fields))
        self.assertEqual([f.rule_id for f in result], ["website.cookie.host_prefix"])
        self.assertIn("2 Set-Cookie", result[0].evidence)
        self.assertNotIn("private", repr(result))

    def test_cookie_expiry_is_conservative_and_max_age_takes_precedence(self):
        from unittest.mock import patch

        past = "Thu, 01 Jan 1970 00:00:00 GMT"
        future = "Wed, 30 Dec 2037 12:00:00 GMT"
        for suffix, active in (
            ("Expires=" + past, False),
            ("Expires=" + future, True),
            ("Expires=unrecognized", True),
            ("Expires=" + past + "; MAX-AGE=0001", True),
            ("Max-Age=invalid; Expires=" + past, False),
            ("Max-Age=0; Max-Age=invalid; Expires=" + future, False),
            ("Max-Age=-1; Max-Age=001; Expires=" + past, True),
            ("Expires=" + past + "; Expires=" + future, True),
            ("Max-Age=" + "9" * 5000 + "; Expires=" + past, True),
        ):
            with self.subTest(suffix=suffix[:80]), patch("vulnora_cli.website.transport.time.time", return_value=100):
                item = observation(HSTS, ("Set-Cookie", "name=value; " + suffix))
                self.assertEqual("website.cookie.secure" in ids(item), active)

    def test_clock_skew_and_ambiguous_date_do_not_hide_cookie_findings(self):
        from unittest.mock import patch

        cookie = ("Set-Cookie", "name=value; Expires=Thu, 02 Jan 2025 00:00:00 GMT")
        after = ("Date", "Fri, 03 Jan 2025 00:00:00 GMT")
        before = ("Date", "Wed, 01 Jan 2025 00:00:00 GMT")
        with patch("vulnora_cli.website.transport.time.time", return_value=2_000_000_000):
            for date_fields, active in (((before,), True), ((after,), False), ((after, before), True),
                                        ((("Date", "unrecognized"),), True)):
                with self.subTest(dates=date_fields):
                    self.assertEqual("website.cookie.secure" in ids(observation(HSTS, cookie, *date_fields)), active)
        with patch("vulnora_cli.website.transport.time.time", return_value=0):
            self.assertIn("website.cookie.secure", ids(observation(HSTS, cookie, after)))
