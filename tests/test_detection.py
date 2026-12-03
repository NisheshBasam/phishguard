import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

from content_analysis import analyze_content
from domain_analysis import analyze_domain, parse_domain, registrable_domain_group
from threat_feed import (
    FEED_SOURCE,
    MAX_FEED_BYTES,
    exact_feed_match,
    fetch_feed,
    parse_feed_payload,
)
from url_utils import normalize_url
from verdicts import determine_verdict


FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


class DomainAnalysisTests(unittest.TestCase):
    def test_registered_brand_and_sibling_subdomain_use_boundaries(self):
        info, findings = analyze_domain("https://accounts.netflix.com/login")
        self.assertEqual(info.registrable_domain, "netflix.com")
        self.assertEqual(info.subdomain, "accounts")
        self.assertEqual(findings, [])

    def test_lookalike_and_misleading_domain_boundary(self):
        _, typo_findings = analyze_domain("https://netf1ix.com/login")
        self.assertIn("lookalike_domain", {finding.code for finding in typo_findings})

        _, misleading_findings = analyze_domain("https://netflix.com.attacker.test/login")
        self.assertIn("brand_in_unrelated_host", {finding.code for finding in misleading_findings})
        _, prefixed_findings = analyze_domain("https://secure-netflix.example.test/login")
        self.assertIn("brand_in_unrelated_host", {finding.code for finding in prefixed_findings})

    def test_unrelated_brand_subdomain_and_userinfo_are_evidence(self):
        _, findings = analyze_domain("https://netflix.attacker.test/login")
        self.assertIn("brand_in_unrelated_host", {finding.code for finding in findings})
        _, findings = analyze_domain("https://netflix.com@attacker.test/login")
        self.assertIn("userinfo", {finding.code for finding in findings})

    def test_idna_and_private_suffixes(self):
        normalized = normalize_url("https://bücher.example/")
        self.assertEqual(normalized, "xn--bcher-kva.example/")
        self.assertEqual(parse_domain(normalized).unicode_hostname, "bücher.example")
        self.assertEqual(registrable_domain_group("https://alice.github.io"), "alice.github.io")
        self.assertNotEqual(
            registrable_domain_group("https://alice.github.io"),
            registrable_domain_group("https://bob.github.io"),
        )

    def test_claimed_brand_mismatch_is_context_not_proof(self):
        _, findings = analyze_domain("https://accounts.example.test", "Netflix")
        self.assertIn("claimed_brand_mismatch", {finding.code for finding in findings})
        self.assertEqual(determine_verdict(0.1, findings, [], False)[0], "Suspicious")

    def test_brand_like_subdomain_on_official_domain_is_not_trusted_automatically(self):
        info, findings = analyze_domain("https://attacker.netflix.com/login")
        self.assertEqual(info.registrable_domain, "netflix.com")
        self.assertEqual(findings, [])
        self.assertEqual(determine_verdict(0.01, findings, [], False)[0], "Inconclusive")


class ContentAnalysisTests(unittest.TestCase):
    def test_benign_brand_mention_is_not_a_login_claim(self):
        result = analyze_content(
            fixture("brand_mention.html"), "https://example.test/about", "html"
        )
        self.assertEqual(result["claims"], [])
        self.assertNotIn(
            "content_brand_mismatch", {finding.code for finding in result["findings"]}
        )

    def test_suspicious_login_form_resolves_base_and_relative_action(self):
        result = analyze_content(
            fixture("suspicious_login.html"), "https://login.example.test/account", "html"
        )
        codes = {finding.code for finding in result["findings"]}
        self.assertIn("content_brand_mismatch", codes)
        self.assertIn("password_form", codes)
        self.assertIn("sensitive_request_with_urgency", codes)
        external = next(
            finding for finding in result["findings"]
            if finding.code == "external_form_destination"
        )
        self.assertIn("forms.attacker.test/capture", external.detail)
        self.assertEqual(result["claims"], ["Netflix"])

    def test_deceptive_verification_pattern_is_high_risk_evidence(self):
        result = analyze_content(
            fixture("deceptive_verification.html"), "https://example.test/verify", "html"
        )
        self.assertIn("run_dialog_paste", {finding.code for finding in result["findings"]})
        self.assertEqual(
            determine_verdict(None, [], result["findings"], False)[0], "High risk"
        )

    def test_malformed_html_and_size_limit(self):
        result = analyze_content("<form><input type=password>", "https://example.test", "html")
        self.assertEqual(result["form_count"], 1)
        with self.assertRaises(ValueError):
            analyze_content("x" * 200_001, "https://example.test")

    def test_hidden_and_script_markup_is_not_treated_as_visible_page_text(self):
        html = """
        <div hidden>Press Windows + R and paste these instructions.</div>
        <script>document.write("Press Windows + R and paste");</script>
        <p>Product documentation is available here.</p>
        """
        result = analyze_content(html, "https://example.test", "html")
        self.assertNotIn("run_dialog_paste", {finding.code for finding in result["findings"]})

    def test_relative_form_action_uses_absolute_page_url_and_external_forms_need_context(self):
        result = analyze_content(
            '<form action="/submit"><input type="text" name="comment"></form>',
            "http://example.test/page",
            "html",
        )
        self.assertEqual(result["form_count"], 1)
        self.assertEqual(determine_verdict(None, [], result["findings"], False)[0], "Inconclusive")


class ThreatFeedTests(unittest.TestCase):
    def test_exact_full_url_match_not_shared_domain_match(self):
        urls = parse_feed_payload(b"https://feed.example.test/login?next=mail\n")
        self.assertTrue(exact_feed_match("https://feed.example.test/login?next=mail", urls))
        self.assertFalse(exact_feed_match("https://feed.example.test/other", urls))
        self.assertFalse(exact_feed_match("http://feed.example.test/login?next=mail", urls))

    def test_invalid_feed_entry_is_an_explicit_failure(self):
        with self.assertRaises(ValueError):
            parse_feed_payload(b"https://valid.example.test/path\nnot a URL\n")

    def test_network_failure_is_reported_without_claiming_clean(self):
        with patch("threat_feed.urlopen", side_effect=URLError("offline")):
            result = fetch_feed()
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(result.source, FEED_SOURCE)
        self.assertIn("offline", result.error)

    def test_successful_feed_records_source_time_and_entries(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _size):
                return b"https://feed.example.test/path\n"

        with patch("threat_feed.urlopen", return_value=FakeResponse()):
            result = fetch_feed()
        self.assertEqual(result.status, "available")
        self.assertEqual(result.source, FEED_SOURCE)
        self.assertIsNotNone(result.retrieved_at)
        self.assertEqual(len(result.urls), 1)

    def test_response_size_limit_is_reported(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, size):
                self.requested_size = size
                return b"x" * (MAX_FEED_BYTES + 1)

        with patch("threat_feed.urlopen", return_value=FakeResponse()):
            result = fetch_feed()
        self.assertEqual(result.status, "unavailable")
        self.assertIn("5 MB", result.error)


if __name__ == "__main__":
    unittest.main()
