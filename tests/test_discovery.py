import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from discovery import classify, discover
from recon import inventory


def response(path, status=404, location="", body="Not found"):
    return {"url": "https://example.test" + path, "status": status, "location": location, "body": body}


class DiscoveryTests(unittest.TestCase):
    def test_admin_redirect_with_http_downgrade(self):
        result = classify(response("/admin", 302, "http://example.test/admin/site/login", ""),
                          [response("/random"), response("/admin/random")])
        self.assertEqual(result["matcher-name"], "redirect-to-login")
        self.assertEqual(result["location"], "http://example.test/admin/site/login")
        self.assertTrue(any("HTTPS→HTTP" in d for d in result["extracted-results"]))
        self.assertEqual(len(inventory([result])["panel_candidates"]), 1)

    def test_catch_all_login_is_not_a_panel(self):
        result = classify(response("/admin", 302, "/login", "one"),
                          [response("/random", 302, "/login", "different dynamic body")])
        self.assertIsNone(result)

    def test_soft_404_login_form_is_filtered(self):
        body = '<input type="password">'
        self.assertIsNone(classify(response("/admin", 200, body=body),
                                   [response("/random", 200, body=body)]))
        self.assertEqual(classify(response("/admin", 200, body=body), [response("/random")])["matcher-name"], "password-form")

    def test_generic_ok_and_sitewide_forbidden_not_reported(self):
        self.assertIsNone(classify(response("/admin", 200, body="Welcome"), [response("/random")]))
        self.assertIsNone(classify(response("/admin", 403), [response("/random", 403)]))
        self.assertEqual(classify(response("/admin", 401), [response("/random")])["matcher-name"], "restricted-path")

    def test_discovery_records_evidence_without_following_redirects(self):
        def fake_probe(opener, url):
            path = url.removeprefix("https://example.test")
            return response(path, 302, "http://example.test/admin/site/login", "") if path == "/admin" else response(path)
        with tempfile.TemporaryDirectory() as tmp, patch("discovery.probe", side_effect=fake_probe), patch("discovery.time.sleep"):
            results = list(discover("https://example.test/", 10, Path(tmp)))
            self.assertEqual(len(results), 1)
            records = [json.loads(line) for line in (Path(tmp) / "discovery.jsonl").read_text().splitlines()]
            self.assertEqual(sum(r["control"] for r in records), 2)
            self.assertTrue(any(r["classification"] == "redirect-to-login" for r in records))

    def test_rate_limit_stops_before_nuclei(self):
        with tempfile.TemporaryDirectory() as tmp, patch("discovery.probe", return_value=response("/random", 429)), patch("discovery.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "429"):
                list(discover("https://example.test/", 10, Path(tmp)))
            self.assertEqual(len((Path(tmp) / "discovery.jsonl").read_text().splitlines()), 1)
