import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
from detector import InvalidURLError, analyze_url  # noqa: E402


def rules(url):
    return {r["rule"] for r in analyze_url(url).reasons}


class DetectorTests(unittest.TestCase):
    # Test plan from the presentation (T01-T05)
    def test_t01_reserved_domain_is_low(self):
        r = analyze_url("example.com")
        self.assertEqual(r.level, "Low")
        self.assertEqual(r.score, 0)

    def test_t02_ip_rule_fires(self):
        self.assertIn("ip_host", rules("203.0.113.10/login"))

    def test_t03_at_rule_fires(self):
        self.assertIn("at_symbol", rules("example.com@host.example"))

    def test_t04_excessive_subdomains(self):
        self.assertIn("subdomains", rules("a.b.c.d.example.net"))

    def test_t05_garbage_rejected(self):
        with self.assertRaises(InvalidURLError):
            analyze_url("not a url")

    # Extra coverage
    def test_three_subdomains_not_flagged(self):
        self.assertNotIn("subdomains", rules("a.b.c.example.net"))

    def test_long_url(self):
        self.assertIn("long_url", rules("http://example.com/" + "a" * 80))

    def test_shortener(self):
        self.assertIn("shortener", rules("https://bit.ly/abc123"))

    def test_keywords_weights(self):
        one = [r for r in analyze_url("example.net/login").reasons if r["rule"] == "keywords"][0]
        two = [r for r in analyze_url("example.net/verify-login").reasons if r["rule"] == "keywords"][0]
        self.assertEqual((one["points"], two["points"]), (5, 10))

    def test_brand_impersonation(self):
        self.assertIn("misleading_domain", rules("http://paypal-secure.example.net/signin"))
        self.assertIn("misleading_domain", rules("http://paypa1.com"))

    def test_real_brand_domain_not_flagged_as_impersonation(self):
        self.assertNotIn("misleading_domain", rules("https://accounts.google.com/"))

    def test_decimal_ip_detected(self):
        self.assertIn("ip_host", rules("http://3232235777/"))

    def test_rejects_other_schemes_and_empty(self):
        for bad in ("ftp://example.com", "javascript:alert(1)", "mailto:a@b.com", "", "   ", "localhost"):
            with self.assertRaises(InvalidURLError, msg=bad):
                analyze_url(bad)

    def test_score_in_range_and_levels(self):
        r = analyze_url("http://secure-login.example.net@203.0.113.10/verify")
        self.assertTrue(0 <= r.score <= 100)
        self.assertEqual(r.level, "High")


class NewFeatureTests(unittest.TestCase):
    def test_typosquat_detected(self):
        r = analyze_url("http://gooogle.com")
        self.assertIn("misleading_domain", {x["rule"] for x in r.reasons})
        self.assertIn("misspelling", " ".join(x["detail"] for x in r.reasons))

    def test_typosquat_ignores_real_and_unrelated_domains(self):
        for ok in ("https://www.google.com", "https://accounts.google.co.in", "https://example.com", "https://github.com"):
            self.assertNotIn("misleading_domain", rules(ok), ok)

    def test_breakdown_parts_rebuild_the_url(self):
        for u in ("http://user@sub.example.co.in:8080/a?b=1#c", "http://203.0.113.10:80/x", "https://example.com"):
            r = analyze_url(u)
            self.assertEqual("".join(b["text"] for b in r.breakdown), r.url)

    def test_breakdown_labels(self):
        parts = {b["part"]: b["text"] for b in analyze_url("http://a.b.example.com/p").breakdown}
        self.assertEqual(parts["subdomain"], "a.b.")
        self.assertEqual(parts["domain"], "example.com")
        self.assertEqual(parts["path"], "/p")


class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(db_path=os.path.join(self.tmp.name, "t.db"))
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_and_history(self):
        res = self.client.post("/api/scan", json={"url": "http://203.0.113.10/login"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("score", res.get_json())
        hist = self.client.get("/api/history").get_json()["history"]
        self.assertEqual(len(hist), 1)
        self.client.post("/api/history/clear")
        self.assertEqual(self.client.get("/api/history").get_json()["history"], [])

    def test_invalid_input_returns_400(self):
        self.assertEqual(self.client.post("/api/scan", json={"url": "not a url"}).status_code, 400)
        self.assertEqual(self.client.post("/api/scan", json={}).status_code, 400)
        self.assertEqual(self.client.post("/api/scan", data="x").status_code, 400)

    def test_bulk_scan(self):
        res = self.client.post("/api/bulk", json={"urls": ["http://203.0.113.10/login", "not a url", "https://example.com", 5]})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(len(data["results"]), 4)
        self.assertEqual(data["counts"]["Invalid"], 2)
        self.assertEqual(data["results"][0]["rules"], ["ip_host", "keywords"])
        self.assertEqual(len(self.client.get("/api/history").get_json()["history"]), 2)

    def test_bulk_validation(self):
        self.assertEqual(self.client.post("/api/bulk", json={"urls": []}).status_code, 400)
        self.assertEqual(self.client.post("/api/bulk", json={"urls": ["example.com"] * 51}).status_code, 400)
        self.assertEqual(self.client.post("/api/bulk", json={"nope": 1}).status_code, 400)

    def test_single_scan_stays_small(self):
        res = self.client.post("/api/scan", json={"url": "a" * 20000})
        self.assertEqual(res.status_code, 413)

    def test_homepage(self):
        self.assertEqual(self.client.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()
