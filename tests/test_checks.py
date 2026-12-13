import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secgrade.checks import parse_cookie, run_checks  # noqa: E402
from secgrade.csp import analyze_csp, parse_csp  # noqa: E402
from secgrade.scoring import grade, score  # noqa: E402
from secgrade.snapshot import DNSInfo, Snapshot, TLSInfo  # noqa: E402

GOOD_HEADERS = {
    "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
    "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "permissions-policy": "camera=()",
    "cross-origin-opener-policy": "same-origin", "cross-origin-resource-policy": "same-origin",
}


def snap(headers=None, cookies=(), url="https://app.example.com/", **kw):
    h = dict(GOOD_HEADERS)
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    return Snapshot(url=url, final_url=url, status=200, headers=h, set_cookies=list(cookies), **kw)


def ids(s):
    return [f.check_id for f in run_checks(s)]


class HeaderTests(unittest.TestCase):
    def test_hardened_baseline_is_clean(self):
        self.assertEqual(ids(snap()), [])

    def test_missing_hsts(self):
        self.assertIn("HSTS-MISSING", ids(snap({"strict-transport-security": None})))

    def test_short_hsts_and_subdomains(self):
        got = ids(snap({"strict-transport-security": "max-age=3600"}))
        self.assertIn("HSTS-SHORT", got)
        self.assertIn("HSTS-NO-SUBDOMAINS", got)

    def test_hsts_not_required_on_http(self):
        got = ids(snap({"strict-transport-security": None}, url="http://app.example.com/"))
        self.assertIn("TRANSPORT-HTTP", got)
        self.assertNotIn("HSTS-MISSING", got)

    def test_clickjacking(self):
        csp = "default-src 'self'; object-src 'none'; base-uri 'self'"
        self.assertIn("CLICKJACKING", ids(snap({"content-security-policy": csp})))
        self.assertNotIn("CLICKJACKING", ids(snap({"content-security-policy": csp, "x-frame-options": "DENY"})))

    def test_nosniff_referrer_permissions(self):
        got = ids(snap({"x-content-type-options": None, "referrer-policy": "unsafe-url", "permissions-policy": None}))
        self.assertTrue({"XCTO-MISSING", "REFERRER-POLICY", "PERMISSIONS-POLICY"} <= set(got))

    def test_info_disclosure(self):
        f = [x for x in run_checks(snap({"server": "Apache/2.4.41", "x-powered-by": "PHP/8.1"})) if x.check_id == "INFO-DISCLOSURE"]
        self.assertEqual(len(f), 1)
        self.assertIn("PHP/8.1", f[0].evidence)
        self.assertNotIn("INFO-DISCLOSURE", ids(snap({"server": "cloudflare"})))


class CSPTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_csp("default-src 'self'; script-src 'self' cdn.example.com;"),
                         {"default-src": ["'self'"], "script-src": ["'self'", "cdn.example.com"]})

    def test_unsafe_inline_eval_wildcard(self):
        got = {i for i, _ in analyze_csp("script-src 'self' 'unsafe-inline' 'unsafe-eval' https:")}
        self.assertTrue({"CSP-UNSAFE-INLINE", "CSP-UNSAFE-EVAL", "CSP-WILDCARD", "CSP-OBJECT-SRC", "CSP-BASE-URI"} <= got)

    def test_nonce_neutralises_unsafe_inline(self):
        got = {i for i, _ in analyze_csp("script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'")}
        self.assertEqual(got, set())

    def test_default_src_fallback(self):
        self.assertEqual(analyze_csp("default-src 'none'; base-uri 'none'"), [])
        self.assertIn("CSP-NO-SCRIPT-SRC", {i for i, _ in analyze_csp("img-src 'self'")})

    def test_report_only(self):
        got = ids(snap({"content-security-policy": None, "content-security-policy-report-only": "default-src 'self'", "x-frame-options": "DENY"}))
        self.assertIn("CSP-REPORT-ONLY", got)
        self.assertNotIn("CSP-MISSING", got)


class CookieTests(unittest.TestCase):
    def test_parse_cookie(self):
        name, attrs = parse_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.assertEqual(name, "sid")
        self.assertEqual(attrs, {"path": "/", "secure": "", "httponly": "", "samesite": "Lax"})

    def test_insecure_session_cookie(self):
        got = ids(snap(cookies=["session_id=abc; Path=/"]))
        self.assertTrue({"COOKIE-NO-SECURE", "COOKIE-NO-HTTPONLY", "COOKIE-NO-SAMESITE"} <= set(got))

    def test_samesite_none_without_secure(self):
        self.assertIn("COOKIE-SAMESITE-NONE", ids(snap(cookies=["t=1; SameSite=None"])))

    def test_csrf_cookie_may_be_js_readable(self):
        self.assertEqual(ids(snap(cookies=["csrftoken=abc; Secure; SameSite=Lax"])), [])

    def test_host_prefix_rules(self):
        self.assertIn("COOKIE-PREFIX", ids(snap(cookies=["__Host-s=1; Secure; Path=/; Domain=example.com; HttpOnly; SameSite=Lax"])))
        self.assertEqual(ids(snap(cookies=["__Host-s=1; Secure; Path=/; HttpOnly; SameSite=Lax"])), [])


class CORSTests(unittest.TestCase):
    PROBE = "https://secgrade-probe.example"

    def test_reflection_with_credentials_is_critical(self):
        f = run_checks(snap({"access-control-allow-origin": self.PROBE, "access-control-allow-credentials": "true"}))
        self.assertEqual([(x.check_id, x.severity) for x in f], [("CORS-REFLECT-CREDENTIALS", "critical")])

    def test_variants(self):
        self.assertEqual(ids(snap({"access-control-allow-origin": self.PROBE})), ["CORS-REFLECT"])
        self.assertEqual(ids(snap({"access-control-allow-origin": "null"})), ["CORS-NULL"])
        self.assertEqual(ids(snap({"access-control-allow-origin": "*", "access-control-allow-credentials": "true"})), ["CORS-WILDCARD-CREDENTIALS"])
        self.assertEqual(ids(snap({"access-control-allow-origin": "*"})), ["CORS-WILDCARD"])
        self.assertEqual(ids(snap({"access-control-allow-origin": "https://app.example.com"})), [])


class TLSAndDNSTests(unittest.TestCase):
    def test_certificate_states(self):
        self.assertEqual(ids(snap(tls=TLSInfo(protocol="TLSv1.3", days_left=-2, not_after="x"))), ["TLS-CERT-EXPIRED"])
        self.assertEqual(ids(snap(tls=TLSInfo(protocol="TLSv1.3", days_left=5, not_after="x"))), ["TLS-CERT-EXPIRING"])
        f = run_checks(snap(tls=TLSInfo(protocol="TLSv1.3", days_left=20, not_after="x")))
        self.assertEqual(f[0].severity, "medium")
        self.assertEqual(ids(snap(tls=TLSInfo(error="certificate verification failed: self signed"))), ["TLS-CERT-INVALID"])
        self.assertEqual(ids(snap(tls=TLSInfo(protocol="TLSv1.1", days_left=200))), ["TLS-OLD-PROTOCOL"])

    def test_https_redirect(self):
        self.assertEqual(ids(snap(https_redirect=False)), ["HTTPS-REDIRECT"])
        self.assertEqual(ids(snap(https_redirect=True)), [])

    def test_dns(self):
        self.assertEqual(sorted(ids(snap(dns=DNSInfo(domain="e.com")))), ["DNS-CAA-MISSING", "DNS-DMARC-MISSING", "DNS-SPF-MISSING"])
        d = DNSInfo(domain="e.com", spf=["v=spf1 +all"], dmarc=["v=DMARC1; p=none"], caa=['0 issue "letsencrypt.org"'])
        self.assertEqual(sorted(ids(snap(dns=d))), ["DNS-DMARC-NONE", "DNS-SPF-PERMISSIVE"])
        good = DNSInfo(domain="e.com", spf=["v=spf1 -all"], dmarc=["v=DMARC1; p=reject"], caa=['0 issue "pki.goog"'])
        self.assertEqual(ids(snap(dns=good)), [])
        self.assertEqual(ids(snap(dns=DNSInfo(domain="e.com", error="timeout"))), [])


class ScoringTests(unittest.TestCase):
    def test_perfect_is_a_plus(self):
        self.assertEqual((score([]), grade(100, [])), (100, "A+"))

    def test_example_snapshots(self):
        bad = run_checks(Snapshot.load(str(ROOT / "examples/insecure-shop.json")))
        good = run_checks(Snapshot.load(str(ROOT / "examples/hardened-site.json")))
        self.assertEqual(grade(score(bad), bad), "F")
        self.assertEqual(good, [])
        self.assertEqual(grade(score(good), good), "A+")

    def test_critical_caps_score(self):
        f = run_checks(snap({"access-control-allow-origin": "https://secgrade-probe.example", "access-control-allow-credentials": "true"}))
        self.assertLessEqual(score(f), 39)

    def test_medium_blocks_a_plus(self):
        f = run_checks(snap({"x-content-type-options": None}))
        self.assertEqual((score(f), grade(score(f), f)), (92, "A"))


if __name__ == "__main__":
    unittest.main()
