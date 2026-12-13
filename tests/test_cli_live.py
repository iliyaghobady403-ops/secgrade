import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secgrade.cli import main  # noqa: E402
from secgrade.collect import collect, parse_doh_answer  # noqa: E402
from secgrade.remediation import PLATFORMS, render_fix  # noqa: E402
from secgrade.checks import run_checks  # noqa: E402
from secgrade.snapshot import Snapshot  # noqa: E402

BAD = str(ROOT / "examples/insecure-shop.json")
GOOD = str(ROOT / "examples/hardened-site.json")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "Express")
        self.send_header("Set-Cookie", "sid=1; Path=/")
        self.send_header("Set-Cookie", "theme=dark; Path=/; SameSite=Lax")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b"<h1>hello</h1>")

    def log_message(self, *args):
        pass


class LiveCollectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_collect_local_server(self):
        snap = collect(self.url, timeout=5)
        self.assertEqual(snap.status, 200)
        self.assertEqual(len(snap.set_cookies), 2)
        self.assertEqual(snap.header("x-powered-by"), "Express")
        self.assertIsNone(snap.dns)  # IP targets skip DNS
        found = {f.check_id for f in run_checks(snap)}
        self.assertTrue({"TRANSPORT-HTTP", "CORS-REFLECT-CREDENTIALS", "CSP-MISSING", "COOKIE-NO-HTTPONLY", "INFO-DISCLOSURE"} <= found)

    def test_cli_live_and_snapshot_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            saved = str(Path(d) / "snap.json")
            code, out, _ = run(self.url, "-f", "json", "--save-snapshot", saved, "--min-score", "50")
            self.assertEqual(code, 1)
            live = json.loads(out)
            code2, out2, _ = run("--snapshot", saved, "-f", "json")
            self.assertEqual(code2, 0)
            self.assertEqual(json.loads(out2)["score"], live["score"])

    def test_unreachable_target(self):
        self.assertEqual(run("http://127.0.0.1:9/", "--timeout", "2")[0], 2)


class CliTests(unittest.TestCase):
    def test_text_report(self):
        code, out, _ = run("--snapshot", BAD, "--no-color")
        self.assertEqual(code, 0)
        self.assertIn(" F ", out)
        self.assertIn("CORS-REFLECT-CREDENTIALS", out)
        self.assertNotIn("\x1b[", out)

    def test_min_score_gate(self):
        self.assertEqual(run("--snapshot", BAD, "--min-score", "80", "--no-color")[0], 1)
        self.assertEqual(run("--snapshot", GOOD, "--min-score", "95", "--no-color")[0], 0)

    def test_formats(self):
        for fmt in ("json", "markdown", "html", "sarif"):
            with self.subTest(fmt=fmt):
                code, out, _ = run("--snapshot", BAD, "-f", fmt, "--fix", "nginx")
                self.assertEqual(code, 0)
                self.assertTrue(out.strip())
        doc = json.loads(run("--snapshot", BAD, "-f", "sarif")[1])
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["properties"]["grade"], "F")

    def test_missing_args(self):
        self.assertEqual(run()[0], 2)
        self.assertEqual(run("--snapshot", "/nope.json")[0], 2)

    def test_list_checks(self):
        code, out, _ = run("--list-checks")
        self.assertEqual(code, 0)
        self.assertGreaterEqual(len(out.splitlines()), 40)


class RemediationTests(unittest.TestCase):
    def setUp(self):
        self.findings = run_checks(Snapshot.load(BAD))

    def test_every_platform(self):
        for p in PLATFORMS:
            with self.subTest(platform=p):
                text = render_fix(self.findings, p)
                self.assertIn("Strict-Transport-Security", text)
                self.assertIn("Content-Security-Policy", text)
                self.assertIn("Also fix", text)

    def test_nginx_syntax(self):
        text = render_fix(self.findings, "nginx")
        self.assertIn('add_header X-Content-Type-Options "nosniff" always;', text)
        self.assertIn("server_tokens off;", text)
        self.assertIn("return 301 https://$host$request_uri;", text)

    def test_nothing_to_fix(self):
        self.assertIn("no header changes needed", render_fix([], "cloudflare"))

    def test_unknown_platform(self):
        with self.assertRaises(ValueError):
            render_fix([], "apache2000")


class DohParseTests(unittest.TestCase):
    def test_txt_and_caa(self):
        payload = {"Answer": [{"type": 16, "data": '"v=spf1 include:_spf.google.com " "-all"'},
                              {"type": 5, "data": "alias.example."},
                              {"type": 257, "data": '0 issue "letsencrypt.org"'}]}
        self.assertEqual(parse_doh_answer(payload, "TXT"), ["v=spf1 include:_spf.google.com -all"])
        self.assertEqual(parse_doh_answer(payload, "CAA"), ['0 issue "letsencrypt.org"'])
        self.assertEqual(parse_doh_answer({}, "TXT"), [])


if __name__ == "__main__":
    unittest.main()
