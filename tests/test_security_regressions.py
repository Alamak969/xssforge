"""Regression tests for authorization, TLS, browser evidence and crawl scope."""
import os, sys, unittest, subprocess, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch, Mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Browser module imports scanner request helpers; stub them because these tests
# exercise its pure evidence classifier and do not launch a browser.
from types import ModuleType
sys.modules.setdefault("xf_points", ModuleType("xf_points"))
sys.modules.setdefault("xf_verify", ModuleType("xf_verify"))
import xf_browser
import xf_crawl
import xf_interactsh

class AuthorizationGateTests(unittest.TestCase):
    def test_cli_url_without_authorization_exits_without_network(self):
        class Handler(BaseHTTPRequestHandler):
            hits = 0
            def do_GET(self):
                Handler.hits += 1
                self.send_response(200); self.end_headers()
            def log_message(self, *args): pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            script = os.path.join(os.path.dirname(__file__), "..", "xssforge.py")
            result = subprocess.run([sys.executable, script, "-u", "http://127.0.0.1:%d/" % server.server_address[1], "--no-banner"], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(Handler.hits, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_offline_stats_need_no_authorization(self):
        script = os.path.join(os.path.dirname(__file__), "..", "xssforge.py")
        result = subprocess.run([sys.executable, script, "--stats", "--no-banner"], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_target_probes_are_guarded_before_advice_probe(self):
        from pathlib import Path
        source = (Path(__file__).parent.parent / "xssforge.py").read_text(encoding="utf-8")
        guard = source.index("if target_requested and not a.authorized:")
        first_probe = source.index("xf_advice.probe(a.url, a)")
        self.assertLess(guard, first_probe)
        self.assertIn("if a.stats or a.list_payloads:", source[:guard])

class InteractshTLSTests(unittest.TestCase):
    def test_default_session_verifies_tls_and_registration_never_downgrades(self):
        client = xf_interactsh.Interactsh.__new__(xf_interactsh.Interactsh)
        client.insecure = False; client.scheme = "https"; client.server = "example.test"
        client.correlation_id = "a" * 20; client.secret = "secret"; client.public_key = "key"
        client.timeout = 3.0; client.error = ""
        client.session = Mock(); client.session.post.return_value = SimpleNamespace(status_code=200, text="success")
        client.error = ""
        self.assertTrue(client._register("example.test"))
        args, kwargs = client.session.post.call_args
        self.assertTrue(args[0].startswith("https://")); self.assertTrue(kwargs["verify"])
        self.assertEqual(client.session.post.call_count, 1)
        client.session.get.return_value = Mock()
        client.session.get.return_value.json.return_value = {}
        import threading
        client.available = True; client.server = "example.test"; client.scheme = "https"
        client._lock = threading.Lock(); client._seen = set(); client.hits = []
        client.poll()
        _, poll_kwargs = client.session.get.call_args
        self.assertTrue(poll_kwargs["verify"])

    def test_explicit_http_requires_insecure_opt_in(self):
        client = xf_interactsh.Interactsh(server="http://example.test", insecure=False)
        self.assertFalse(client.available)
        self.assertIn("insecure=True", client.error)

class BrowserEvidenceTests(unittest.TestCase):
    def test_sink_observation_is_not_execution_proof(self):
        self.assertEqual(xf_browser._exec_logs(["innerHTML:token"], "token"), [])
        self.assertEqual(xf_browser._exec_logs(["alert:token"], "token"), ["alert:token"])

class CrawlScopeTests(unittest.TestCase):
    def crawler(self, url="https://app.example.co.uk:443/", sub=True):
        return xf_crawl.Crawler(None, SimpleNamespace(url=url, crawl_subdomains=sub))

    def test_public_suffix_does_not_expand_to_sibling_registered_domain(self):
        class Extracted:
            def __init__(self, host):
                labels = host.split(".")
                self.top_domain_under_public_suffix = ".".join(labels[-3:]) if labels[-1] == "uk" and labels[-2] == "co" else ".".join(labels[-2:])
        class PSL:
            def __call__(self, host): return Extracted(host)
        old = xf_crawl._PSL; old_mod = xf_crawl.tldextract
        xf_crawl._PSL = PSL(); xf_crawl.tldextract = object()
        try:
            c = self.crawler()
            self.assertFalse(c._same_scope("https://evil.co.uk/"))
            self.assertTrue(c._same_scope("https://api.example.co.uk/"))
            self.assertTrue(c._same_scope("https://example.co.uk/"))
        finally:
            xf_crawl._PSL = old; xf_crawl.tldextract = old_mod

    def test_scheme_port_and_credentials_are_enforced(self):
        c = self.crawler()
        self.assertFalse(c._same_scope("http://app.example.co.uk/"))
        self.assertFalse(c._same_scope("https://app.example.co.uk:444/"))
        self.assertFalse(c._same_scope("https://user:pass@app.example.co.uk/"))
        self.assertFalse(c._same_scope("javascript:alert(1)"))

if __name__ == "__main__": unittest.main()
