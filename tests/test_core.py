"""Offline unit tests for xssforge (no network, no browser required)."""
import base64
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import payloads as P
import xf_browser
import xf_context
import xf_mutate
import xf_openapi
import xf_points
import xssforge as X


class CorpusTests(unittest.TestCase):
    def test_corpus_size_over_1500(self):
        self.assertGreaterEqual(P.corpus_size(), 1500)

    def test_every_category_has_300(self):
        for cat, items in P.PAYLOADS.items():
            self.assertGreaterEqual(len(items), 300, "category %s has %d" % (cat, len(items)))

    def test_every_payload_has_bypass(self):
        missing = []
        for cat, items in P.PAYLOADS.items():
            for name, payload in items:
                if not P.bypass_variants(payload, limit=1):
                    missing.append((cat, name, payload))
                    if len(missing) >= 5:
                        break
            if len(missing) >= 5:
                break
        self.assertFalse(missing, "no bypass for: %r" % (missing,))

    def test_bypass_preserves_placeholders(self):
        phs = ("__M__", "__B64__", "__B64DOC__", "__FCC__", "__CB__")
        checked = 0
        for cat, items in P.PAYLOADS.items():
            for name, payload in items[:40]:
                for _, got in P.bypass_variants(payload, limit=6):
                    for ph in phs:
                        if ph in payload:
                            self.assertIn(ph, got, (cat, name, ph, got))
                    checked += 1
        self.assertGreater(checked, 0)

    def test_encoder_decoder_breadth(self):
        self.assertGreaterEqual(len(P.ENCODERS), 30)
        self.assertGreaterEqual(len(P.DECODERS), 10)
        enc = P.ENCODERS["url"]("<script>alert('__M__')</script>")
        dec = dict(P.decode_all(enc))
        self.assertIn("<script>", dec.get("url", ""))

    def test_canaryize_keeps_token(self):
        out = P.canaryize("<script>alert('__M__')</script>", "abc123")
        self.assertIn("abc123", out)
        self.assertIn("<script", out)

    def test_canaryize_rewrites_existing_call(self):
        out = P.canaryize("<svg onload=alert(1)>", "tok9")
        self.assertIn("tok9", out)

    def test_canaryize_nested_string_keeps_js_valid(self):
        out = P.canaryize("<script>eval('alert(1)')</script>", "tok9")
        self.assertIn("tok9", out)
        self.assertIn('alert("tok9")', out)

    def test_canaryize_new_function_string(self):
        out = P.canaryize("<script>new Function('alert(1)')()</script>", "tok9")
        self.assertIn('alert("tok9")', out)

    def test_canaryize_single_quoted_attribute(self):
        out = P.canaryize("<img src='1' onerror='alert(1)'>", "tok9")
        self.assertIn('onerror=\'alert("tok9")\'', out)

    def test_canaryize_nested_paren_args(self):
        out = P.canaryize(
            "<script>alert(String.fromCharCode(88,83,83))</script>", "tok9")
        self.assertIn("tok9", out)

    def test_canaryize_evade_call_forms(self):
        for p in ("<img src=x onerror=alert.bind()(1)>",
                  "' onmouseover=[8].find(alert)(1) x='",
                  "<script>alert.call(this,1)</script>",
                  "<script>alert.apply(this,[1])</script>"):
            self.assertIn("tok9", P.canaryize(p, "tok9"), p)

    def test_canaryize_throw_onerror_eval(self):
        out = P.canaryize(
            "<script>throw onerror=eval,'alert\\x281\\x29'</script>", "tok9")
        self.assertIn("tok9", out)

    def test_canaryize_encoded_call_name(self):
        for p in (r"<script>eval('\x61lert(1)')</script>",
                  r"<script>eval('\141lert(1)')</script>"):
            out = P.canaryize(p, "tok9")
            self.assertIn("tok9", out)

    def test_canaryize_regex_style_quote_less(self):
        P.set_canary_style("regex")
        try:
            out = P.canaryize("<svg onload=alert(1)>", "tok9")
            self.assertIn("alert(/tok9/)", out)
        finally:
            P.set_canary_style("quoted")

    def test_canaryize_ident_style_keeps_token(self):
        P.set_canary_style("ident")
        try:
            out = P.canaryize("<svg onload=alert(1)>", "zqtok123")
            self.assertIn("alert(zqtok123)", out)
        finally:
            P.set_canary_style("quoted")

    def test_backtick_attr_dq_payloads_present(self):
        items = dict(P.CURATED["attr_dq"])
        self.assertIn("backtick-img", items)
        self.assertIn("backtick-script", items)

    def test_case_bypass_keeps_js_identifier_valid(self):
        p = "</script><img src=x onerror=alert('__M__')>"
        variants = dict(P.bypass_variants(p, "html", 20))
        case = variants.get("bypass:case", "")
        self.assertIn("alert(", case)
        self.assertNotIn("aLeRt", case)
        self.assertIn("</sCrIpT>", case)
        self.assertIn("oNeRrOr", case)

    def test_lt_only_encoder_keeps_alert_executable(self):
        payload = "<script>alert('__M__')</script>"
        self.assertEqual(P.ENCODERS["lt-url"](payload),
                         "%3Cscript>alert('__M__')%3C/script>")
        self.assertIn("alert('__M__')", P.ENCODERS["lt-html"](payload))
        self.assertEqual(P.DECODERS["lt-url"]("%3Cscript>"), "<script>")

    def test_encoders_roundtrip_url(self):
        val = P.ENCODERS["url"]("<img src=x onerror=alert('__M__')>")
        self.assertIn("%3C", val)


class WafPayloadQualityTests(unittest.TestCase):
    def test_waf_set_has_working_bases(self):
        waf = P.PAYLOADS["waf"]
        self.assertGreaterEqual(len(waf), 300)
        bases = [p for n, p in waf if n == "bulk:waf-base"]
        self.assertGreaterEqual(len(bases), 25)
        for p in bases:
            self.assertTrue("__M__" in p or "__B64__" in p or "__FCC__" in p, p)

    def test_waf_set_has_no_dead_templates(self):
        bad = ("on/**/", "<scr<!", "<scr<scr", "src=x/oN", "/src=x/",
               "&#x20;/on", "charset=utf-7", "\uff1cscript")
        for name, p in P.PAYLOADS["waf"]:
            for b in bad:
                self.assertNotIn(b, p, "%s: %s" % (name, p))

    def test_comment_encoders_stay_executable(self):
        p = "<img src=x onerror=alert('__M__')>"
        for enc in ("comment", "comment-attr"):
            out = P.ENCODERS[enc](p)
            self.assertIn("alert", out)
            self.assertRegex(out, r"alert\s*/\*\*/\s*\(")
            self.assertNotIn("<scr<!---->ipt", out)
            self.assertNotIn("on/**/error", out)
        for name, out in P.bypass_variants(p, "html", 20):
            self.assertNotIn("on/**/error", out, name)

    def test_frame_log_forwarding_hooks(self):
        js = xf_browser._init_js("zqTOKEN")
        self.assertIn("postMessage('__XF__:'+entry", js)
        self.assertIn("addEventListener('message'", js)
        self.assertIn("window.top.__xf.push(entry)", js)
        self.assertIn("w.frames.length", open(
            os.path.join(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "xf_browser.py"),
            encoding="utf-8").read())

    def test_retokenize_plain_vs_encoded(self):
        tok = "zqSCANTOKEN"
        plain = "<img src=x onerror=alert('%s')>" % tok
        v, t, changed = xf_browser.retokenize(plain, tok)
        self.assertTrue(changed)
        self.assertNotEqual(t, tok)
        self.assertIn(t, v)
        # base64 / charcode payloads carry no literal token -> keep it
        for raw in ("<svg onload=eval(atob('__B64__'))>",
                    "<img src=x onerror=eval(String.fromCharCode(__FCC__))>"):
            val = P.canaryize(raw, tok)
            self.assertNotIn(tok, val)
            v, t, changed = xf_browser.retokenize(val, tok)
            self.assertFalse(changed)
            self.assertEqual(t, tok)
            self.assertEqual(v, val)


class ContextTests(unittest.TestCase):
    def test_html_context(self):
        ctx, idx = xf_context.classify("<html><body><div>TOKEN</div></body></html>", "TOKEN")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.get("context"), "html")

    def test_attribute_context(self):
        ctx, _ = xf_context.classify('<input value="TOKEN">', "TOKEN")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.get("context"), "attr_dq")

    def test_script_string_context(self):
        ctx, _ = xf_context.classify("<script>var a='TOKEN';</script>", "TOKEN")
        self.assertIsNotNone(ctx)
        self.assertIn("script", ctx.get("context"))

    def test_style_tag_with_attributes_is_css_not_html(self):
        # A real-world <style type="text/css"> / <style nonce="..."> content
        # must be classified as CSS, or CSS-exfil payloads are never tried.
        for open_tag in ('<style type="text/css">', '<style nonce="n-abc">',
                         '<style media="screen">'):
            ctx, _ = xf_context.classify(
                "<head>%sbody{color:TOKEN}</style></head>" % open_tag, "TOKEN")
            self.assertEqual(ctx.get("context"), "css",
                             "%s content misclassified as %s" % (
                                 open_tag, ctx.get("context")))

    def test_rcdata_tag_with_attributes_stays_rcdata(self):
        ctx, _ = xf_context.classify("<textarea rows=5>TOKEN</textarea>", "TOKEN")
        self.assertEqual(ctx.get("context"), "rcdata")

    def test_self_closing_raw_tag_leaves_data_state(self):
        # <style/> closes the element: following text is ordinary HTML.
        ctx, _ = xf_context.classify("<style/>TOKEN", "TOKEN")
        self.assertEqual(ctx.get("context"), "html")

    def test_encoding_hint_quote_escaped_is_entity_escaped(self):
        import html
        payload = "<script>alert('TOKEN')</script>"
        body = "<pre>Hello %s</pre>" % html.escape(payload, quote=True)
        self.assertEqual(
            xf_context.response_encoding_hint(body, payload, "TOKEN"),
            "html-entity-escaped")

    def test_encoding_hint_angle_only_still_entity_escaped(self):
        payload = "<script>alert('TOKEN')</script>"
        body = payload.replace("<", "&lt;").replace(">", "&gt;")
        self.assertEqual(
            xf_context.response_encoding_hint(body, payload, "TOKEN"),
            "html-entity-escaped")

    def test_encoding_hint_raw_reflection(self):
        payload = "<svg onload=alert('TOKEN')>"
        self.assertEqual(
            xf_context.response_encoding_hint(payload, payload, "TOKEN"), "raw")

    def test_encoding_hint_percent_encoded_request_uri(self):
        # Frameworks that echo REQUEST_URI turn the payload into %XX text: the
        # browser renders it literally, so it must never be graded as mutated
        # (which previously scored 55/LIKELY and produced false positives).
        payload = "</textarea><svg onload=alert('qztoken')>"
        body = ("<title>Buy a lab /shop/image.php?id=%3c%2ftextarea%3e"
                "%3csvg%20onload%3dalert%28%27qztoken%27%29%3e</title>")
        self.assertEqual(
            xf_context.response_encoding_hint(body, payload, "qztoken"),
            "percent-encoded")

    def test_encoding_hint_percent_encoded_is_case_insensitive(self):
        payload = "</TEXTAREA><SVG ONLOAD=alert('qztoken')>"
        body = "%3c%2ftextarea%3e%3csvg%20onload%3dalert%28%27qztoken%27%29%3e"
        self.assertEqual(
            xf_context.response_encoding_hint(body, payload, "qztoken"),
            "percent-encoded")

    def test_encoding_hint_plain_percent_in_body_is_not_encoded_echo(self):
        payload = "</textarea><svg onload=alert('TOKEN')>"
        body = "<p>50% off</p> TOKEN"
        self.assertEqual(
            xf_context.response_encoding_hint(body, payload, "TOKEN"),
            "mutated")

    def test_percent_encoded_is_not_executable_score(self):
        payload = "</textarea><svg onload=alert('TOKEN')>"
        reflection = {"encoding": "percent-encoded", "raw": False}
        ctx = {"context": "rcdata"}
        self.assertLess(X.score_candidate(payload, ctx, reflection), 40)

    def test_encoded_status_grades_informational(self):
        import xf_evidence
        cand = {"name": "encoded-echo", "status": "ENCODED",
                "reflection": {"encoding": "percent-encoded"}, "confidence": 5}
        tier, method, reason = xf_evidence.grade({}, cand)
        self.assertEqual(tier, "I")
        self.assertEqual(method, "encoded-reflection")
        self.assertIn("inert", reason)

    def test_summary_likely_counts_only_actionable_tier(self):
        # A result whose candidates are all reflection-only (R) or
        # informational (I) is not a "likely" finding.
        import xf_report
        import xf_evidence
        results = [{"param": "q", "location": "query", "confirmed": False,
                    "candidates": [{"name": "encoded-echo", "status": "ENCODED",
                                    "confidence": 5, "tier": "I"}]},
                   {"param": "r", "location": "query", "confirmed": False,
                    "candidates": [{"name": "x", "status": "REFLECTED",
                                    "confidence": 40, "tier": "R"}]},
                   {"param": "s", "location": "query", "confirmed": False,
                    "candidates": [{"name": "svg", "status": "LIKELY",
                                    "confidence": 80, "tier": "A"}]}]
        s = xf_report.summary(results, {})
        self.assertEqual(s["likely"], 1)
        self.assertEqual(s["points"], 3)

    def test_canaryize_noquote_survives_quote_escaping(self):
        self.assertEqual(
            P.canaryize_noquote("alert('zqabc1234')", "zqabc1234", "regex"),
            "alert(/zqabc1234/)")
        self.assertEqual(
            P.canaryize_noquote("alert('zqabc1234')", "zqabc1234", "template"),
            "alert(`zqabc1234`)")


class RawRequestLineTests(unittest.TestCase):
    def test_raw_target_keeps_quotes_and_encodes_spaces(self):
        out = xf_points.raw_target_safe('/x?q="><svg onload=alert(1)>')
        self.assertIn('"', out)
        self.assertIn("<svg", out)
        self.assertIn("%20", out)
        self.assertNotIn(" ", out)

    def test_raw_target_encodes_controls(self):
        out = xf_points.raw_target_safe("/x?a=1\r\nInjected: yes")
        self.assertNotIn("\r", out)
        self.assertNotIn("\n", out)
        self.assertIn("%0D%0A", out)

    def test_raw_request_text_is_replayable(self):
        opts = X.Options(raw_inject=True)
        point = xf_points.Point(label="query:q", method="GET",
                                url="https://example.test/x?q=1",
                                location="query", name="q",
                                data={"q": "1"})
        text = X._raw_request_text(point, '"><script>alert(1)</script> a',
                                   opts)
        self.assertTrue(text.startswith("GET /x?q="))
        self.assertIn('"><script>alert(1)</script>%20a', text)
        self.assertIn("Host: example.test", text)

    def test_cli_exposes_raw_auto_toggle(self):
        parser = X.build_argparser()
        self.assertTrue(X.Options().raw_auto)
        self.assertFalse(parser.parse_args(["--no-raw-auto"]).raw_auto)
        self.assertTrue(parser.parse_args(["--raw-inject"]).raw_inject)


class FakeDriver:
    """Minimal Selenium stand-in for _block_reason unit tests."""

    def __init__(self, title="", text="", url="", elements=()):
        self._title = title
        self._text = text
        self._url = url
        self._elements = list(elements)

    @property
    def title(self):
        return self._title

    @property
    def current_url(self):
        return self._url

    def execute_script(self, *_a, **_k):
        return self._text

    def find_elements(self, *_a, **_k):
        return self._elements


class BlockReasonTests(unittest.TestCase):
    def test_recaptcha_widget_on_content_page_is_not_blocked(self):
        # Many sites embed Google's invisible reCAPTCHA anchor frame on an
        # ordinary results page; the element alone must not look like a WAF
        # interstitial or every verified hit is discarded.
        d = FakeDriver(title="example.test - IT knowledge base",
                       text="Search results " * 200,
                       url="https://example.test/index.php",
                       elements=[object()])
        self.assertIsNone(xf_browser._block_reason(d))

    def test_cloudflare_interstitial_is_blocked(self):
        d = FakeDriver(title="Just a moment...",
                       text="Verifying you are human. This may take a few seconds.",
                       url="https://target.example/cdn-cgi/challenge",
                       elements=[object()])
        self.assertIsNotNone(xf_browser._block_reason(d))

    def test_empty_challenge_page_is_blocked(self):
        d = FakeDriver(title="Attention Required! | Cloudflare",
                       text="", url="https://target.example/x",
                       elements=[])
        self.assertIsNotNone(xf_browser._block_reason(d))


class MultiReflectionContextTests(unittest.TestCase):
    def test_prefers_attribute_over_href_echo(self):
        # A target can echo the token in language-switch hrefs first, and only
        # later inside a hidden input value. The attribute is the injectable
        # sink, so classify must not stop at the href.
        body = (
            '<a href="index.php?id=41&amp;L=0&amp;cat=TOKEN">en</a>'
            '<a href="index.php?id=41&amp;L=1&amp;cat=TOKEN">de</a>'
            '<input type="hidden" name="cat" value="TOKEN" />'
        )
        ctx, _ = xf_context.classify(body, "TOKEN")
        self.assertEqual(ctx.get("context"), "attr_dq")

    def test_keeps_first_occurrence_when_already_injectable(self):
        body = '<div>TOKEN</div><input value="TOKEN">'
        ctx, _ = xf_context.classify(body, "TOKEN")
        self.assertEqual(ctx.get("context"), "html")

    def test_single_href_reflection_stays_url(self):
        body = '<a href="/next?q=TOKEN">go</a>'
        ctx, _ = xf_context.classify(body, "TOKEN")
        self.assertEqual(ctx.get("context"), "url")


class MutationTests(unittest.TestCase):
    def test_mutations_preserve_marker(self):
        out = xf_mutate.mutate("<img src=x onerror=alert('__M__')>", "html", 10)
        self.assertTrue(out)
        for _, payload in out:
            self.assertIn("__M__", payload)

    def test_concat_and_split_mutations_are_valid_js(self):
        out = dict(xf_mutate.mutate("alert('__M__')", "html", 30))
        self.assertIn("window['ale'+'rt'](", out.get("mut:html:concat-call", ""))
        self.assertIn("self['al'+'ert'](", out.get("mut:html:split-call", ""))
        self.assertNotIn("'''](", out.get("mut:html:concat-call", ""))
        self.assertEqual(out.get("mut:html:backtick-call"), "alert`'__M__'`")

    def test_mutations_are_unique(self):
        out = xf_mutate.mutate("<svg onload=alert('__M__')>", "attr_dq", 40)
        self.assertEqual(len({p for _, p in out}), len(out))


class PointTests(unittest.TestCase):
    def test_query_point_request(self):
        pts = xf_points.points_from_url("http://x.test/?a=1&b=2")
        self.assertEqual(len(pts), 2)
        class O:
            timeout = 5
            insecure = True
        kwargs, _ = xf_points.build_request(pts[0], "PAY", O())
        self.assertIn("a=PAY", kwargs["url"])

    def test_json_point_request(self):
        pts = xf_points.points_from_data("http://x.test/api", '{"q":"v","n":{"x":1}}')
        self.assertEqual(len(pts), 2)
        class O:
            timeout = 5
            insecure = True
        kwargs, _ = xf_points.build_request(pts[0], "PAY", O())
        self.assertIn("PAY", json.dumps(kwargs["json"]))


class OpenAPITests(unittest.TestCase):
    def test_spec_to_points(self):
        spec = {
            "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
            "servers": [{"url": "http://api.test"}],
            "paths": {
                "/search": {"get": {"parameters": [
                    {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
                "/user/{name}": {"get": {"parameters": [
                    {"name": "name", "in": "path", "schema": {"type": "string"}}]}},
                "/data": {"post": {"requestBody": {"content": {
                    "application/json": {"schema": {"type": "object", "properties": {
                        "msg": {"type": "string"}}}}}}}},
            },
        }
        pts = xf_openapi.points_from_spec(spec)
        labels = [p.label for p in pts]
        self.assertTrue(any(p.location == "query" for p in pts))
        self.assertTrue(any(p.location == "path" for p in pts))
        self.assertTrue(any(p.location == "json" for p in pts), labels)


class InteractshCryptoTests(unittest.TestCase):
    def test_decrypt_ctr_roundtrip(self):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        except Exception:
            self.skipTest("cryptography not installed")
        import secrets
        import xf_interactsh
        obj = xf_interactsh.Interactsh.__new__(xf_interactsh.Interactsh)
        obj._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        aes_key = secrets.token_bytes(32)
        iv = secrets.token_bytes(16)
        payload = json.dumps({"protocol": "http", "full-id": "abc123.oast.fun"}).encode()
        enc = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor()
        ct = enc.update(payload) + enc.finalize()
        wrapped = obj._key.public_key().encrypt(
            aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                  algorithm=hashes.SHA256(), label=None))
        got = obj._decrypt(base64.b64encode(wrapped).decode(),
                           base64.b64encode(iv + ct).decode())
        self.assertEqual(got["protocol"], "http")


class ArgvTests(unittest.TestCase):
    def setUp(self):
        import xssforge
        self.xssforge = xssforge
        self.ap = xssforge.build_argparser()

    def test_combined_flags_are_split(self):
        argv = ["-u", "https://example.com/?q=x",
                "--authorized-browser--auto", "--first-hit"]
        got = self.xssforge.normalize_argv(argv, self.ap)
        self.assertEqual(got, ["-u", "https://example.com/?q=x",
                               "--authorized", "--browser", "--auto", "--first-hit"])

    def test_unknown_and_value_options_are_untouched(self):
        argv = ["--encode", "url--html-dec", "--data", "a--b", "--totally-unknown"]
        self.assertEqual(self.xssforge.normalize_argv(argv, self.ap), argv)

    def test_parsed_combined_flags_enable_all_switches(self):
        argv = self.xssforge.normalize_argv(
            ["-u", "https://example.com/?q=x",
             "--authorized-browser--auto", "--first-hit"], self.ap)
        a = self.ap.parse_args(argv)
        self.assertTrue(a.authorized)
        self.assertTrue(a.browser)
        self.assertTrue(a.auto)
        self.assertTrue(a.first_hit)

    def test_raw_inject_keeps_literal_bytes(self):
        import xf_points
        opts = self.xssforge.Options(raw_inject=True)
        pt = xf_points.Point("query:id", "GET", "https://example.com/p?id=1",
                             "query", "id", {"id": "1"})
        kwargs, _ = xf_points.build_request(pt, '"><script>alert(1)</script>', opts)
        self.assertIn('id="><script>alert(1)</script>', kwargs["url"])

    def test_normal_mode_url_encodes(self):
        import xf_points
        opts = self.xssforge.Options()
        pt = xf_points.Point("query:id", "GET", "https://example.com/p?id=1",
                             "query", "id", {"id": "1"})
        kwargs, _ = xf_points.build_request(pt, '"><script>alert(1)</script>', opts)
        self.assertIn("id=%22%3E%3Cscript%3E", kwargs["url"])

    def test_no_switches_keep_defaults(self):
        a = self.ap.parse_args(["-u", "https://example.com/?q=x", "--auto",
                                "--no-browser", "--no-first-hit"])
        self.assertTrue(a.no_browser)
        self.assertTrue(a.no_first_hit)


class GapPayloadTests(unittest.TestCase):
    def test_new_encoders(self):
        self.assertIn("url4", P.ENCODERS)
        self.assertTrue(P.ENCODERS["url4"]("<").startswith("%25"))

    def test_gap_families_present(self):
        names = {cat: {n for n, _ in items} for cat, items in P.PAYLOADS.items()}
        self.assertIn("gap:poly-svg", names["waf"])
        self.assertIn("gap:hpp-concat", names["waf"])
        self.assertIn("gap:split-eval", names["script"])
        self.assertIn("gap:clobber-action", names["dom"])
        self.assertIn("gap:tt-policy", names["csp"])


class StructuralTests(unittest.TestCase):
    def test_hpp_repeats_param(self):
        import xf_struct
        pairs = xf_struct.hpp_pairs(
            "q", "1'&__HPP__=alert('__M__')&'2", 3)
        self.assertEqual([k for k, _ in pairs], ["q", "q", "q"])

        class O:
            hpp = True
            hpp_parts = 3
            structural = False
            structural_pad = 8
            timeout = 5
            insecure = True
            raw_inject = False

        pt = xf_points.Point("query:q", "GET", "http://x.test/?q=1",
                             "query", "q", data={"q": "1"})
        variants = xf_struct.all_variants(pt, "PAY", O())
        self.assertTrue(any(name == "hpp:repeat" for name, _, _ in variants))
        variant = next(v for v in variants if v[0] == "hpp:repeat")
        kwargs, _ = xf_points.build_request(variant[1], variant[2], O())
        self.assertGreaterEqual(kwargs["url"].count("q="), 3)

    def test_duplicate_json_keys(self):
        import xf_struct
        body = xf_struct.duplicate_json_body({"q": "safe"}, ("q",), "PAY")
        self.assertEqual(body.count('"q"'), 2)
        self.assertIn('"PAY"', body)


class CstiTests(unittest.TestCase):
    def test_escaped_angular_reflection(self):
        import xf_csti
        body = ('<script src="/angular.min.js"></script>'
                '<div>{{ &lt;img src=x onerror=alert(1)&gt; zqabc }}</div>')
        findings = xf_csti.detect(body, "zqabc")
        self.assertTrue(findings)
        self.assertEqual(findings[0]["context"], "csti")
        self.assertGreaterEqual(findings[0]["confidence"], 60)


class ImportTests(unittest.TestCase):
    def test_postman_import(self):
        import xf_import
        collection = {"item": [{"request": {
            "method": "POST",
            "url": {"raw": "http://x.test/?a=1"},
            "header": [{"key": "X-Test", "value": "1"}],
            "body": {"mode": "raw", "raw": "q=v"},
        }}]}
        pts = xf_import.postman_points(collection)
        self.assertTrue(any(p.location == "query" for p in pts))
        self.assertTrue(any(p.location == "form" for p in pts))
        self.assertTrue(all(p.meta["headers"]["X-Test"] == "1" for p in pts))

    def test_har_import(self):
        import xf_import
        har = {"log": {"entries": [{"request": {
            "method": "GET", "url": "http://x.test/?b=2", "headers": [],
        }}]}}
        pts = xf_import.har_points(har)
        self.assertTrue(pts)
        self.assertEqual(pts[0].method, "GET")


class InjectionTests(unittest.TestCase):
    def test_mine_names(self):
        import xf_inject
        html = ('<input name="search" id="q">'
                '<script>var debug = 1; window.cfg = {};</script>')
        names = xf_inject.mine_names(html)
        self.assertIn("search", names)
        self.assertIn("debug", names)
        self.assertIn("q", xf_inject.mine_names('<input name="q">'))
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("x\nlongname\n")
            path = fh.name
        try:
            self.assertEqual(xf_inject.load_wordlist(path), ["x", "longname"])
        finally:
            os.unlink(path)

    def test_sweep_headers_cookies(self):
        import types
        import xf_inject
        opts = types.SimpleNamespace(
            headers={"X-A": "1"}, inject_headers=[],
            cookie="a=1; b=2", cookie_file="", inject_cookies=[])
        self.assertIn("X-Forwarded-For", xf_inject.sweep_headers(opts))
        self.assertIn("a", xf_inject.sweep_cookies(opts))
        self.assertEqual(xf_inject.cookie_map(opts), {"a": "1", "b": "2"})


class MassTests(unittest.TestCase):
    def test_normalize_and_strip(self):
        import xf_mass
        self.assertEqual(
            xf_mass.normalize_url("http://X.test/a/?b=2&a=1"),
            "http://x.test/a?a=1&b=2")
        argv = ["--mass", "urls.txt", "-u", "http://old.test", "--authorized",
                "--hpp"]
        out = xf_mass.strip_mass_args(argv)
        self.assertNotIn("--mass", out)
        self.assertNotIn("-u", out)
        self.assertIn("--authorized", out)
        self.assertIn("--hpp", out)


class DomSinkTests(unittest.TestCase):
    def test_expanded_sinks(self):
        import xf_dom
        names = {name for name, _ in xf_dom.SINKS}
        self.assertIn("FileReader.readAsText", names)
        self.assertIn("clipboard.readText", names)
        self.assertIn("document.currentScript", names)


class ReportFilterTests(unittest.TestCase):
    def test_high_confidence_filter(self):
        import xf_report
        results = [{"candidates": [
            {"status": "REFLECTED", "confidence": 45},
            {"status": "LIKELY", "confidence": 70},
            {"status": "LIKELY", "confidence": 95},
        ]}]
        dropped = xf_report.filter_low_confidence(results, "high")
        self.assertEqual(dropped, 2)
        self.assertEqual(len(results[0]["candidates"]), 1)


class RealWorldVectorTests(unittest.TestCase):
    def test_realworld_block_merged(self):
        for cat, items in P.REALWORLD_2026.items():
            self.assertTrue(items, cat)
            corpus = {p for _, p in P.PAYLOADS.get(cat, [])}
            for name, payload in items:
                self.assertIn(payload, corpus, (cat, name))

    def test_realworld_placeholders_and_canary(self):
        for cat, items in P.REALWORLD_2026.items():
            for name, payload in items:
                self.assertIn("__M__", payload, (cat, name))
                got = P.fill(payload, "tok123")
                self.assertNotIn("__M__", got)
                self.assertIn("tok123", got)

    def test_dompurify_recontext_vectors(self):
        ps = dict((n, p) for n, p in P.REALWORLD_2026["mxss"])
        for wrapper in ("xmp", "noscript", "textarea", "iframe", "noembed", "noframes"):
            self.assertIn("</" + wrapper, ps["dp-%s-recontext" % wrapper])
            self.assertIn("onerror=alert", ps["dp-%s-recontext" % wrapper])

    def test_firewall_mirrors_waf(self):
        self.assertEqual(len(P.PAYLOADS["firewall"]), len(P.PAYLOADS["waf"]))
        self.assertEqual(P.PAYLOADS["firewall"], P.PAYLOADS["waf"])


if __name__ == "__main__":
    unittest.main()
