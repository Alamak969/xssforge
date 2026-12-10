import unittest
import types

import xf_csp
import xf_css
import xf_evidence
import xf_filterinfer
import xf_verify


class CssPayloadTests(unittest.TestCase):
    def test_surface_detection(self):
        self.assertEqual(xf_css.surface({"context": "css", "tag": "style"}), "css_block")
        self.assertEqual(
            xf_css.surface({"context": "css", "tag": "div", "attr": "style"}),
            "css_inline")
        self.assertEqual(xf_css.surface({"context": "html", "tag": "div"}), "")

    def test_block_payload_embeds_canary_and_leak(self):
        out = dict(xf_css.payloads("css_block", "http://oob/tok", "tok", 4))
        self.assertIn("http://oob/tok/x", out["css:@import"])
        self.assertIn("@import", out["css:@import"])
        selector = xf_css.payloads("css_block", "http://oob/tok", "tok", 4, "input")
        sheet = dict(selector)["css:selector"]
        self.assertIn('input[value^="a"]', sheet)
        self.assertIn("http://oob/tok/a", sheet)
        self.assertNotIn("abcdefg", sheet)  # char budget respected

    def test_inline_payload_is_style_fragment(self):
        out = dict(xf_css.payloads("css_inline", "http://oob/tok", "tok"))
        self.assertTrue(out["css:bg-inline"].startswith(";background"))
        self.assertIn("http://oob/tok/x", out["css:bg-inline"])

    def test_decode_chars_from_collaborator_path(self):
        hits = [{"path": "/ctok/7"}, {"path": "/ctok/a"}, {"path": "/ctok/7"}]
        self.assertEqual(xf_css.decode_chars(hits, "ctok"), "7a")


class CssCspTests(unittest.TestCase):
    def test_no_csp_is_fully_feasible(self):
        f = xf_csp.css_exfil_feasible({})
        self.assertTrue(f["feasible"] and f["shape_a"] and f["shape_b"])
        self.assertEqual(f["grade_cap"], "")

    def test_inline_and_external_allowed(self):
        info = {"present": True, "style_src": ["'unsafe-inline'", "https://cdn.example"],
                "style_hosts": ["https://cdn.example"]}
        f = xf_csp.css_exfil_feasible(info)
        self.assertTrue(f["shape_a"] and f["shape_b"])
        self.assertEqual(f["grade_cap"], "")

    def test_external_denied_caps_grade(self):
        info = {"present": True, "style_src": ["'unsafe-inline'", "'self'"],
                "style_hosts": []}
        f = xf_csp.css_exfil_feasible(info)
        self.assertTrue(f["feasible"])
        self.assertFalse(f["shape_a"])
        self.assertEqual(f["grade_cap"], "A")

    def test_inline_forbidden_is_blocked(self):
        info = {"present": True, "style_src": ["'none'"], "style_hosts": []}
        f = xf_csp.css_exfil_feasible(info)
        self.assertFalse(f["feasible"])
        self.assertEqual(f["grade_cap"], "I")

    def test_analyze_exposes_style_src(self):
        info = xf_csp.analyze(
            {"Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline' https://oob.test"},
            "")
        self.assertIn("https://oob.test", info["style_hosts"])
        self.assertTrue(info["style_unsafe_inline"])


class CssGradingTests(unittest.TestCase):
    def test_callback_is_a_tier_and_never_v(self):
        cand = {"name": "css:css_block", "context": "css", "status": "BLIND",
                "css_exfil": True}
        tier, method, reason = xf_evidence.grade({}, cand)
        self.assertEqual(tier, "A")
        self.assertEqual(method, "css-exfil")
        self.assertNotEqual(tier, "V")

    def test_unobserved_is_reflection_not_confirmed(self):
        cand = {"name": "css:css_inline", "context": "css",
                "status": "CANDIDATE", "css_exfil": True}
        tier, method, _ = xf_evidence.grade({}, cand)
        self.assertEqual((tier, method), ("R", "css-exfil"))

    def test_csp_blocked_css_is_informational(self):
        cand = {"name": "css:css_block", "context": "css",
                "status": "CANDIDATE", "css_exfil": True, "grade_cap": "I"}
        tier, method, reason = xf_evidence.grade({}, cand)
        self.assertEqual(tier, "I")
        self.assertIn("CSP", reason)

    def test_verify_annotate_keeps_css_reason(self):
        cand = {"name": "css:css_block", "status": "BLIND", "css_exfil": True,
                "verification_reason": "CSS exfil callback observed"}
        results = [{"location": "query", "param": "q", "candidates": [cand]}]
        xf_verify.annotate(results)
        self.assertEqual(cand["verification"], xf_verify.FINDING_CALLBACK)
        self.assertIn("CSS exfil", cand["verification_reason"])
        self.assertNotEqual(cand["verification"], xf_verify.FINDING_CONFIRMED)

    def test_verify_annotate_candidate_without_provider(self):
        cand = {"name": "css:css_inline", "status": "CANDIDATE",
                "css_exfil": True,
                "verification_reason": "no OOB provider configured"}
        xf_verify.annotate([{"candidates": [cand]}])
        self.assertEqual(cand["verification"], xf_verify.FINDING_CANDIDATE)
        self.assertEqual(cand["verification_reason"], "no OOB provider configured")


class CssDeliveryTests(unittest.TestCase):
    def _opts(self):
        return types.SimpleNamespace(css_exfil_chars=4, css_selector_target="")

    def test_no_provider_still_fires_and_is_honest(self):
        sent = []

        def send_fn(factory, limiter, point, value, opts, **kw):
            sent.append(value)
            return object()

        result = {}
        state = {}
        info = xf_css.deliver(
            object(), self._opts(), state, result,
            {"context": "css", "tag": "style"},
            csp_info={}, send_fn=send_fn, limiter=None, factory=None)
        self.assertTrue(info["vectors_sent"] >= 1)
        self.assertTrue(sent)
        cand = result["candidates"][0]
        self.assertNotEqual(cand["status"], "CONFIRMED")
        self.assertIn("no OOB provider", cand["verification_reason"])

    def test_callback_absorb_upgrades_to_callback(self):
        result = {"candidates": [{"name": "css:css_block", "status": "CANDIDATE",
                                  "css_exfil": True}],
                  "css_exfil": {"token": "ctok", "provider": "collaborator"}}
        ok = xf_css.absorb(result, [{"path": "/ctok/q"}])
        self.assertTrue(ok)
        self.assertEqual(result["candidates"][0]["status"], "BLIND")
        self.assertEqual(result["css_exfil"]["chars_leaked"], "q")

    def test_meta_aggregates(self):
        results = [
            {"css_exfil": {"provider": "collaborator", "vectors_sent": 2,
                           "hits": [1], "chars_leaked": "a"}},
            {"css_exfil": {"provider": "collaborator", "vectors_sent": 1,
                           "hits": [], "chars_leaked": ""}},
        ]
        m = xf_css.meta(results)
        self.assertEqual(m["vectors_sent"], 3)
        self.assertEqual(m["hits"], 1)
        self.assertEqual(m["chars_leaked"], "a")


class FilterInferCssTokens(unittest.TestCase):
    def test_css_tokens_present(self):
        names = {n for n, _ in xf_filterinfer.TOKENS}
        self.assertIn("style-url", names)
        self.assertIn("at-import", names)
        values = dict(xf_filterinfer.TOKENS)
        self.assertEqual(values["style-url"], "url(")
        self.assertEqual(values["at-import"], "@import")


if __name__ == "__main__":
    unittest.main()
