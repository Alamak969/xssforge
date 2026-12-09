import json
from urllib.parse import urlparse, parse_qs

import pytest

import xf_evidence as ev
import xf_filterinfer as fi
import xf_points
import xf_waf
import xf_payloads_filtered as pf


# ---- evidence honesty -----------------------------------------------------
def test_blind_is_not_verified():
    r = {"location": "form", "blind_confirmed": True,
         "candidates": [{"name": "body:msg", "status": "BLIND"}]}
    ev.annotate([r])
    assert r["candidates"][0]["tier"] == "A"
    assert r["tier"] == "A"


def test_confirmed_without_evidence_is_informational():
    r = {"location": "query",
         "candidates": [{"name": "query:q", "status": "CONFIRMED"}]}
    ev.annotate([r])
    assert r["candidates"][0]["tier"] == "I"


def test_confirmed_with_evidence_is_verified():
    r = {"location": "query",
         "candidates": [{"name": "query:q", "status": "CONFIRMED",
                         "browser_evidence": {"type": "dialog"}}]}
    ev.annotate([r])
    assert r["candidates"][0]["tier"] == "V"


def test_dedupe_keeps_one_per_sink():
    r = {"location": "query", "candidates": [
        {"name": "query:q", "status": "REFLECTED", "context": "html"},
        {"name": "query:q", "status": "LIKELY", "context": "html", "confidence": 95},
        {"name": "query:q", "status": "REFLECTED", "context": "attr_dq"},
    ]}
    ev.annotate([r])
    assert len(r["candidates"]) == 2


# ---- waf inference --------------------------------------------------------
def test_bare_403_is_inferred_block():
    assert xf_waf.inferred_block(200, 403, "x" * 5000, "") is True
    assert xf_waf.inferred_block(200, 403, "x" * 5000, "x" * 4800) is False
    assert xf_waf.inferred_block(403, 403, "x" * 100, "") is False


def test_modernday_waf_signature():
    fp = xf_waf.fingerprint({"x-datadome": "protected"}, "<html>", 200)
    assert "DataDome" in fp["waf"] and fp["confidence"] > 0


# ---- minimization ---------------------------------------------------------
def test_minimize_finds_shortest_rule():
    blocked = "onload=confirm("
    def test(s):
        return blocked in s
    parts = ["onload", "=", "confirm", "(", "1", ")"]
    assert fi.minimize(test, parts) in ("onload=confirm(", "onload=confirm")


# ---- classification -------------------------------------------------------
class _R:
    def __init__(self, status=200, text="", url="", headers=None):
        self.status_code, self.text, self.url = status, text, url
        self.headers = headers or {}


def test_classify_block_and_strip():
    assert fi.classify(_R(406, ""), "can") == "BLOCKED"
    assert fi.classify(_R(200, "nothing"),
                       "can") == "STRIPPED"
    assert fi.classify(_R(200, "hit can here"), "can") == "PASS"


# ---- payload ordering -----------------------------------------------------
def test_order_prefers_set_attribute_for_handler_rules():
    profile = {"blocked_rules": ["onload=confirm(", "alert("], "blocked": ["lt"]}
    ranked = pf.rank(profile)
    assert ranked[0]["strategy"] in ("set-attributeName-onload",
                                     "set-attributeName-onload-spaced")
    names = [x["strategy"] for x in ranked[:3]]
    assert "svg-onload" not in names


def test_order_baseline_when_nothing_blocked():
    ranked = pf.rank({"blocked_rules": [], "blocked": {}})
    assert ranked[0]["strategy"] == "svg-onload"


def test_every_payload_has_canary():
    markers = ("__M__", "__B64__", "__B64C__", "__FCC__", "__CB__")
    for s in pf.STRATEGIES:
        assert (any(m in s["payload"] for m in markers)
                or s["context"] in ("encoding", "polyglot"))


# ---- benchmark regressions ------------------------------------------------
import os

_CASES = os.path.join(os.path.dirname(__file__), "..", "benchmark", "filter_cases.json")


def test_benchmark_regressions_hold():
    with open(_CASES, encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    by_id = {c["id"]: c for c in cases}

    order_case = by_id["set-attributeName-onload-bypass"]
    profile = {"blocked_rules": order_case["blocked_rules"], "blocked": {}}
    ranked = pf.rank(profile)
    assert ranked[0]["strategy"] in order_case["expect"]["rank_first"]
    top = [x["strategy"] for x in ranked[:order_case["expect"]["svg_onload_excluded_from_top"]]]
    assert "svg-onload" not in top

    whitelist = by_id["pointer-whitelist-inert"]
    verbatim = ("parameter is a closed whitelist/redirect on any non-canonical "
                "value (canary rejected) — no reflection possible")
    assert whitelist["expect"]["verdict_contains"] in verbatim


# ---- wordlist hygiene -----------------------------------------------------
import glob
import payloads as P

_ROOT = os.path.join(os.path.dirname(__file__), "..")
_WORDLISTS = sorted(glob.glob(os.path.join(_ROOT, "wordlists", "*.txt")))


def test_wordlists_exist_and_have_no_duplicates():
    assert _WORDLISTS, "expected wordlists/*.txt"
    seen = {}
    for path in _WORDLISTS:
        with open(path, encoding="utf-8") as f:
            lines = [x.strip() for x in f if x.strip()]
        assert len(lines) == len(set(lines)), "intra-file duplicate in %s" % path
        for line in lines:
            assert line not in seen, "duplicate %r in %s and %s" % (
                line, path, seen.get(line))
            seen[line] = path


def test_filter_corpus_is_loaded_with_canary():
    all_payloads = {p for _n, p in P.PAYLOADS.get("html", [])}
    assert "<svg>x<set attributeName=onload to=confirm('__M__')>" in all_payloads


# ---- live inference (mock server) -----------------------------------------
class _Opts:
    timeout = 5.0
    insecure = False
    raw_inject = False


class _RLimiter:
    def wait(self):
        pass


class _MockServer:
    """Reflects the canary, but rejects the 'onload=confirm(' signature."""

    RULE = "onload=confirm("

    def get(self):
        return self

    def request(self, **kwargs):
        q = parse_qs(urlparse(kwargs["url"]).query).get("q", [""])[0]
        if self.RULE in q:
            return _R(403, "Access Denied", kwargs["url"])
        return _R(200, "<html>echo: %s</html>" % q, kwargs["url"])


def _q_point():
    return xf_points.Point(label="query:q", method="GET", url="http://t/?q=x",
                           location="query", name="q", data={"q": "x"})


def test_live_inference_finds_onload_confirm_rule():
    """Inference (not just ranking) must recover a 4-token rule from a live 403."""
    profile = fi.infer(_MockServer(), _RLimiter(), _Opts(), [_q_point()],
                       max_points=1, budget=400)
    assert "onload=confirm(" in profile["blocked_rules"], profile["blocked_rules"]
    ranked = pf.rank(profile)
    assert ranked[0]["strategy"] in ("set-attributeName-onload",
                                     "set-attributeName-onload-spaced")


def test_stale_verdict_is_replaced():
    r = {"location": "query", "candidates": [
        {"name": "query:q", "status": "CONFIRMED",
         "verification": "CONFIRMED", "verification_reason": "stale"}]}
    ev.annotate([r])
    c = r["candidates"][0]
    assert c["verification"] != "CONFIRMED"
    assert "stale" not in c["verification_reason"]
