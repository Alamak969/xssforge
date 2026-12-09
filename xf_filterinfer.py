"""Token-level differential filter inference.

xf_filter.probe_points answers "is '<' escaped/removed/blocked" one probe at a
time. This module answers the question that actually decides payload choice:

    *which substrings does the filter reject?*

Method: send a canary plus exactly one token, compare against the baseline that
carries the same canary, classify PASS / BLOCKED / STRIPPED / REDIRECT, then
combine passing tokens pairwise to expose pattern rules (a WAF that allows
'onload=' and 'confirm(' but blocks 'onload=confirm('), and greedily minimize
each blocked combination to the shortest rejected substring.

The resulting profile is used to order payload strategies so the first request
of the payload phase is already filter-safe.
"""
from __future__ import annotations

import json
import itertools

import xf_points
import xf_waf

BLOCK_STATUS = (400, 401, 403, 406, 418, 429, 501, 503)

# Order matters: cheap structural probes first.
TOKENS = [
    ("lt", "<"), ("gt", ">"), ("slash", "/"), ("quote-sq", "'"), ("quote-dq", '"'),
    ("paren-open", "("), ("paren-close", ")"), ("equals", "="), ("space", " "),
    ("tab", "\t"), ("newline", "\n"), ("backtick", "`"), ("amp", "&"), ("percent", "%"),
    ("alert", "alert"), ("alert-call", "alert("), ("confirm-call", "confirm("),
    ("prompt-call", "prompt("), ("eval-call", "eval("),
    ("tag-script", "<script"), ("tag-svg", "<svg"), ("tag-img", "<img"),
    ("tag-set", "<set"), ("attr-attributeName", "attributeName="), ("attr-to", "to="),
    ("handler-onload", "onload"), ("handler-onload-eq", "onload="),
    ("handler-onerror-eq", "onerror="), ("handler-onfocus-eq", "onfocus="),
    ("scheme-js", "javascript:"), ("scheme-data", "data:"),
    ("comment-open", "<!--"), ("comment-close", "-->"), ("srcdoc", "srcdoc="),
    ("style-eq", "style="), ("csti-moustache", "{{"), ("template-dollar", "${"),
]

# Tokens worth combining: the building blocks of the classic signatures.
COMBINE_TOKENS = [
    "onload", "onerror", "onfocus", "onclick", "onbegin", "ontoggle",
    "=", "(", ")", "alert", "confirm", "prompt", "eval", "javascript:",
    "<svg", "<img", "<script", "<details", "<a", "<iframe", "src=", "href=",
]

MAX_REQUESTS_DEFAULT = 160


def _body(resp):
    return getattr(resp, "text", "") or ""


def _status(resp):
    try:
        return int(getattr(resp, "status_code", 0) or 0)
    except Exception:
        return 0


def _final_url(resp):
    return str(getattr(resp, "url", "") or "")


def classify(resp, canary, requested_url="", baseline_body=""):
    """PASS / BLOCKED / STRIPPED / REDIRECT for one token probe."""
    status = _status(resp)
    body = _body(resp)
    fp = xf_waf.fingerprint(dict(getattr(resp, "headers", {}) or {}), body, status)
    if status in BLOCK_STATUS or fp.get("blocked") or fp.get("challenge"):
        return "BLOCKED"
    if xf_waf.inferred_block(200, status, baseline_body, body):
        return "BLOCKED"
    final = _final_url(resp)
    if requested_url and final:
        from urllib.parse import urlparse
        a, b = urlparse(requested_url), urlparse(final)
        if (a.netloc and b.netloc and a.netloc != b.netloc) or \
           (a.path and b.path and a.path != b.path):
            return "REDIRECT"
    if canary not in body:
        return "STRIPPED"
    return "PASS"


def minimize(test_fn, parts):
    """Greedily shrink a blocked token list to the shortest rejected substring.

    test_fn(s) -> True when s is blocked. Parts are kept in order.
    """
    parts = list(parts)
    i = 0
    while i < len(parts):
        trial = parts[:i] + parts[i + 1:]
        if trial and test_fn("".join(trial)):
            parts = trial
        else:
            i += 1
    return "".join(parts)


class _Prober:
    """Shared request machinery: one point, one limiter, request budget."""

    def __init__(self, factory, limiter, opts, point, budget):
        self.factory, self.limiter, self.opts, self.point = factory, limiter, opts, point
        self.budget = budget
        self.sent = 0
        self.canary = "fi" + __import__("secrets").token_hex(4)
        self.baseline_body = ""
        self.baseline_status = 200
        self.requested_url = ""
        self.cache = {}

    def _send(self, value):
        if self.sent >= self.budget:
            return None
        kwargs, display = xf_points.build_request(self.point, value, self.opts)
        try:
            self.limiter.wait()
            resp = self.factory.get().request(**kwargs)
        except Exception:
            return None
        self.sent += 1
        self.requested_url = kwargs.get("url") or display
        return resp

    def baseline(self):
        resp = self._send(self.canary)
        if resp is None:
            return False
        self.baseline_body = _body(resp)
        self.baseline_status = _status(resp)
        return self.canary in self.baseline_body

    def verdict(self, token):
        if token in self.cache:
            return self.cache[token]
        resp = self._send(self.canary + token)
        if resp is None:
            return "SKIPPED"
        v = classify(resp, self.canary, self.requested_url, self.baseline_body)
        self.cache[token] = v
        return v


def infer(factory, limiter, opts, points, max_points=2, budget=MAX_REQUESTS_DEFAULT,
          maximize=True):
    """Build a filter profile from the first few injection points.

    Returns a JSON-serializable dict:
      {points:[...], blocked:{token:status}, pass:[...], inert:[...],
       blocked_rules:[minimal substrings], waf:[...], requests:int, verdict:str}
    """
    profile = {
        "version": 1, "points": [], "blocked": {}, "pass": [], "inert": [],
        "blocked_rules": [], "waf": [], "requests": 0, "verdict": "",
    }
    for point in list(points)[:max_points]:
        prober = _Prober(factory, limiter, opts, point, budget)
        if not prober.baseline():
            # Whitelisted/inert parameter: the canary alone is rejected or
            # redirected. Report it instead of "no reflection".
            profile["inert"].append({"point": point.label,
                                     "status": prober.baseline_status})
            profile["requests"] += prober.sent
            continue
        base_fp = xf_waf.fingerprint({}, prober.baseline_body, prober.baseline_status)
        for name in base_fp.get("waf") or []:
            if name not in profile["waf"]:
                profile["waf"].append(name)

        point_res = {"point": point.label, "tokens": {}, "blocked": [], "pass": []}
        for name, token in TOKENS:
            v = prober.verdict(token)
            point_res["tokens"][name] = v
            if v == "BLOCKED":
                point_res["blocked"].append(name)
                profile["blocked"].setdefault(name, "BLOCKED")
            elif v == "PASS":
                point_res["pass"].append(name)
                if name not in profile["pass"]:
                    profile["pass"].append(name)

        # Pairwise rule discovery on tokens that individually pass.
        if maximize:
            passing = [t for t in COMBINE_TOKENS if prober.verdict(t) == "PASS"]
            for a, b in itertools.combinations(passing, 2):
                combo = a + b
                if len(combo) > 40:
                    continue
                if prober.verdict(combo) == "BLOCKED":
                    rule = minimize(lambda s: prober.verdict(s) == "BLOCKED",
                                    [a, b])
                    if rule and rule not in profile["blocked_rules"]:
                        profile["blocked_rules"].append(rule)
        profile["points"].append(point_res)
        profile["requests"] += prober.sent
        if profile["blocked_rules"] or profile["blocked"]:
            break  # one informative point is enough

    if profile["inert"] and not profile["points"]:
        profile["verdict"] = ("parameter is a closed whitelist/redirect on any "
                              "non-canonical value (canary rejected) — no reflection possible")
    elif profile["blocked_rules"]:
        profile["verdict"] = "pattern filter: " + ", ".join(profile["blocked_rules"][:6])
    elif profile["blocked"]:
        profile["verdict"] = "token filter: " + ", ".join(sorted(profile["blocked"]))
    elif profile["points"]:
        profile["verdict"] = "no filter detected on tested points"
    else:
        profile["verdict"] = "no injection point could be probed"
    return profile


def report(profile):
    lines = ["=" * 68, "[FILTER INFERENCE]"]
    lines.append("  verdict : %s" % profile.get("verdict", ""))
    lines.append("  waf     : %s" % (", ".join(profile.get("waf") or []) or "none"))
    lines.append("  requests: %d" % profile.get("requests", 0))
    if profile.get("blocked_rules"):
        lines.append("  RULES   : %s" % " | ".join(profile["blocked_rules"]))
    if profile.get("blocked"):
        lines.append("  blocked : %s" % ", ".join(sorted(profile["blocked"])))
    if profile.get("inert"):
        lines.append("  inert   : %s" % ", ".join(
            "%s(status %s)" % (i["point"], i["status"]) for i in profile["inert"]))
    lines.append("=" * 68)
    return "\n".join(lines)


def save(profile, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(profile, f, indent=2, sort_keys=True)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)
