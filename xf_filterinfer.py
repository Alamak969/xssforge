"""Token-level differential filter inference.

xf_filter.probe_points answers "is '<' escaped/removed/blocked" one probe at a
time. This module answers the question that actually decides payload choice:

    *which substrings does the filter reject?*

Method: send a canary plus exactly one token, compare against the baseline that
carries the same canary, and classify PASS / BLOCKED / STRIPPED / REDIRECT.
Rule discovery probes seeded signature families first (a WAF that allows
'onload=' and 'confirm(' but blocks the 4-token 'onload=confirm(' needs the full
signature, not a pair), then 2-grams and 3-grams of passing tokens, greedily
minimizing each blocked combination to the shortest rejected substring.

The resulting profile is used to order payload strategies so the first request
of the payload phase is already filter-safe.
"""
from __future__ import annotations

import json
import itertools
import secrets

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
    ("style-eq", "style="), ("style-url", "url("),
    ("at-import", "@import"), ("csti-moustache", "{{"), ("template-dollar", "${"),
]

# Tokens worth combining: the building blocks of the classic signatures.
COMBINE_TOKENS = [
    "onload", "onerror", "onfocus", "onclick", "onbegin", "ontoggle",
    "=", "(", ")", "alert", "confirm", "prompt", "eval", "javascript:",
    "<svg", "<img", "<script", "<details", "<a", "<iframe", "src=", "href=",
]

MAX_REQUESTS_DEFAULT = 160

# Known signature families. Blind 2-token combinations can never reconstruct a
# 4-token rule such as "onload=confirm(" (onload + = + confirm + (), so probe the
# real signatures directly before falling back to blind combination.
SEED_RULES = [
    "onload=alert(", "onload=confirm(", "onload=prompt(",
    "onerror=alert(", "onerror=confirm(", "onfocus=alert(",
    "ontoggle=alert(", "onbegin=alert(", "onmouseover=alert(",
    "<script>alert", "alert(", "eval(", "javascript:",
]


def _body(resp):
    return getattr(resp, "text", "") or ""


def _status(resp):
    try:
        return int(getattr(resp, "status_code", 0) or 0)
    except Exception:
        return 0


def _final_url(resp):
    return str(getattr(resp, "url", "") or "")


def _redirected(resp):
    """True when the client followed at least one 3xx hop to build resp."""
    for hop in (getattr(resp, "history", None) or []):
        try:
            code = int(getattr(hop, "status_code", 0) or 0)
        except Exception:
            code = 0
        if 300 <= code < 400:
            return True
    return False


def classify(resp, canary, requested_url="", baseline_body=""):
    """PASS / BLOCKED / STRIPPED / REDIRECT for one token probe."""
    status = _status(resp)
    body = _body(resp)
    fp = xf_waf.fingerprint(dict(getattr(resp, "headers", {}) or {}), body, status)
    if status in BLOCK_STATUS or fp.get("blocked") or fp.get("challenge"):
        return "BLOCKED"
    if xf_waf.inferred_block(200, status, baseline_body, body, canary):
        return "BLOCKED"
    final = _final_url(resp)
    if requested_url and final:
        from urllib.parse import urlparse
        a, b = urlparse(requested_url), urlparse(final)
        cross_origin = bool(a.netloc and b.netloc and a.netloc != b.netloc)
        path_changed = bool(a.path and b.path and a.path != b.path)
        # Only a cross-origin hop is unambiguously a redirect. A same-host path
        # change (login redirect, /user/bob -> /user/bob/, slug normalization)
        # is common in normal apps; if the canary survives in the final body it
        # is a rendering result, not a filter verdict.
        if cross_origin:
            return "REDIRECT"
        # A login/consent gate can also redirect to the SAME path (it drops or
        # rewrites the query, or bounces to /path?next=/path). Without the
        # canary that is a redirect, not a strip: treating it as STRIPPED feeds
        # a phantom token rule into the filter profile. Use the followed-hop
        # history to tell it apart, since the path alone cannot.
        if canary not in body and (path_changed or _redirected(resp)):
            return "REDIRECT"
    if canary not in body:
        return "STRIPPED"
    return "PASS"


def _decompose(rule):
    """'onload=confirm(' -> ['onload', '=', 'confirm', '(']"""
    parts, buf = [], ""
    for ch in rule:
        if ch.isalnum() or ch == ":":
            buf += ch
        else:
            if buf:
                parts.append(buf)
                buf = ""
            parts.append(ch)
    if buf:
        parts.append(buf)
    return parts


def _probe_seeded(prober, profile):
    """Directly test known signature families before blind combinations.

    A WAF that allows 'onload=' and 'confirm(' individually but rejects
    'onload=confirm(' is invisible to pairwise probing; a seeded signature
    exposes it, and minimization trims it to the shortest rejected substring.
    """
    for rule in SEED_RULES:
        # Skip seeds already covered by a known (smaller) rejected substring, so
        # the comparison is normalized on minimized forms rather than raw seeds.
        if any(r in rule for r in profile["blocked_rules"]):
            continue
        if prober.verdict(rule) != "BLOCKED":
            continue
        rule_min = minimize(lambda s: prober.verdict(s) == "BLOCKED",
                            _decompose(rule))
        if rule_min and rule_min not in profile["blocked_rules"]:
            profile["blocked_rules"].append(rule_min)


def minimize(test_fn, parts):
    """Greedily shrink a blocked token list to a short rejected substring.

    test_fn(s) -> True when s is blocked. Parts are kept in order. This is a
    cost-bounded heuristic: it is order-dependent and can stop at a longer
    string than the true minimum when two disjoint rejected substrings overlap
    the parts. Good enough for payload ordering; not a proof of minimality.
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
        self.canary = "fi" + secrets.token_hex(4)
        self.baseline_body = ""
        self.baseline_status = 200
        self.requested_url = ""
        # verdict() caches by token only. The cache is per-prober (one point)
        # and must never be shared across points: the canary and baseline body
        # differ, so a token's verdict is only valid for this point.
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
        # Veto inference when the baseline itself is a block/challenge page.
        # Some JS challenges echo query params, so "canary in body" alone does
        # not prove the response is the real application.
        if base_fp.get("blocked") or base_fp.get("challenge"):
            profile["inert"].append({
                "point": point.label, "status": prober.baseline_status,
                "reason": "baseline is a block/challenge page; verdicts unreliable"})
            profile["requests"] += prober.sent
            continue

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

        # Rule discovery: seeded signatures first, then 2-grams, then 3-grams.
        # Cheap probes run before expensive ones; each depth is skipped once the
        # request budget is mostly spent so the payload phase is not starved.
        if maximize:
            # Seeding is cheap per probe but minimization costs several calls;
            # do not start it once the budget is mostly spent.
            if prober.sent < prober.budget * 0.7:
                _probe_seeded(prober, profile)
            passing = [t for t in COMBINE_TOKENS if prober.verdict(t) == "PASS"]
            # Blind combinations are low-signal compared to the seeded families;
            # cap the token set and give them at most a quarter of the budget.
            passing = passing[:16]
            combo_cap = min(int(prober.budget * 0.7),
                            prober.sent + int(prober.budget * 0.25))
            for depth in (2, 3):
                if prober.sent >= combo_cap:
                    break  # save budget for the payload phase
                for combo in itertools.combinations(passing, depth):
                    if prober.sent >= combo_cap:
                        break  # per-combo gate: never blow the budget
                    s = "".join(combo)
                    if len(s) > 40 or prober.verdict(s) != "BLOCKED":
                        continue
                    rule = minimize(lambda x: prober.verdict(x) == "BLOCKED",
                                    list(combo))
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
