"""Lightweight WAF fingerprinting, block detection and block inference."""
import re

SIGNATURES = [
    ("Cloudflare", ["cf-ray", "cf-cache-status", "__cf_bm", "_cfuvid", "cloudflare"]),
    ("Akamai", ["akamai", "ak_bmsc", "bm_sz", "akamai-ghost"]),
    ("Imperva/Incapsula", ["incap_ses", "visid_incap", "incapsula", "_incap_", "x-iinfo"]),
    ("F5 BIG-IP", ["bigip", "f5-", "x-wa-info"]),
    ("AWS WAF", ["awswaf", "x-amzn-waf", "aws-waf"]),
    ("Sucuri", ["x-sucuri", "sucuri"]),
    ("ModSecurity", ["mod_security", "modsecurity", "nyob", "not acceptable"]),
    ("Barracuda", ["barra", "barracuda"]),
    ("FortiWeb", ["fortiweb", "fortigate"]),
    ("Wallarm", ["wallarm"]),
    ("Azure Front Door", ["x-azure-ref", "azurefd"]),
    ("Google Cloud Armor", ["x-goog-cloudarmor", "x-goog-cloud-armor", "cloud armor", "gclb"]),
    ("Wordfence", ["wordfence"]),
    ("DDoS-Guard", ["ddos-guard"]),
    ("Fastly", ["fastly", "x-fastly"]),
    ("DataDome", ["datadome", "x-dd-b", "x-datadome"]),
    ("PerimeterX/HUMAN", ["_px", "pxhd", "perimeterx", "human security"]),
    ("Kasada", ["kasada", "x-kasada", "ips.js"]),
    ("Queue-it", ["queue-it", "queueit"]),
    ("Reblaze", ["reblaze", "rbz-"]),
    ("Signal Sciences", ["sigsc", "x-sigsc"]),
]

BLOCK_PHRASES = [
    "access denied", "request blocked", "blocked by", "web application firewall",
    "not acceptable", "security policy", "suspicious activity", "forbidden",
    "attention required", "bot detection", "malicious request", "request rejected",
]

CHALLENGE_TITLES = (
    "one moment, please", "just a moment", "checking your browser",
    "attention required", "verify you are human", "checking browser",
    "cf-please-wait", "ddos protection by", "access to this page has been denied",
)
CHALLENGE_MARKERS = (
    "enable javascript and cookies to continue",
    "checking your browser before accessing",
    "this process is automatic",
    "ddos protection by",
    "cf-browser-verification",
    "cf-challenge-running",
    "cf-please-wait",
    "px-captcha",
    "captcha-delivery.com",
    "please wait while your request is being verified",
    "wsidchk",
    "sgcaptcha",
)

STRONG_NEEDLES = {
    "cf-ray", "cf-cache-status", "__cf_bm", "_cfuvid", "ak_bmsc", "bm_sz",
    "incap_ses", "visid_incap", "x-sucuri", "x-amzn-waf", "awswaf", "x-azure-ref",
    "x-wa-info", "bigip", "x-fastly", "datadome", "x-datadome", "x-dd-b",
    "pxhd", "_px", "x-kasada", "rbz-", "x-sigsc",
}

# Status codes that are used almost exclusively to reject a request.
BLOCK_STATUS = (403, 406, 429, 503)


def _windows(body):
    """Head and tail of the body: WAF banners are often appended at the end."""
    if not body:
        return [""]
    if len(body) <= 20000:
        return [body]
    return [body[:20000], body[-5000:]]


def is_challenge(body, status=200):
    if not body:
        return False
    for chunk in _windows(body):
        low = chunk.lower()
        m = re.search(r"<title[^>]*>([^<]*)", low)
        title = m.group(1).strip() if m else ""
        if any(t in title for t in CHALLENGE_TITLES):
            return True
        if any(mk in low for mk in CHALLENGE_MARKERS):
            return True
    return False


def fingerprint(headers, body, status):
    hay = " ".join("%s:%s" % (k, v) for k, v in headers.items()).lower()
    header_hits, body_hits, strong = [], [], False
    for name, needles in SIGNATURES:
        h = any(nd in hay for nd in needles)
        if h:
            header_hits.append(name)
            if any(nd in STRONG_NEEDLES for nd in needles):
                strong = True
            continue
        if any(nd in chunk.lower() for chunk in _windows(body) for nd in needles):
            body_hits.append(name)
    names = sorted(set(header_hits + body_hits))
    if not names:
        confidence = 0
    else:
        confidence = 45 + 18 * len(header_hits) + 8 * len(body_hits)
        if strong:
            confidence += 25
        confidence = max(0, min(97, confidence))
    challenge = is_challenge(body, status)
    blocked = (status in BLOCK_STATUS
               or any(p in (body or "")[:20000].lower() for p in BLOCK_PHRASES)
               or challenge)
    return {
        "waf": names,
        "confidence": confidence,
        "confidence_reason": ("strong header signature" if strong else
                              ("header signature" if header_hits else
                               ("body fingerprint only" if body_hits else "no signature"))),
        "blocked": bool(blocked),
        "status": status,
        "challenge": challenge or status == 429,
    }


def inferred_block(baseline_status, probe_status, baseline_body, probe_body,
                   canary=""):
    """Block verdict for targets whose filter returns a bare status code.

    Evidence used: baseline request succeeded, probe request was rejected by a
    block status, probe body is (near) empty or much shorter than the baseline.
    This is how a 403/406 with no headers and no banner is still classified as
    'filtered' instead of 'no reflection'.

    When the canary is supplied (the baseline reflected it), a 403/406 whose
    body does not carry the canary is a block regardless of body size: a WAF
    error page is often larger than the real baseline, so length alone is
    unreliable.
    """
    if probe_status not in BLOCK_STATUS:
        return False
    if baseline_status in BLOCK_STATUS:
        return False  # cannot distinguish; baseline is already blocked
    probe_body = probe_body or ""
    if canary and probe_status in (403, 406) and canary not in probe_body:
        return True
    return len(probe_body) < max(256, int(0.2 * len(baseline_body or "")))


def suggest_encoders(waf):
    names = [str(w).lower() for w in (waf or [])]
    enc = []
    if any("cloudflare" in n for n in names):
        enc += ["html-mixed", "comment", "zwsp", "html-hex"]
    if any("imperva" in n or "incapsula" in n for n in names):
        enc += ["utf7", "js-unicode", "b64-eval"]
    if any("akamai" in n for n in names):
        enc += ["newline", "html-mixed", "fullwidth"]
    if any("modsecurity" in n for n in names):
        enc += ["comment", "call-concat", "call-atob", "js-unicode"]
    if any("f5" in n or "big-ip" in n for n in names):
        enc += ["utf7", "utf16le", "utf16be", "html-hex"]
    if any("aws" in n for n in names):
        enc += ["url2", "html-named", "tab"]
    if any(n in ("datadome", "kasada", "perimeterx/human", "queue-it") for n in names):
        enc += ["fullwidth", "html-hex", "js-unicode", "tab"]
    seen, out = set(), []
    for e in enc:
        if e not in seen:
            seen.add(e)
            out.append(e)
    return out


def bypass_hint(waf):
    waf = [w.lower() for w in waf]
    hints = []
    if any("cloudflare" in w for w in waf):
        hints.append("cloudflare: try svg/onload, entity-encoded handlers, html comments in tags")
    if any("imperva" in w or "incapsula" in w for w in waf):
        hints.append("imperva: try alternate charsets, data: URIs, JS octal/unicode escapes")
    if any("akamai" in w for w in waf):
        hints.append("akamai: try newline/NUL inside attributes, case mixing")
    if any("modsecurity" in w for w in waf):
        hints.append("modsecurity: try split keywords, comments, backticks, eval()")
    if any("f5" in w or "big-ip" in w for w in waf):
        hints.append("f5: try charset overrides and overlong UTF-8")
    if any("aws" in w for w in waf):
        hints.append("aws waf: try JSON/body placement and whitespace obfuscation")
    if any(w in ("datadome", "kasada") for w in waf):
        hints.append("bot-management: prefer JS-less sinks (meta refresh, svg set/animate) and slow the scan")
    if not hints:
        hints.append("generic: run with --encode all and the polyglot/waf payload sets")
    return hints
