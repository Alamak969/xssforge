"""CSP parsing, Trusted Types classification and adaptive payload guidance."""
import html
import re

META_RE = re.compile(
    r"<meta\b[^>]*http-equiv\s*=\s*['\"]?content-security-policy['\"]?[^>]*>", re.I)
CONTENT_RE = re.compile(r"content\s*=\s*(['\"])(.*?)\1", re.I | re.S)
POLICY_RE = re.compile(r"createPolicy\s*\(\s*(['\"])([^'\"]+)\1\s*,\s*(\{.*?\})\s*\)",
                       re.I | re.S)

HTML_SINKS = {
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
    "srcdoc", "jQuery.html", "jQuery.parseHTML", "jQuery.globalEval",
    "React.dangerouslySetInnerHTML", "Angular.bypassSecurityTrust",
    "DOMParser.parseFromString", "execScript",
}

_SCHEMA_KEYS = ("script-src", "default-src", "base-uri", "object-src",
                "require-trusted-types-for")


def parse_policy(value):
    directives = {}
    for part in str(value or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        key = tokens[0].lower()
        directives.setdefault(key, [])
        directives[key].extend(tokens[1:])
    return directives


def collect(headers=None, body=""):
    policies = []
    for key, value in (headers or {}).items():
        name = str(key).lower()
        if name not in ("content-security-policy", "content-security-policy-report-only"):
            continue
        policies.append({
            "source": "header",
            "enforce": name == "content-security-policy",
            "raw": str(value or ""),
            "directives": parse_policy(value),
        })
    for m in META_RE.finditer(body or ""):
        cm = CONTENT_RE.search(m.group(0))
        if not cm:
            continue
        value = html.unescape(cm.group(2))
        policies.append({
            "source": "meta",
            "enforce": True,
            "raw": value,
            "directives": parse_policy(value),
        })
    return policies


def _merged(policies):
    out = {}
    for pol in policies:
        for key, values in pol["directives"].items():
            out.setdefault(key, [])
            for value in values:
                if value not in out[key]:
                    out[key].append(value)
    return out


def _is_host(token):
    low = token.lower()
    return ("//" in low or low.startswith(("http:", "https:", "wss:", "ws:")))


def trusted_types_state(body="", policies=None):
    enforced = any("'script'" in p.get("directives", {}).get(
        "require-trusted-types-for", []) for p in (policies or []) if p.get("enforce"))
    policies_found = []
    permissive_default = False
    for m in POLICY_RE.finditer(body or ""):
        name, callback = m.group(2), m.group(3)
        policies_found.append(name)
        if name == "default":
            low = callback.lower()
            if not any(k in low for k in ("dompurify", "sanitize", "escape", "textcontent")):
                permissive_default = True
    protected = bool(enforced and not permissive_default)
    if enforced and permissive_default:
        reason = "enforced, but default policy is a no-op (createHTML: x => x)"
    elif enforced:
        reason = "enforced with a strict or absent default policy"
    elif permissive_default:
        reason = "default policy is permissive but require-trusted-types-for is missing"
    else:
        reason = "not enforced"
    return {
        "enforced": enforced,
        "policies": policies_found,
        "permissive_default": permissive_default,
        "protected": protected,
        "reason": reason,
    }


def analyze(headers=None, body=""):
    policies = collect(headers, body)
    enforced = [p for p in policies if p["enforce"]]
    directives = _merged(enforced)
    script = list(directives.get("script-src") or directives.get("default-src") or [])
    low_script = [v.lower() for v in script]
    nonce = ""
    hashes = []
    hosts = []
    for token in script:
        t = token.lower()
        if t.startswith("'nonce-"):
            nonce = token.strip("'").split("nonce-", 1)[-1]
        elif t.startswith("'sha"):
            hashes.append(token)
        elif _is_host(token):
            hosts.append(token)
    style_src = list(directives.get("style-src") or directives.get("default-src") or [])
    style_src_elem = list(directives.get("style-src-elem") or [])
    style_src_attr = list(directives.get("style-src-attr") or [])
    style_hosts = [t for t in (style_src + style_src_elem + style_src_attr)
                   if _is_host(t)]
    low_style = [v.lower() for v in style_src]
    low_style_elem = [v.lower() for v in style_src_elem]
    low_style_attr = [v.lower() for v in style_src_attr]
    style_unsafe_inline = "'unsafe-inline'" in low_style
    img_src = list(directives.get("img-src") or directives.get("default-src") or [])
    base_uri = directives.get("base-uri", [])
    object_src = directives.get("object-src", [])
    allows_data = any(t in ("data:", "'data:'") for t in low_script)
    allows_blob = any(t in ("blob:", "'blob:'") for t in low_script)
    strict_dynamic = "'strict-dynamic'" in low_script
    unsafe_inline = "'unsafe-inline'" in low_script
    unsafe_eval = "'unsafe-eval'" in low_script
    tt = trusted_types_state(body, policies)
    gadgets = []
    if not base_uri:
        gadgets.append("base-hijack")
    if not object_src:
        gadgets.append("object-embed")
    if allows_data or allows_blob:
        gadgets.append("data-blob")
    if strict_dynamic:
        gadgets.append("strict-dynamic")
    if nonce and strict_dynamic:
        gadgets.append("nonce-reuse")
    if hashes and strict_dynamic:
        gadgets.append("hash-reuse")
    if hosts:
        gadgets.append("jsonp-gadget")
    hardened = bool(enforced and not (unsafe_inline or unsafe_eval or gadgets))
    if unsafe_inline:
        verdict = "CSP allows unsafe-inline — inline vectors viable"
    elif hardened:
        verdict = "CSP hardened (nonce/hash only) — script vectors unlikely; try base/object/DOM gadgets"
    elif gadgets:
        verdict = "CSP weak spots: %s" % ", ".join(gadgets)
    else:
        verdict = "CSP present"
    return {
        "present": bool(policies),
        "enforced": bool(enforced),
        "report_only": bool(policies) and not enforced,
        "policies": policies,
        "directives": directives,
        "script_src": script,
        "style_src": style_src,
        "style_src_elem": style_src_elem,
        "style_src_attr": style_src_attr,
        "style_hosts": style_hosts,
        "style_unsafe_inline": style_unsafe_inline,
        "img_src": img_src,
        "nonce": nonce,
        "hashes": hashes,
        "hosts": hosts,
        "base_uri_missing": not base_uri,
        "object_src_missing": not object_src,
        "allows_data": allows_data,
        "allows_blob": allows_blob,
        "strict_dynamic": strict_dynamic,
        "unsafe_inline": unsafe_inline,
        "unsafe_eval": unsafe_eval,
        "trusted_types": tt,
        "gadgets": gadgets,
        "hardened": hardened,
        "verdict": verdict,
    }


def _external_allowed(tokens):
    """True when a directive's source list permits an arbitrary remote host."""
    low = [str(t).lower() for t in (tokens or [])]
    if not low:
        return True
    if any(t in ("*", "http:", "https:") for t in low):
        return True
    return any(_is_host(t) for t in low)


# ---------------------------------------------------------------------------
# CSS exfiltration feasibility
#
# Two independent gates, often confused:
#   style-src      authorizes the <style>/style= that carries the declarations
#                  (an element nonce authorizes the element, not its imports)
#   img-src        authorizes background:url() / list-style-image fetching
# @import additionally needs a style-src *host* match: a nonce on the parent
# <style> does not propagate to the imported sheet, and the imported sheet is
# itself a style-src-elem load, so a nonce-only style-src admits no import.
# ---------------------------------------------------------------------------

_NONCE_ATTR_RE = re.compile(
    r"""\bnonce\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)


def nonce_from_tag_attrs(tag_attrs):
    """Extract the nonce from the raw text of a <style ...> open tag."""
    m = _NONCE_ATTR_RE.search(tag_attrs or "")
    if not m:
        return ""
    return m.group(1) or m.group(2) or m.group(3) or ""


def _chain(directives, *keys):
    """First present key in the fallback chain; None when nothing restricts."""
    for key in keys:
        tokens = directives.get(key)
        if tokens:
            return list(tokens), key
    return None, ""


def _allows_inline(tokens):
    if tokens is None:
        return True
    low = [t.lower() for t in tokens]
    return "'unsafe-inline'" in low or "unsafe-inline" in low


def _host_allowed(tokens, url):
    """True when a source list admits `url` as a fetch target.

    ``'self'`` is a keyword, not a host: a remote OOB endpoint is a different
    origin, so it never matches. A bare ``*`` (or a matching scheme/wildcard
    host) does. With no concrete ``url`` we can still recognise a policy that
    blocks *everything* (e.g. ``img-src 'none'``); anything that names a host,
    a scheme or ``'self'`` is treated as permissive.
    """
    if tokens is None:
        return True
    from urllib.parse import urlparse
    low_tokens = [str(t).lower().strip("'") for t in tokens if str(t).strip()]
    if any(t == "*" for t in low_tokens):
        return True
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "https").lower()

    def is_permissive(t):
        if t in ("self", "http:", "https:", "ws:", "wss:", "data:", "blob:"):
            return True
        if t.startswith(("nonce-", "sha")):
            return False
        if t in ("none", "unsafe-inline", "unsafe-eval"):
            return False
        return True               # a host or wildcard host

    if not url:
        return any(is_permissive(t) for t in low_tokens)

    for token in low_tokens:
        if token in ("http:", "https:", "ws:", "wss:", "data:", "blob:"):
            if token.rstrip(":") == scheme:
                return True
            continue
        if token.startswith(("nonce-", "sha")) or token in (
                "self", "none", "unsafe-inline", "unsafe-eval"):
            continue                      # keyword / nonce / hash, not a host
        cand = token[2:] if token.startswith("//") else token
        cand = cand.split("://")[-1].split("/")[0]
        cand = cand.split(":")[0]
        if not cand:
            continue
        if cand.startswith("*."):
            if host == cand[2:] or host.endswith(cand[1:]):
                return True
        elif cand == host:
            return True
    return False


def css_exfil_feasible(info, oob_url="", nonce=""):
    """Which CSS exfiltration shapes survive this policy?

    info    : output of analyze() (may be {} / None for a page without CSP)
    oob_url : absolute URL the payload will fetch (collaborator or interactsh)
    nonce   : nonce attribute of the <style> element the reflection lands in

    Returns per-gate booleans, the surviving shapes, a grade cap ('' = no cap,
    'A' = actionable ceiling, 'R' = reflection only), reasons and a verdict.
    Backward-compatible aliases (feasible / shape_import / shape_fetch /
    shape_b / shape_a / reason) are included for existing callers.
    """
    directives = (info or {}).get("directives") or {}
    if not info or not info.get("present"):
        directives = {}

    style_elem, k_elem = _chain(directives, "style-src-elem", "style-src",
                                "default-src")
    style_attr, k_attr = _chain(directives, "style-src-attr", "style-src",
                                "default-src")
    img, k_img = _chain(directives, "img-src", "default-src")

    if not info or not info.get("present"):
        # No policy at all: every gate open.
        style_elem = style_attr = img = None
        k_elem = k_attr = k_img = ""

    inline_ok = _allows_inline(style_elem)
    nonce_ok = bool(nonce) and bool(style_elem) and any(
        t.lower().startswith("'nonce-") for t in style_elem)
    block_ok = bool(style_elem is None or inline_ok or nonce_ok)
    attr_ok = bool(style_attr is None or _allows_inline(style_attr))
    import_ok = block_ok and _host_allowed(style_elem, oob_url)
    fetch_ok = _host_allowed(img, oob_url)

    reasons = {}
    if style_elem is None:
        reasons["style"] = "no style-src/default-src restriction"
    elif block_ok and nonce_ok and not inline_ok:
        reasons["style"] = "nonce-only style-src; the reflected <style> reuses the nonce"
    elif block_ok:
        reasons["style"] = "style-src allows inline (%s)" % k_elem
    else:
        reasons["style"] = ("style-src blocks inline styles and no nonce matched "
                            "(%s)" % k_elem)

    if img is None:
        reasons["img"] = "no img-src/default-src restriction"
    elif fetch_ok:
        reasons["img"] = "img-src allows the OOB host (%s)" % k_img
    else:
        reasons["img"] = ("img-src blocks the OOB host — background fetch dies "
                          "(%s)" % k_img)

    if import_ok:
        reasons["import"] = "style-src admits the OOB stylesheet host"
    else:
        reasons["import"] = ("@import cannot carry the element nonce and no "
                             "style-src host matches the OOB URL")

    shapes = []
    if import_ok:
        shapes.append("import")
    selector_ok = fetch_ok and (block_ok or attr_ok)
    if selector_ok:
        shapes.extend(["fetch", "selector"])
    seen, ordered = set(), []
    for s in shapes:
        if s not in seen:
            seen.add(s)
            ordered.append(s)

    if not ordered:
        grade_cap = "R"
        verdict = "CSS exfiltration blocked by CSP — reflection evidence only"
    elif len(ordered) == 3:
        grade_cap = ""
        verdict = "CSS exfiltration feasible (import + declaration + selector)"
    elif "import" not in ordered:
        grade_cap = "A"
        verdict = "stylesheet fetch blocked; declaration/selector exfil only"
    else:
        grade_cap = "A"
        verdict = "image fetch blocked; @import exfil only (no selector leak)"

    reason = "; ".join(r for r in reasons.values())
    return {
        "css_block_ok": block_ok,
        "css_attr_ok": attr_ok,
        "inline_ok": inline_ok,
        "nonce_ok": nonce_ok,
        "import_ok": import_ok,
        "fetch_ok": fetch_ok,
        "selector_ok": selector_ok,
        "shapes": ordered,
        "grade_cap": grade_cap,
        "reasons": reasons,
        "directives_used": {k: v for k, v in (
            ("style-elem", k_elem), ("style-attr", k_attr), ("img", k_img))
            if v},
        "verdict": verdict,
        # Backward-compatible aliases.
        "feasible": bool(ordered),
        "shape_import": import_ok,
        "shape_fetch": fetch_ok,
        "shape_b": selector_ok,
        "shape_a": import_ok,
        "reason": reason,
        "style_external": _host_allowed(style_elem, oob_url or "https://oob.invalid"),
        "img_external": _host_allowed(img, oob_url or "https://oob.invalid"),
    }



def adapt_categories(categories, info):
    cats = list(categories or [])
    if not info or not info.get("present"):
        return cats
    if info.get("gadgets") or info.get("unsafe_inline"):
        if "csp" not in cats:
            cats.insert(0, "csp")
    if info.get("hosts") and "jsonp" not in cats:
        cats.insert(0, "jsonp")
    return cats


def payload_score(payload, info):
    if not info or not info.get("present"):
        return 0
    low = (payload or "").lower()
    score = 0
    if info.get("base_uri_missing") and "<base" in low:
        score += 25
    if info.get("object_src_missing") and ("<object" in low or "<embed" in low):
        score += 25
    if (info.get("allows_data") or info.get("allows_blob")) and \
            ("data:" in low or "blob:" in low):
        score += 20
    if (info.get("strict_dynamic") or info.get("nonce")) and \
            ("nonce=" in low or "createelement" in low or "document.write" in low):
        score += 18
    if info.get("nonce") and "nonce=" in low:
        score += 10
    if any(host.split("//")[-1].rstrip("/") in low for host in info.get("hosts", [])):
        score += 15
    if info.get("unsafe_inline"):
        score += 5
    if info.get("hardened"):
        if "<script" in low or "javascript:" in low:
            score -= 30
        elif re.search(r"\bon[a-z]{3,20}\s*=", low):
            score -= 10
    return score


def filter_dom_findings(findings, info):
    tt = (info or {}).get("trusted_types") or {}
    if not tt.get("protected"):
        return list(findings or []), []
    kept, suppressed = [], []
    for finding in findings or []:
        if finding.get("sink") in HTML_SINKS:
            suppressed.append(dict(finding, note="suppressed: %s" % tt["reason"]))
        else:
            kept.append(finding)
    return kept, suppressed


def describe(info):
    if not info or not info.get("present"):
        return ""
    parts = ["CSP %s" % ("enforced" if info["enforced"] else "report-only")]
    if info.get("gadgets"):
        parts.append("gadgets=%s" % ",".join(info["gadgets"]))
    if info.get("trusted_types", {}).get("protected"):
        parts.append("Trusted Types protected")
    return " | ".join(parts)
