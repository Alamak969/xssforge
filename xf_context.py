"""HTML/JS context tokenizer for xssforge.

Classifies the exact parsing context at a marker occurrence by walking a small
HTML5-flavoured state machine from the start of the document. This is much more
accurate than regex look-behind heuristics for nested tags, SVG, RCDATA and
JavaScript strings.
"""
import re
from html import escape as _html_escape, unescape

RAW_TEXT_TAGS = {"script", "style", "textarea", "title", "xmp", "iframe",
                 "noembed", "noframes", "plaintext"}
RCDATA_TAGS = {"textarea", "title", "xmp", "noembed", "noframes", "plaintext"}
URL_ATTRS = {"href", "src", "action", "formaction", "data", "poster", "codebase",
             "cite", "background", "longdesc", "usemap", "xlink:href", "ping",
             "manifest", "profile", "icon", "content"}
CSS_ATTRS = {"style"}
EVENT_PREFIX = "on"
HTML_ATTRS = {"srcdoc"}


def reflection_offsets(body, token):
    out = []
    start = 0
    while True:
        i = body.find(token, start)
        if i < 0:
            return out
        out.append(i)
        start = i + 1


def _is_alpha(c):
    return ("a" <= c <= "z") or ("A" <= c <= "Z")


def _is_space(c):
    return c in " \t\n\r\f"


def _content_state(tag, in_svg, stack, js):
    """State right after a plain '>' closed an open tag.

    RAW_TEXT_TAGS (script/style/textarea/title/...) swallow everything until
    their matching close tag, so their text must be parsed in the ``raw`` state
    -- also when the open tag carried attributes (``<style type="text/css">``,
    ``<textarea rows=5>``). Previously only the attribute-less ``<tag>`` path
    entered ``raw``; every attribute path fell back to ``data`` and misread the
    content as HTML (breaking CSS-context detection and exfil payload choice).
    """
    stack.append(tag)
    if tag == "svg":
        in_svg = True
    if tag in RAW_TEXT_TAGS:
        if tag == "script":
            js = "code"
        return "raw", in_svg, js
    return "data", in_svg, js


def classify_at(text, idx):
    """Return a context dict for the character position idx in text."""
    n = min(idx, len(text))
    i = 0
    state = "data"
    tag = ""
    attr = ""
    quote = ""
    buf = ""
    stack = []
    in_svg = False
    js = "code"
    js_quote = ""
    # comment / declaration states
    while i < n:
        c = text[i]
        if state == "data":
            if c == "<":
                if text.startswith("<!--", i):
                    state = "comment"
                    i += 4
                    continue
                if text.startswith("<![CDATA[", i):
                    state = "cdata"
                    i += 9
                    continue
                if text.startswith("<!", i) or text.startswith("<?", i):
                    state = "decl"
                    i += 2
                    continue
                if text.startswith("</", i):
                    state = "end_tag"
                    buf = ""
                    i += 2
                    continue
                if i + 1 < len(text) and (_is_alpha(text[i + 1]) or text[i + 1] in "!?"):
                    state = "tag_name"
                    buf = ""
                    i += 1
                    continue
                i += 1
                continue
            i += 1
            continue

        if state == "comment":
            j = text.find("-->", i)
            if j < 0 or j >= n:
                return _ctx("comment", tag, attr, quote, in_svg, js)
            i = j + 3
            state = "data"
            continue

        if state == "cdata":
            j = text.find("]]>", i)
            if j < 0 or j >= n:
                return _ctx("html", tag, attr, quote, in_svg, js)
            i = j + 3
            state = "data"
            continue

        if state == "decl":
            j = text.find(">", i)
            if j < 0 or j >= n:
                return _ctx("html", tag, attr, quote, in_svg, js)
            i = j + 1
            state = "data"
            continue

        if state in ("tag_name", "end_tag"):
            if _is_alpha(c) or c in "!-":
                buf += c
                i += 1
                continue
            tag = buf.lower().strip("!")
            if state == "end_tag":
                if tag in RAW_TEXT_TAGS or tag == "svg":
                    if stack:
                        # pop until matching tag
                        for k in range(len(stack) - 1, -1, -1):
                            if stack[k] == tag:
                                del stack[k:]
                                break
                    in_svg = "svg" in stack
                    state = "data"
                    if c == ">":
                        i += 1
                    continue
                if stack:
                    for k in range(len(stack) - 1, -1, -1):
                        if stack[k] == tag:
                            del stack[k:]
                            break
                in_svg = "svg" in stack
                state = "data"
                if c == ">":
                    i += 1
                continue
            if tag in RAW_TEXT_TAGS:
                stack.append(tag)
                if tag == "svg":
                    in_svg = True
                if c == ">":
                    state = "raw" if tag in RCDATA_TAGS or tag != "script" else "raw"
                    js = "code"
                    i += 1
                    continue
                if c == "/" and i + 1 < len(text) and text[i + 1] == ">":
                    # Self-closing: the tag is gone, so no raw-text region
                    # follows -- the content is ordinary data.
                    state = "data"
                    i += 2
                    continue
                state = "before_attr"
                i += 1
                continue
            if tag == "svg":
                stack.append(tag)
                in_svg = True
                state = "before_attr"
                i += 1
                continue
            if c == ">":
                stack.append(tag)
                in_svg = "svg" in stack
                state = "data"
                i += 1
                continue
            if c == "/" and i + 1 < len(text) and text[i + 1] == ">":
                stack.append(tag)
                in_svg = "svg" in stack
                state = "data"
                i += 2
                continue
            state = "before_attr"
            i += 1
            continue

        if state == "raw":
            close = "</" + tag
            j = text.lower().find(close, i)
            if j < 0 or j >= n:
                # token is inside raw text for sure
                if tag == "script":
                    js = _js_state(text, i, n)
                    jsq = _js_quote(text, i, n)
                    if js == "string":
                        return _ctx("script_string", tag, attr, jsq, in_svg, "string")
                    if js == "comment":
                        return _ctx("script", tag, attr, quote, in_svg, "comment")
                    return _ctx("script", tag, attr, quote, in_svg, "code")
                if tag in ("style",):
                    return _ctx("css", tag, attr, quote, in_svg, js)
                return _ctx("rcdata", tag, attr, quote, in_svg, js)
            # token might be inside the close prefix
            if j < n:
                # if token lies within the detected close tag name, treat as tag
                i = j
                state = "end_tag"
                buf = ""
                i += 2
                continue
            i = j
            continue

        if state == "before_attr":
            if _is_space(c):
                i += 1
                continue
            if c == ">":
                state, in_svg, js = _content_state(tag, in_svg, stack, js)
                i += 1
                continue
            if c == "/" and i + 1 < len(text) and text[i + 1] == ">":
                stack.append(tag)
                in_svg = "svg" in stack
                state = "data"
                i += 2
                continue
            state = "attr_name"
            buf = c
            i += 1
            continue

        if state == "attr_name":
            if _is_space(c) or c == "=" or c == ">":
                attr = buf.lower()
                if c == "=":
                    state = "before_attr_value"
                    i += 1
                elif c == ">":
                    state, in_svg, js = _content_state(tag, in_svg, stack, js)
                    i += 1
                else:
                    state = "after_attr_name"
                    i += 1
                continue
            if c == "/" and i + 1 < len(text) and text[i + 1] == ">":
                attr = buf.lower()
                stack.append(tag)
                in_svg = "svg" in stack
                state = "data"
                i += 2
                continue
            buf += c
            i += 1
            continue

        if state == "after_attr_name":
            if _is_space(c):
                i += 1
                continue
            if c == "=":
                state = "before_attr_value"
                i += 1
                continue
            if c == ">":
                state, in_svg, js = _content_state(tag, in_svg, stack, js)
                i += 1
                continue
            state = "before_attr"
            continue

        if state == "before_attr_value":
            if _is_space(c):
                i += 1
                continue
            if c == '"':
                state = "attr_dq"
                quote = '"'
                i += 1
                continue
            if c == "'":
                state = "attr_sq"
                quote = "'"
                i += 1
                continue
            if c == ">":
                state, in_svg, js = _content_state(tag, in_svg, stack, js)
                i += 1
                continue
            state = "attr_uq"
            quote = ""
            i += 1
            continue

        if state in ("attr_dq", "attr_sq", "attr_uq"):
            end = '"' if state == "attr_dq" else ("'" if state == "attr_sq" else None)
            if end is None:
                if _is_space(c) or c == ">":
                    ctx = _attr_context(tag, attr, "", in_svg)
                    if c == ">":
                        state, in_svg, js = _content_state(tag, in_svg, stack, js)
                    else:
                        state = "before_attr"
                    i += 1
                    continue
            elif c == end:
                ctx = _attr_context(tag, attr, quote, in_svg)
                state = "before_attr"
                i += 1
                continue
            i += 1
            continue

        i += 1
    # Fell off the end of the prefix: we are in the last seen state
    if state == "attr_dq":
        return _attr_context(tag, attr, '"', in_svg)
    if state == "attr_sq":
        return _attr_context(tag, attr, "'", in_svg)
    if state == "attr_uq":
        return _attr_context(tag, attr, "", in_svg)
    if state in ("before_attr_value", "attr_name", "before_attr"):
        if state == "before_attr_value":
            return _attr_context(tag, attr, "", in_svg)
        return _ctx("attr_name", tag, attr, quote, in_svg, js)
    if state == "comment":
        return _ctx("comment", tag, attr, quote, in_svg, js)
    if state == "raw":
        if tag == "script":
            return _ctx("script", tag, attr, quote, in_svg, "code")
        if tag == "style":
            return _ctx("css", tag, attr, quote, in_svg, js)
        return _ctx("rcdata", tag, attr, quote, in_svg, js)
    if state in ("tag_name", "end_tag"):
        return _ctx("attr_name", tag, attr, quote, in_svg, js)
    return _ctx("html", tag, attr, quote, in_svg, js)


def _attr_context(tag, attr, quote, in_svg):
    if attr.startswith(EVENT_PREFIX):
        return _ctx("script", tag, attr, quote, in_svg, "code", attr_event=True)
    if attr in URL_ATTRS or attr.endswith(":href"):
        return _ctx("url", tag, attr, quote, in_svg, "code")
    if attr in CSS_ATTRS:
        return _ctx("css", tag, attr, quote, in_svg, "css")
    if attr in HTML_ATTRS:
        return _ctx("html", tag, attr, quote, in_svg, "html")
    ctx = "attr_dq" if quote == '"' else ("attr_sq" if quote == "'" else "attr_unquoted")
    return _ctx(ctx, tag, attr, quote, in_svg, "text")


def _ctx(context, tag="", attr="", quote="", in_svg=False, js="code", attr_event=False):
    return {
        "context": context,
        "tag": tag,
        "attr": attr,
        "quote": quote,
        "in_svg": in_svg,
        "js": js,
        "attr_event": attr_event,
    }


def _js_state(text, start, end):
    i = start
    state = "code"
    quote = ""
    while i < end:
        c = text[i]
        if state == "code":
            if c == "'":
                state, quote = "string", "'"
            elif c == '"':
                state, quote = "string", '"'
            elif c == "`":
                state, quote = "string", "`"
            elif c == "/" and i + 1 < end and text[i + 1] == "/":
                state = "line"
                i += 1
            elif c == "/" and i + 1 < end and text[i + 1] == "*":
                state = "block"
                i += 1
            i += 1
            continue
        if state == "string":
            if c == "\\":
                i += 2
                continue
            if c == quote:
                state = "code"
            i += 1
            continue
        if state == "line":
            if c == "\n":
                state = "code"
            i += 1
            continue
        if state == "block":
            if c == "*" and i + 1 < end and text[i + 1] == "/":
                state = "code"
                i += 2
                continue
            i += 1
            continue
    return "string" if state == "string" else ("comment" if state in ("line", "block") else "code")


def _js_quote(text, start, end):
    i = start
    state = "code"
    quote = ""
    while i < end:
        c = text[i]
        if state == "code":
            if c in "'\"`":
                state, quote = "string", c
            elif c == "/" and i + 1 < end and text[i + 1] == "/":
                state = "comment"
                i += 1
            elif c == "/" and i + 1 < end and text[i + 1] == "*":
                state = "block"
                i += 1
            i += 1
            continue
        if state == "string":
            if c == "\\":
                i += 2
                continue
            if c == quote:
                state = "code"
                quote = ""
            i += 1
            continue
        if state == "comment":
            if c == "\n":
                state = "code"
            i += 1
            continue
        if state == "block":
            if c == "*" and i + 1 < end and text[i + 1] == "/":
                state = "code"
                i += 2
                continue
            i += 1
            continue
    return quote


_STRONG_CTX = ("html", "attr_dq", "attr_sq", "attr_unquoted", "attr_name",
               "script", "script_string", "rcdata", "svg")


def _reflection_in_hidden_input(body, idx):
    """True when the reflection at *idx* sits inside an ``<input type=hidden>`` tag."""
    start = body.rfind("<", max(0, idx - 800), idx)
    if start < 0:
        return False
    seg = body[start:idx]
    if ">" in seg[1:]:
        return False
    if not re.match(r"<input\b", seg, re.I):
        return False
    return bool(re.search(r"\btype\s*=\s*[\"']?hidden\b", seg, re.I))


def classify(body, token):
    """Classify a token reflection, preferring an injectable occurrence.

    A parameter is often echoed in several places at once: as a link href
    (``filterSubCategory=<token>``), as a template expression, inside a
    hidden input value, and in a visible form action. Returning the *first*
    occurrence picked a non-injectable href or a hidden input and the corpus
    then tested payloads against the wrong context. Prefer the first strong
    context that is NOT inside a hidden input; only fall back to hidden-input
    occurrences when nothing else is injectable.
    """
    ctxs = []
    for idx in reflection_offsets(body, token):
        ctx = classify_at(body, idx)
        if ctx is not None:
            ctx = dict(ctx)
            ctx["hidden_input"] = _reflection_in_hidden_input(body, idx)
            ctxs.append((ctx, idx))
    if not ctxs:
        return None, -1
    # An unquoted attribute on an <input type=hidden> cannot be triggered by a
    # user (hidden inputs are not focusable/visible) and a leading quote does
    # not break out of an unquoted value. Treat that occurrence as weak when
    # any other reflection site exists.
    def _weak(c):
        return bool(c.get("hidden_input")) and c.get("context") == "attr_unquoted"

    ctxs_all = ctxs
    strong_ctxs = [(c, i) for c, i in ctxs if not _weak(c)]
    if strong_ctxs:
        ctxs = strong_ctxs
    first, fidx = ctxs[0]
    first_strong = (first or {}).get("context") in _STRONG_CTX
    if first_strong and not first.get("hidden_input"):
        return first, fidx
    # Prefer a strong, visible context over a hidden-input occurrence.
    for want in _STRONG_CTX:
        for ctx, idx in ctxs:
            if ((ctx or {}).get("context") == want
                    and not ctx.get("hidden_input")):
                return ctx, idx
    if first_strong:
        return first, fidx
    # Any non-weak occurrence beats a weak hidden unquoted reflection.
    if len(ctxs_all) != len(ctxs):
        return first, fidx
    for want in _STRONG_CTX:
        for ctx, idx in ctxs:
            if (ctx or {}).get("context") == want:
                return ctx, idx
    return first, fidx


_PCT_ESCAPE_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _decode_percent(text):
    """Decode %XX escapes without touching a '+'.

    The target may echo argv/REQUEST_URI (percent-encoded) rather than the
    decoded parameter. That echo is inert: the browser receives literal
    ``%3Cscript%3E`` text, so it must not be graded as a live reflection.
    """
    try:
        return _PCT_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    except Exception:
        return text


def _is_percent_encoded_echo(body, payload):
    if not payload or "%" not in body:
        return False
    decoded = _decode_percent(body)
    # urlencode() renders the payload's spaces as '+', and the server echoes
    # that form back; compare both spellings so the match is not lost.
    variants = (payload, payload.replace(" ", "+"))
    if any(v in decoded for v in variants):
        return True
    # Frameworks that echo the request URI often lowercase it as well.
    low = decoded.lower()
    return any(v.lower() in low for v in variants)


def response_encoding_hint(body, payload, token):
    """Detect how the server transformed the payload around the reflection."""
    if payload and payload in body:
        return "raw"
    if token not in body:
        return "absent"
    if _is_percent_encoded_echo(body, payload):
        return "percent-encoded"
    esc = unescape(payload)
    if esc in body:
        return "html-encoded-then-decoded"
    # Servers commonly run htmlspecialchars/html.escape, which encodes quotes as
    # well as angle brackets (&#x27; / &quot;). Detect the fully-escaped forms
    # before falling back to the angle-bracket-only check.
    if _html_escape(payload, quote=True) in body:
        return "html-entity-escaped"
    # common escaping: payload's angle brackets/entities encoded
    no_lt = payload.replace("<", "&lt;").replace(">", "&gt;")
    if no_lt in body:
        return "html-entity-escaped"
    # Angle brackets escaped while quotes were merely backslash-escaped
    # (PHP addslashes + htmlspecialchars): tag creation is impossible. Match
    # the transformed payload rather than falling through to "mutated" (which
    # graded inert hidden-input reflections as LIKELY 55).
    if "<" in payload or ">" in payload:
        angle = payload.replace("<", "&lt;").replace(">", "&gt;")
        variants = [angle,
                    angle.replace("'", "\\'").replace('"', '\\"')]
        if any(v in body for v in variants):
            return "html-entity-escaped"
    # Heuristic: the payload contained a raw '<' but none survives in the body
    # while an entity form is present -> the tag was entity-encoded, not
    # "mutated" (mutated implies the payload survived in a transformed but
    # still-injectable form).
    if "<" in payload and "<" not in body:
        low = body.lower()
        if any(e in low for e in ("&lt;", "&#60;", "&#x3c;", "&#lt;")):
            return "html-entity-escaped"
    if payload.replace("<", "").replace(">", "") in body:
        return "tag-stripped"
    return "mutated"
