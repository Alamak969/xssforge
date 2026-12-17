#!/usr/bin/env python3
"""Local practice lab for xssforge.

Deliberately vulnerable. Binds to 127.0.0.1 only - use it to validate the
scanner; never expose it.
"""
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote_plus

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
STORED = []
BLIND = []

INDEX = """<html><body><h1>xssforge local lab</h1><ul>
<li><a href="/reflected?q=hi">/reflected?q=</a> - HTML context</li>
<li><a href="/escaped?q=hi">/escaped?q=</a> - negative: HTML-escaped output</li>
<li><a href="/plain?q=hi">/plain?q=</a> - negative: text/plain output</li>
<li><a href="/attr?q=hi">/attr?q=</a> - double-quoted attribute</li>
<li><a href="/attr_sq?q=hi">/attr_sq?q=</a> - single-quoted attribute</li>
<li><a href="/attr_uq?q=hi">/attr_uq?q=</a> - unquoted attribute</li>
<li><a href="/script?q=hi">/script?q=</a> - inside JS string</li>
<li><a href="/script_code?q=1">/script_code?q=</a> - raw JS</li>
<li><a href="/url?q=/next">/url?q=</a> - href sink</li>
<li><a href="/src?q=/x">/src?q=</a> - img src sink</li>
<li><a href="/dom?q=hi">/dom?q=</a> - innerHTML sink</li>
<li><a href="/domhash">/domhash</a> - location.hash -> innerHTML</li>
<li><a href="/comment?q=hi">/comment?q=</a> - HTML comment</li>
<li><a href="/style?q=hi">/style?q=</a> - CSS context</li>
<li><a href="/css_inline?q=red">/css_inline?q=</a> - style="color:{}"</li>
<li><a href="/css_inline_empty?q=color:red">/css_inline_empty?q=</a> - style="{}"</li>
<li><a href="/css_block?q=.a{color:red}">/css_block?q=</a> - raw inside &lt;style&gt;</li>
<li><a href="/css_comment?q=x">/css_comment?q=</a> - inside CSS comment (needs */)</li>
<li><a href="/css_pair?q=.a{color:red}">/css_pair?q=</a> - style sink + leak targets</li>
<li><a href="/css_pair_multi?q=.a{color:red}">/css_pair_multi?q=</a> - multi-round leak</li>
<li><a href="/css_sanitized?q=x">/css_sanitized?q=</a> - strips @import, keeps url()</li>
<li><a href="/css_csp_img?q=x">/css_csp_img?q=</a> - CSP img-src 'none' (fetch dead)</li>
<li><a href="/css_csp_import?q=x">/css_csp_import?q=</a> - CSP allows &#64;import only</li>
<li><a href="/css_nonce_block?q=x">/css_nonce_block?q=</a> - style-src nonce only, img-src *</li>
<li><a href="/css_nonce_attr?q=red">/css_nonce_attr?q=</a> - nonce CSP, style="" is dead</li>
<li><a href="/css_csp_none?q=x">/css_csp_none?q=</a> - style-src 'none' (nothing applies)</li>
<li><a href="/click?q=x">/click?q=</a> - onclick handler (needs click)</li>
<li><a href="/focus?q=x">/focus?q=</a> - onfocus + autofocus</li>
<li><a href="/focus_manual?q=x">/focus_manual?q=</a> - onfocus, no autofocus</li>
<li><a href="/hover?q=x">/hover?q=</a> - onmouseover (needs dispatch)</li>
<li><a href="/js_href?q=x">/js_href?q=</a> - javascript: URL (trusted click)</li>
<li><a href="/click_escaped?q=x">/click_escaped?q=</a> - negative: escaped, no alert</li>
<li><a href="/textarea?q=hi">/textarea?q=</a> - RCDATA</li>
<li><a href="/uri_encoded?q=hi">/uri_encoded?q=</a> - negative: request URI echoed percent-encoded</li>
<li><a href="/uri_raw?q=hi">/uri_raw?q=</a> - raw request URI echoed in an attribute (Burp-style)</li>
<li><a href="/json?q=hi">/json?q=</a> - JSON response</li>
<li><a href="/form">/form</a> - POST form</li>
<li><a href="/search">/search</a> - GET form</li>
<li><a href="/stored">/stored</a> - stored XSS</li>
<li><a href="/blind">/blind?q=</a> - blind (render: /blind/view)</li>
<li><a href="/header">/header</a> - header reflection (X-XSS)</li>
<li><a href="/cookie">/cookie</a> - cookie reflection (xss)</li>
<li><a href="/path/hello">/path/&lt;value&gt;</a> - path reflection</li>
<li><a href="/waf?q=hi">/waf?q=</a> - naive filter blocks "script"</li>
<li><a href="/waf_attr?q=hi">/waf_attr?q=</a> - filter blocks "alert" in attribute</li>
</ul></body></html>"""


class H(BaseHTTPRequestHandler):
    server_version = "xssforge-lab/1.0"

    def _send(self, body, ctype="text/html; charset=utf-8", status=200, extra=None):
        data = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _cookie(self, name):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == name:
                    return v.strip()
        return ""

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        v = q.get("q", [""])[0]
        p = u.path
        if p == "/":
            self._send(INDEX)
        elif p == "/reflected":
            self._send("<html><body><h1>Search</h1><div>%s</div></body></html>" % v)
        elif p == "/escaped":
            safe = html.escape(v, quote=True)
            self._send("<html><body><div>%s</div></body></html>" % safe)
        elif p == "/plain":
            self._send(v, "text/plain; charset=utf-8")
        elif p == "/attr":
            self._send('<html><body><input type="text" name="q" value="%s"></body></html>' % v)
        elif p == "/attr_sq":
            self._send("<html><body><input type='text' value='%s'></body></html>" % v)
        elif p == "/attr_uq":
            self._send("<html><body><input type=text value=%s></body></html>" % v)
        elif p == "/script":
            self._send('<html><body><script>var q="%s";document.write(q);</script></body></html>' % v)
        elif p == "/script_code":
            self._send('<html><body><script>%s</script></body></html>' % v)
        elif p == "/url":
            self._send('<html><body><a href="%s">link</a></body></html>' % v)
        elif p == "/src":
            self._send('<html><body><img src="%s"></body></html>' % v)
        elif p == "/dom":
            self._send("<html><body><div id=o></div><script>document.getElementById('o').innerHTML='%s'</script></body></html>" % v)
        elif p == "/domhash":
            self._send("<html><body><div id=o></div><script>document.getElementById('o').innerHTML=decodeURIComponent(location.hash.substring(1))</script></body></html>")
        elif p == "/comment":
            self._send("<html><body><!-- %s --><p>hi</p></body></html>" % v)
        elif p == "/style":
            self._send("<html><head><style>body{color:%s}</style></head><body>x</body></html>" % v)
        elif p == "/textarea":
            self._send("<html><body><textarea>%s</textarea></body></html>" % v)
        elif p == "/uri_encoded":
            # Mimics frameworks that re-encode REQUEST_URI (senz-style): even
            # literal bytes arrive back as %XX text, so nothing can break out.
            raw = unquote_plus(self.path)
            enc = "".join(ch if (ch.isalnum() or ch in "/?=:&._-") else
                          "%%%02x" % ord(ch) for ch in raw.lower())
            self._send('<html><head><title>Buy a lab %s</title>'
                       '<link rel="canonical" href="https://lab%s">'
                       '</head><body>ok</body></html>' % (enc, enc))
        elif p == "/uri_raw":
            # Mimics frameworks that echo REQUEST_URI verbatim (raw-request-target
            # style): a request line carrying a literal '"' breaks the quoted
            # attribute. Browsers percent-encode the quote, so this is only
            # reachable from a raw HTTP client, and only proves out when the
            # response body itself is rendered.
            self._send('<html><head>'
                       '<meta property="og:url" content="https://lab%s">'
                       '</head><body>ok</body></html>' % self.path)
        elif p == "/json":
            self._send(json.dumps({"q": v, "ok": True}), "application/json")
        elif p == "/search":
            self._send('<html><body><form action="/search" method="get">'
                       '<input name="q"><input type="submit"></form></body></html>')
        elif p == "/form":
            self._send('<html><body><form action="/form" method="post">'
                       '<input name="comment"><input name="nick"><input type="submit"></form></body></html>')
        elif p == "/stored":
            body = "".join("<div>%s</div>" % x for x in STORED)
            self._send('<html><body><form action="/stored" method="post">'
                       '<input name="comment"><input type="submit"></form>%s</body></html>' % body)
        elif p == "/stored/view":
            self._send("<html><body>%s</body></html>" %
                       "".join("<p>%s</p>" % x for x in STORED))
        elif p == "/blind":
            if v:
                BLIND.append(v)
            self._send("<html><body>stored. view: <a href=/blind/view>here</a></body></html>")
        elif p == "/blind/view":
            self._send("<html><body>%s</body></html>" %
                       "".join("<p>%s</p>" % x for x in BLIND))
        elif p == "/header":
            self._send("<html><body><pre>%s</pre></body></html>" % self.headers.get("X-XSS", ""))
        elif p == "/cookie":
            self._send("<html><body><pre>%s</pre></body></html>" % self._cookie("xss"))
        elif p.startswith("/path/"):
            seg = unquote_plus(p[len("/path/"):])
            self._send("<html><body><div>%s</div></body></html>" % seg)
        elif p == "/waf_attr":
            if "alert" in v.lower():
                self._send("<html><body>blocked</body></html>", status=403,
                           extra={"Server": "dx-waf/1.0"})
            else:
                self._send('<html><body><input type="text" value="%s"></body></html>' % v)
        elif p == "/waf":
            if "script" in v.lower() or "<" in v:
                self._send("<html><body>Request blocked by security policy</body></html>",
                           status=403, extra={"Server": "dx-waf/1.0"})
            else:
                self._send("<html><body><div>%s</div></body></html>" % v)

        # ---- CSS exfiltration fixtures -------------------------------------
        elif p == "/css_inline":
            self._send('<html><body><div style="color:%s">x</div></body></html>' % v)
        elif p == "/css_inline_empty":
            self._send('<html><body><div style="%s">x</div></body></html>' % v)
        elif p == "/css_block":
            self._send("<html><head><style>%s</style></head><body>x</body></html>" % v)
        elif p == "/css_comment":
            self._send("<html><head><style>/* %s */ body{color:red}</style>"
                       "</head><body>x</body></html>" % v)
        elif p == "/css_pair":
            # One CSS sink (q -> <style>) plus two sensitive leak targets,
            # so a single scan can prove selector exfiltration.
            self._send(
                '<html><head><style>%s</style></head><body>'
                '<form action="/x" method="post">'
                # type=hidden/display:none elements never fetch background
                # images, so keep the leak target rendered but offscreen.
                '<input type="text" name="csrf_token" value="tok-abc123" '
                'style="position:absolute;left:-9999px">'
                '<input type="text" name="username" value="alice">'
                '</form><p>ok</p></body></html>' % v)
        elif p == "/css_pair_multi":
            # Three distinct first characters (a/b/c) so the multi-round
            # prefix attack has an unambiguous answer per round.
            self._send(
                '<html><head><style>%s</style></head><body>'
                '<input type="text" name="csrf_token" value="alpha1" '
                'style="position:absolute;left:-9999px">'
                '<input type="text" name="state" value="bravo2" '
                'style="position:absolute;left:-9999px">'
                '<input type="text" name="session_key" value="charlie3" '
                'style="position:absolute;left:-9999px">'
                '</body></html>' % v)
        elif p == "/css_sanitized":
            # @import is stripped, background:url() survives: payload ordering
            # must fall back from shape "import" to shape "fetch".
            css = v.replace("@import", "").replace("@IMPORT", "")
            self._send("<html><head><style>%s</style></head><body>x</body></html>" % css)
        elif p == "/css_csp_img":
            # Inline CSS allowed, all images blocked: background url() and
            # selector exfiltration cannot fetch; @import is style-src gated.
            self._send("<html><head><style>%s</style></head><body>x</body></html>" % v,
                       extra={"Content-Security-Policy":
                              "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'"})
        elif p == "/css_csp_import":
            # External stylesheets allowed, images blocked: @import can fetch,
            # background url() cannot.
            self._send("<html><head><style>%s</style></head><body>x</body></html>" % v,
                       extra={"Content-Security-Policy":
                              "default-src 'none'; style-src * 'unsafe-inline'; img-src 'none'"})
        elif p == "/css_nonce_block":
            # style-src is nonce-only, but the reflected <style> already carries
            # the nonce, so the injected declaration applies. @import cannot
            # (the imported sheet carries no nonce and no host is allowlisted),
            # while background:url() is gated by img-src *, which is open.
            self._send(
                '<html><head><style nonce="n-abc123">%s</style></head><body>'
                '<input type="hidden" name="csrf_token" value="tok-abc123">'
                '</body></html>' % v,
                extra={"Content-Security-Policy":
                       "default-src 'none'; style-src 'nonce-n-abc123'; img-src *"})
        elif p == "/css_nonce_attr":
            # Same policy, but the reflection lands in a style="" attribute.
            # A nonce never covers style attributes (style-src-attr falls back
            # to style-src without nonce support), so the CSS never applies.
            self._send(
                '<html><body><div style="color:%s">x</div>'
                '<input type="hidden" name="csrf_token" value="tok-abc123">'
                '</body></html>' % v,
                extra={"Content-Security-Policy":
                       "default-src 'none'; style-src 'nonce-n-abc123'; img-src *"})
        elif p == "/css_csp_none":
            # Inline styles fully blocked: no exfil shape can apply.
            self._send("<html><head><style>%s</style></head><body>x</body></html>" % v,
                       extra={"Content-Security-Policy":
                              "default-src 'none'; style-src 'none'; img-src *"})

        # ---- click / focus / hover execution fixtures ----------------------
        elif p == "/click":
            self._send('<html><body><button id="c" onclick="%s">go</button>'
                       '</body></html>' % v)
        elif p == "/focus":
            self._send('<html><body><input id="i" autofocus onfocus="%s">'
                       '</body></html>' % v)
        elif p == "/focus_manual":
            # No autofocus: the oracle must dispatch focus() itself.
            self._send('<html><body><input id="i" onfocus="%s"></body></html>' % v)
        elif p == "/hover":
            self._send('<html><body><div id="d" onmouseover="%s">hover</div>'
                       '</body></html>' % v)
        elif p == "/js_href":
            # Chrome ignores synthetic el.click() for javascript: URLs without
            # user activation; this fixture only confirms with a trusted click.
            self._send('<html><body><a id="a" href="javascript:alert(\'%s\')">x</a>'
                       '</body></html>' % (v or "1"))
        elif p == "/click_escaped":
            # Negative: the value is HTML-escaped and only reaches document.title,
            # so no dialog can ever fire even when the button is clicked.
            self._send('<html><body><button id="c" onclick="handle(\'%s\')">go</button>'
                       '<script>function handle(x){document.title=x}</script>'
                       '</body></html>' % html.escape(v, quote=True))
        else:
            self.send_error(404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        p = urlparse(self.path).path
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                data = json.loads(raw)
            except Exception:
                data = {}
            v = str(data.get("q", ""))
            self._send("<html><body><div>%s</div></body></html>" % v)
            return
        form = parse_qs(raw)
        if p == "/form":
            v = form.get("comment", [""])[0]
            self._send("<html><body><h1>Comment</h1><div>%s</div></body></html>" % v)
        elif p == "/stored":
            v = form.get("comment", [""])[0]
            STORED.append(v)
            body = "".join("<div>%s</div>" % x for x in STORED)
            self._send('<html><body><form action="/stored" method="post">'
                       '<input name="comment"><input type="submit"></form>%s</body></html>' % body)
        elif p == "/blind":
            v = form.get("comment", [""])[0]
            BLIND.append(v)
            self._send("<html><body>ok</body></html>")
        else:
            self.send_error(404)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print("xssforge local lab -> http://127.0.0.1:%d/" % PORT)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
