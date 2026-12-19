"""Headless-browser execution proof for xssforge (Selenium + Chromium/Firefox)."""
import json
import os
import queue
import secrets
import shutil
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    from selenium import webdriver
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.chrome.options import Options as ChromeOptions
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.firefox.options import Options as FirefoxOptions
    from selenium.webdriver.firefox.service import Service as FirefoxService
    HAVE_SELENIUM = True
except ImportError:
    HAVE_SELENIUM = False

import xf_points
import xf_verify


def _is_url_echo_network(entry):
    """True if a proof-log entry is only a network call whose URL contains the
    full page location (typical of analytics beacons echoing document.location).
    These must not count as XSS execution proof."""
    low = entry.lower()
    if not (low.startswith("fetch:") or low.startswith("beacon:")):
        return False
    analytics = ("google-analytics", "googletagmanager", "analytics.google",
                 "doubleclick", "googleadservices", "facebook.com/tr",
                 "googlesyndication", "/g/collect", "/ccm/collect",
                 "matomo", "piwik", "hotjar", "segment.io", "mixpanel")
    return any(a in low for a in analytics)


_EXEC_PREFIXES = ("alert:", "confirm:", "prompt:", "print:", "eval:",
                  "fetch:", "beacon:")


_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or",
                 "ne", "go", "gob", "mil", "sch"}


def _registrable(host):
    """Approximate eTLD+1 (handles common multi-part public suffixes)."""
    host = (host or "").lower().strip(".")
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts) >= 3 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _same_site(a, b):
    """True if two hostnames belong to the same site (same registrable domain)."""
    ra, rb = _registrable(a), _registrable(b)
    if not ra or not rb:
        return True
    return ra == rb


def _net_proof_host(entry):
    """Extract the request host from a ``fetch:``/``beacon:`` proof entry.

    The browser hook records ``fetch:<url>|<options>`` (args joined with ``|``),
    so the URL is the first argument.
    """
    s = str(entry)
    low = s.lower()
    if low.startswith("fetch:"):
        rest = s[6:]
    elif low.startswith("beacon:"):
        rest = s[7:]
    else:
        return ""
    candidate = rest.split("|", 1)[0].strip()
    if not candidate:
        return ""
    candidate = candidate.split()[0]
    try:
        return (urlparse(candidate, scheme="https").hostname or "").lower()
    except Exception:
        return ""


def retokenize(value, token):
    """Pick a fresh per-verification canary when the token is plain text.

    Returns (value, token, randomized). Encoded canaries (``atob('__B64__')``,
    ``String.fromCharCode(__FCC__)``, JS escapes) do not contain the literal
    token, so ``str.replace`` cannot rewrite them: keep the scan token so the
    alert that finally fires still matches the expected proof token.
    """
    if token and token in (value or ""):
        vtok = "zq" + secrets.token_hex(8)
        return value.replace(token, vtok), vtok, True
    return value, token, False


def _exec_logs(logs, token, page_host=""):
    """Proof entries that actually executed, not just received the canary.

    A canary reaching a sink is not execution: ``document.write("<option
    value='...token...'>")``, ``innerHTML = "text"`` or a ``title`` assignment
    merely carries the string (DVWA's impossible level does exactly this and
    is not vulnerable). Dialogs (alert/confirm/prompt/print) and eval prove the
    payload ran. A ``fetch:``/``beacon:`` entry only proves execution when it is
    an outbound request to a *different origin* (real exfiltration/OOB). A
    same-site fetch that merely carries the reflected canary is the application's
    own request logic (e.g. a search box echoing the term into
    ``/api/search?query=<term>``), not script execution, and must not be counted.
    Error messages and analytics URL echoes are excluded for the same reason.
    """
    out = []
    for entry in logs or []:
        s = str(entry)
        if token not in s or _is_url_echo_network(s):
            continue
        low = s.lower()
        if low.startswith("error:"):
            continue
        if not low.startswith(_EXEC_PREFIXES):
            continue
        if low.startswith(("fetch:", "beacon:")):
            host = _net_proof_host(s)
            if not host or _same_site(host, page_host):
                continue
        out.append(s)
    return out


def _init_js(token):
    return """
window.__xf=[];
(function(tok){
  function rec(t,a){
    var entry=t+':'+Array.prototype.slice.call(a).map(String).join('|');
    try{window.__xf.push(entry)}catch(e){}
    // srcdoc / same-origin child frames: alert() executes inside the child
    // browsing context, so forward the record to the top window or the
    // parent collector would never see it. Cross-origin frames (data:,
    // sandboxed) cannot touch window.top.__xf, so postMessage a tagged copy.
    try{
      if(window.top&&window.top!==window){
        if(window.top.__xf){window.top.__xf.push(entry)}
        else{window.top.postMessage('__XF__:'+entry,'*')}
      }
    }catch(e){
      try{window.top.postMessage('__XF__:'+entry,'*')}catch(e2){}
    }
  }
  try{window.addEventListener('message',function(e){
    try{
      var d=e.data;
      if(typeof d==='string'&&d.indexOf('__XF__:')===0){
        var s=d.slice(7);
        if(s.indexOf(tok)>=0&&window.__xf.indexOf(s)<0){window.__xf.push(s)}
      }
    }catch(e){}
  }) }catch(e){}
  try{['alert','confirm','prompt','print'].forEach(function(k){window[k]=function(){rec(k,arguments);return undefined}})}catch(e){}
  try{var ol=console.log;console.log=function(){rec('log',arguments);return ol.apply(console,arguments)}}catch(e){}
  try{window.addEventListener('error',function(e){rec('error',[e.message])})}catch(e){}
  try{var d=Object.getOwnPropertyDescriptor(Element.prototype,'innerHTML');
      if(d&&d.set){Object.defineProperty(Element.prototype,'innerHTML',{configurable:true,get:d.get,set:function(v){if(String(v).indexOf(tok)>=0)rec('innerHTML',[v]);return d.set.call(this,v)}})} }catch(e){}
  try{var ow=document.write;document.write=function(){var s=Array.prototype.join.call(arguments,'');if(s.indexOf(tok)>=0)rec('document.write',[s]);return ow.apply(document,arguments)}}catch(e){}
  try{var dt=Object.getOwnPropertyDescriptor(Document.prototype,'title');if(dt&&dt.set){Object.defineProperty(Document.prototype,'title',{configurable:true,get:dt.get,set:function(v){if(String(v).indexOf(tok)>=0)rec('title',[v]);return dt.set.call(this,v)}})}}catch(e){}
  try{var of=window.fetch;window.fetch=function(u,o){if(String(u).indexOf(tok)>=0)rec('fetch',[u]);return of.apply(this,arguments)}}catch(e){}
  try{var ob=navigator.sendBeacon;navigator.sendBeacon=function(u,d){if(String(u).indexOf(tok)>=0)rec('beacon',[u]);return ob.apply(this,arguments)}}catch(e){}
  try{var oi=Element.prototype.insertAdjacentHTML;if(oi){Element.prototype.insertAdjacentHTML=function(p,h){if(String(h).indexOf(tok)>=0)rec('insertAdjacentHTML',[h]);return oi.call(this,p,h)}}}catch(e){}
  try{var oe=window.eval;window.eval=function(s){if(String(s).indexOf(tok)>=0)rec('eval',[s]);return oe.apply(window,arguments)}}catch(e){}
})('%s');
""" % token + (
    # --canary-style ident emits the canary as a bare JS identifier, e.g.
    # alert(zqabc123). Define it as a global bound to its own name so the
    # documented quote-less style actually fires when the filter eats quotes.
    "\ntry{window[%r]=%r}catch(e){}" % (token, token))


def _poke_js(token):
    return """
(function(t){
  function interactive(el){
    try{
      if(el.disabled)return false;
      var tag=(el.tagName||'').toLowerCase();
      if(tag==='input'&&String(el.type||'').toLowerCase()==='hidden')return false;
      var cs=window.getComputedStyle?getComputedStyle(el):null;
      if(cs&&(cs.display==='none'||cs.visibility==='hidden'||cs.visibility==='collapse'))return false;
      if(cs&&cs.pointerEvents==='none'&&!el.hasAttribute('autofocus'))return false;
      var r=el.getBoundingClientRect();
      if(!r||(r.width<=0&&r.height<=0))return false;
      return true;
    }catch(e){return false}
  }
  function hit(el){
    if(!interactive(el))return;
    try{el.style&&el.style.contentVisibility===''&&(el.style.contentVisibility='auto')}catch(e){}
    try{el.focus&&el.focus()}catch(e){}
    try{el.click&&el.click()}catch(e){}
    ['mouseover','pointerover','pointerrawupdate','mousedown','mouseup','click',
     'focus','input','beforeinput','change','toggle','beforetoggle','beforematch',
     'contentvisibilityautostatechange','pageshow','scrollend','cancel','close',
     'command','formdata','invalid','bounce','animationstart','animationend',
     'transitionend','begin'].forEach(function(ev){
      try{el.dispatchEvent(new Event(ev,{bubbles:true,cancelable:true}))}catch(e){}
    });
  }
  try{
    var els=document.querySelectorAll('a,button,input,select,textarea,div,span,svg,img,video,audio,xss,details,dialog,object,embed,marquee,template,*[onclick],*[onmouseover],*[onfocus],*[onpointerover],*[autofocus],*[onbegin],*[popover],*[onbeforetoggle],*[oncontentvisibilityautostatechange]');
    var n=0;
    for(var i=0;i<els.length&&n<40;i++){
      var html='';try{html=els[i].outerHTML||''}catch(e){}
      if(html.indexOf(t)>=0){
        hit(els[i]);n++;
      }
    }
  }catch(e){}
})('%s')
""" % token


_BLOCK_MARKERS = (
    "just a moment", "checking your browser", "attention required",
    "access denied", "request blocked", "blocked by", "web application firewall",
    "security check", "captcha", "verify you are human", "are you a robot",
    "cf-browser-verification", "cf_chl_opt", "ddos protection", "challenge-platform",
    "enable javascript and cookies", "temporarily blocked", "too many requests",
    "unusual traffic", "bot detection", "forbidden",
    "please wait while your request is being verified", "one moment, please",
    "webdriver", "wsidchk", "sgcaptcha",
)


def _block_reason(driver):
    """Detect WAF/bot challenge pages that silently invalidate browser proof.

    A bare reCAPTCHA/hCaptcha iframe is NOT a challenge page: countless ordinary
    pages embed one for a login or comment box (e.g. Google's invisible
    reCAPTCHA anchor frame). Element-based detection therefore only
    fires when the page carries almost no visible text — i.e. the document
    really is the interstitial, not a content page that happens to include a
    widget.
    """
    try:
        title = (driver.title or "").lower()
        text = driver.execute_script(
            "return document.body ? document.body.innerText.slice(0,3000) : ''") or ""
        text = str(text).lower()
        url = (driver.current_url or "").lower()
    except Exception:
        return None
    short_page = len(text) < 1200
    try:
        if short_page and driver.find_elements(
                "css selector", "#cf-challenge-running, .cf-browser-verification, "
                                "iframe[src*='challenge'], iframe[src*='captcha']"):
            return "challenge/captcha element"
    except Exception:
        pass
    blob = "%s %s" % (title, url)
    for marker in _BLOCK_MARKERS:
        if marker in blob:
            return marker
    # Words like "captcha" or "forbidden" also appear on ordinary pages (login
    # forms, docs, error messages), so only trust them as body text when the
    # page looks like a challenge: very little visible text.
    if short_page:
        for marker in _BLOCK_MARKERS:
            # "captcha" appears in ordinary page menus/docs (DVWA, dashboards).
            # Only a real challenge element or "verify you are human" counts;
            # both are handled above / in the title+URL check.
            if marker == "captcha":
                continue
            if marker in text:
                return marker
    return None


class BrowserPool:
    def __init__(self, opts, size=2):
        self.opts = opts
        self.size = max(1, size)
        self._q = queue.Queue()
        self._lock = threading.Lock()
        self._created = 0
        self._all = []
        # Engine selectable with XSSFORGE_BROWSER=firefox (default: chromium).
        self._engine = (os.environ.get("XSSFORGE_BROWSER") or "chromium").lower()
        if self._engine in ("firefox", "ff", "gecko"):
            self._engine = "firefox"
            self._chromedriver = shutil.which("geckodriver")
            self._binary = next((shutil.which(b) for b in
                                 ("firefox", "firefox-esr") if shutil.which(b)), None)
        else:
            self._engine = "chromium"
            self._chromedriver = shutil.which("chromedriver")
            self._binary = next((shutil.which(b) for b in
                                 ("chromium", "chromium-browser", "google-chrome",
                                  "google-chrome-stable") if shutil.which(b)), None)
        self.browser_version = ""
        self.automation_version = xf_verify.automation_version()
        self.error = None
        if not HAVE_SELENIUM:
            self.error = "selenium not installed"
        elif not self._chromedriver:
            self.error = "%s not found" % ("geckodriver" if self._engine == "firefox"
                                           else "chromedriver")
        elif not self._binary:
            self.error = "%s browser not found" % self._engine

    @property
    def available(self):
        return self.error is None

    def _new_driver(self):
        if self._engine == "firefox":
            o = FirefoxOptions()
            if not getattr(self.opts, "headed", False):
                o.add_argument("-headless")
            o.binary_location = self._binary
            try:
                o.set_capability("unhandledPromptBehavior", "ignore")
            except Exception:
                pass
            if self.opts.insecure:
                o.set_preference("acceptInsecureCerts", True)
            if getattr(self.opts, "proxy", ""):
                p = self.opts.proxy
                if "://" in p:
                    p = p.split("://", 1)[1]
                host, _, port = p.partition(":")
                try:
                    o.set_preference("network.proxy.type", 1)
                    o.set_preference("network.proxy.http", host)
                    o.set_preference("network.proxy.http_port", int(port or 80))
                    o.set_preference("network.proxy.ssl", host)
                    o.set_preference("network.proxy.ssl_port", int(port or 80))
                except Exception:
                    pass
            service = FirefoxService(executable_path=self._chromedriver)
            d = webdriver.Firefox(service=service, options=o)
        else:
            o = ChromeOptions()
            if not getattr(self.opts, "headed", False):
                o.add_argument("--headless=new")
            o.add_argument("--no-sandbox")
            o.add_argument("--disable-gpu")
            o.add_argument("--disable-dev-shm-usage")
            o.add_argument("--disable-extensions")
            o.add_argument("--mute-audio")
            o.add_argument("--window-size=1366,900")
            o.add_argument("--disable-background-networking")
            o.add_argument("--no-first-run")
            o.add_argument("--no-default-browser-check")
            try:
                # Return at DOMContentLoaded instead of blocking on slow ads/
                # analytics: SPA/article pages can take >8s to finish loading
                # and a page-load timeout used to leave the verifier poking an
                # empty document (false NO on real XSS).
                o.page_load_strategy = "eager"
            except Exception:
                pass
            if self.opts.insecure:
                o.add_argument("--ignore-certificate-errors")
            if getattr(self.opts, "proxy", ""):
                o.add_argument("--proxy-server=%s" % self.opts.proxy)
            if getattr(self.opts, "auth_user", ""):
                pass
            o.binary_location = self._binary
            o.add_experimental_option("excludeSwitches", ["enable-automation"])
            try:
                o.set_capability("unhandledPromptBehavior", "accept")
            except Exception:
                pass
            service = Service(executable_path=self._chromedriver)
            d = webdriver.Chrome(service=service, options=o)
        try:
            self.browser_version = str(d.capabilities.get("browserVersion") or "")
        except Exception:
            self.browser_version = ""
        d.set_page_load_timeout(min(8, max(4, int(self.opts.timeout))))
        d.set_script_timeout(max(5, int(self.opts.timeout)))
        return d

    def _acquire(self):
        with self._lock:
            if self._created < self.size:
                self._created += 1
                d = self._new_driver()
                self._all.append(d)
                return d
        return self._q.get(timeout=max(30, self.opts.timeout * 2))

    def _release(self, d):
        try:
            d.get("about:blank")
        except Exception:
            pass
        self._q.put(d)

    def close(self):
        for d in list(self._all):
            try:
                d.quit()
            except Exception:
                pass
        self._all = []

    def status(self):
        """Return explicit verifier state and environment metadata."""
        return xf_verify.verifier_status(self, requested=True)

    def _annotate(self, vr):
        """Attach verifier state and evidence metadata to a verification result."""
        vr = dict(vr or {})
        if "state" not in vr:
            if vr.get("hit"):
                vr["state"] = xf_verify.VERIFIER_COMPLETED
            elif vr.get("error") or vr.get("blocked"):
                low = str(vr.get("detail") or "").lower()
                timed_out = "timed out" in low or "timeout" in low
                vr["state"] = (xf_verify.VERIFIER_TIMED_OUT if timed_out
                               else xf_verify.VERIFIER_FAILED)
            else:
                vr["state"] = xf_verify.VERIFIER_COMPLETED
        if vr.get("hit"):
            ev = dict(vr.get("evidence") or {})
            ev.setdefault("type", "challenge-win-marker" if "challenge win marker" in
                          str(vr.get("detail") or "").lower() else "canary-execution")
            ev.setdefault("test_id", "xf-" + secrets.token_hex(6))
            ev.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
            ev.setdefault("browser", self.browser_version or "unknown")
            ev.setdefault("automation", "selenium")
            ev.setdefault("automation_version", self.automation_version)
            ev.setdefault("detail", str(vr.get("detail") or "")[:240])
            vr["evidence"] = ev
        return vr

    def verify(self, *args, **kwargs):
        return self._annotate(self._verify(*args, **kwargs))

    def verify_form(self, *args, **kwargs):
        return self._annotate(self._verify_form(*args, **kwargs))

    @staticmethod
    def _dismiss_alert(driver):
        try:
            driver.switch_to.alert.dismiss()
        except Exception:
            pass

    def _real_click(self, driver, token):
        """Trusted WebDriver clicks on canary-bearing elements.

        Chrome refuses to execute javascript: URLs from synthetic el.click()
        (no user activation), so href vectors need a real input event.
        """
        if not token or not getattr(self.opts, "browser_click", True):
            return
        try:
            els = driver.find_elements(By.CSS_SELECTOR, (
                "a,button,input,select,textarea,details,summary,"
                "*[onclick],*[onmouseover],*[onfocus]"))
        except Exception:
            return
        self._dismiss_alert(driver)
        for el in els[:40]:
            try:
                tag = (el.tag_name or "").lower()
                if tag in ("form", "html", "body"):
                    continue
                html = el.get_attribute("outerHTML") or ""
            except Exception:
                continue
            if token in html:
                self._dismiss_alert(driver)
                try:
                    el.click()
                except Exception:
                    pass

    def _verify(self, point, value, token, screenshot_path="", reuse_token=False,
                raw=False):
        if not self.available:
            return {"hit": False, "logs": [], "detail": self.error, "error": True}
        # Use a unique canary for EACH verification. The caller reuses one token
        # for all payloads in a point; a stale alert left in a pooled browser's
        # window.__xf from a previous payload could otherwise match that token
        # and produce a false CONFIRMED (seen on escaped contexts).
        # Stored XSS is the exception: the canary was persisted earlier, so the
        # token must be kept to match the already-stored payload.
        randomized = False
        if not reuse_token:
            # Encoded canaries (atob('__B64__'), String.fromCharCode(__FCC__),
            # JS escapes) do not contain the plain token, so a string replace
            # would leave the OLD token in the payload while the verifier
            # expects the new one -> false negative. retokenize() keeps the
            # scan token in that case; the stale window log is cleared below.
            value, token, randomized = retokenize(value, token)
        kwargs, display = xf_points.build_request(
            point, value, self.opts, raw=True if raw else None)
        try:
            driver = self._acquire()
        except Exception as e:
            self.error = "driver start failed: %s" % str(e)[:160]
            return {"hit": False, "logs": [], "detail": self.error, "error": True}
        logs = []
        detail = ""
        try:
            if not randomized and not reuse_token:
                try:
                    driver.execute_script(
                        "try{window.__xf=[];window.__xfSeen=[]}catch(e){}")
                except Exception:
                    pass
            # Dismiss any alert dialog left open by a previous payload on this
            # pooled driver before navigating.
            try:
                driver.switch_to.alert.dismiss()
            except Exception:
                pass
            try:
                driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument",
                                       {"source": _init_js(token)})
            except Exception:
                # Firefox/WebDriver without CDP: fall back to dialog detection
                # in _collect (the pre-load hook is Chromium-only).
                pass
            self._set_cookies(driver, point.url)
            loc = point.location
            if loc in ("query", "fragment", "path"):
                if loc == "query" and (raw or getattr(self.opts, "raw_inject", False)
                                       or point.meta.get("raw_inject")):
                    try:
                        rr = xf_points.raw_request(kwargs, self.opts.user_agent,
                                                   self.opts.timeout, self.opts.max_body)
                        driver.get("about:blank")
                        driver.execute_script("window.__xf=[];delete document.write;")
                        driver.execute_script(
                            "document.open();document.write(arguments[0]);document.close();",
                            rr.text)
                    except Exception as e:
                        detail = "raw fetch failed: %s" % str(e)[:180]
                        return {"hit": False, "logs": [], "error": True,
                                "detail": detail}
                else:
                    if loc == "fragment":
                        # navigating only the fragment does not re-run page scripts
                        try:
                            driver.get("about:blank")
                        except Exception:
                            pass
                    try:
                        driver.get(kwargs["url"])
                    except Exception:
                        # Page-load timeout from slow ads does not mean the inline
                        # payload failed: wait briefly for the DOM/token to appear
                        # instead of poking an empty document.
                        deadline = time.time() + min(6.0, max(2.0, float(self.opts.timeout)))
                        while time.time() < deadline:
                            try:
                                ready = driver.execute_script(
                                    "return !!(document.body && "
                                    "document.body.innerHTML.indexOf(arguments[0])>=0)",
                                    token)
                                if ready:
                                    break
                            except Exception:
                                pass
                            time.sleep(0.25)
            elif loc == "cookie":
                try:
                    driver.get(self._origin(point.url))
                except Exception:
                    pass
                cookie = dict(point.meta.get("cookies") or {})
                cookie[point.name] = value
                for k, v in cookie.items():
                    try:
                        driver.add_cookie({"name": k, "value": v})
                    except Exception:
                        pass
                driver.get(kwargs["url"])
            else:
                try:
                    driver.get(self._origin(point.url))
                except Exception:
                    pass
                script = self._inject_script(point, kwargs, value)
                driver.execute_script(script)
            blocked = _block_reason(driver)
            if blocked:
                # Heuristics must never beat a real execution proof: some
                # content pages carry a captcha widget, and an alert still
                # fired. Collect first, and only report "blocked" if nothing
                # executed.
                try:
                    early = self._collect(driver, token, 1.5)
                except Exception:
                    early = []
                early_proof = [x for x in early
                               if not _is_url_echo_network(str(x))]
                early_exec = _exec_logs(
                    early_proof, token,
                    urlparse(self._origin(point.url)).hostname or "")
                if early_exec:
                    return {"hit": True, "logs": early_proof,
                            "detail": "execution: " +
                                      " ".join(str(x) for x in early_exec)[:240]}
                return {"hit": False, "logs": [], "error": True,
                        "blocked": True, "reason": blocked,
                        "detail": "browser blocked by challenge: %s" % blocked}
            time.sleep(0.35)
            pre_logs = []
            try:
                driver.execute_script(_poke_js(token))
                # Snapshot proofs synchronously before any real click can
                # navigate away and wipe window.__xf (e.g. clicking the centre
                # of a <form> that contains the injected handler).
                pre_logs = list(driver.execute_script(
                    "return window.__xf||[]") or [])
            except Exception:
                pass
            try:
                self._real_click(driver, token)
            except Exception:
                pass
            logs = self._collect(driver, token, getattr(self.opts, "browser_wait", 3.5))
            if pre_logs:
                seen_logs = set(str(x) for x in logs)
                for item in pre_logs:
                    if str(item) not in seen_logs:
                        logs.append(item)
                        seen_logs.add(str(item))
        except Exception as e:
            detail = "browser error: %s" % str(e)[:180]
            return {"hit": False, "logs": [], "error": True,
                    "detail": detail}
        finally:
            self._dismiss_alert(driver)
            if screenshot_path:
                try:
                    driver.save_screenshot(screenshot_path)
                except Exception:
                    pass
            self._release(driver)
        proof_logs = [x for x in logs if not _is_url_echo_network(str(x))]
        blob = " ".join(str(x) for x in proof_logs)
        page_host = urlparse(self._origin(point.url)).hostname or ""
        exec_logs = _exec_logs(proof_logs, token, page_host)
        if exec_logs:
            return {"hit": True, "logs": proof_logs,
                    "evidence": {"execution_proof": exec_logs,
                                 "sink_observation": [], "classification": "execution_proven"},
                    "detail": "execution: " + " ".join(str(x) for x in exec_logs)[:240]}
        if any("SyntaxError" in str(x) for x in proof_logs):
            return {"hit": False, "logs": logs, "syntax_error": True,
                    "detail": "script executed but payload mangled (SyntaxError): " + blob[:200]}
        if proof_logs:
            # Sink/API instrumentation is observational evidence, not proof that
            # attacker-controlled JavaScript executed. Keep this distinction
            # explicit so downstream reporting cannot overstate a finding.
            return {"hit": False, "logs": proof_logs,
                    "evidence": {"execution_proof": [], "sink_observation": proof_logs,
                                 "classification": "sink_observed_execution_unproven"},
                    "detail": "JS activity without execution proof: " + blob[:200]}
        return {"hit": False, "logs": [],
                "evidence": {"execution_proof": [], "sink_observation": [],
                             "classification": "no_signal"},
                "detail": detail or "no execution; instrumentation may be bypassed"}

    def _verify_form(self, url, field, value, submit, token, screenshot_path=""):
        """Fill an on-page form field, click its submit control, and collect proof.

        For DOM-stored sinks (e.g. localStorage -> innerHTML) where the page's
        own submit handler must run, not a synthetically created form.
        """
        if not self.available:
            return {"hit": False, "logs": [], "detail": self.error, "error": True}
        vtok = "zq" + secrets.token_hex(8)
        value = value.replace(token, vtok)
        token = vtok
        try:
            driver = self._acquire()
        except Exception as e:
            self.error = "driver start failed: %s" % str(e)[:160]
            return {"hit": False, "logs": [], "detail": self.error, "error": True}
        detail = ""
        logs = []
        page_text = ""
        try:
            try:
                driver.switch_to.alert.dismiss()
            except Exception:
                pass
            try:
                driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument",
                                       {"source": _init_js(token)})
            except Exception:
                # Firefox/WebDriver without CDP: fall back to dialog detection
                # in _collect (the pre-load hook is Chromium-only).
                pass
            self._set_cookies(driver, url)
            driver.get(url)
            el = None
            for _attempt in range(12):
                try:
                    el = driver.find_element("css selector", field)
                    break
                except Exception:
                    try:
                        if field.startswith("#"):
                            el = driver.find_element("id", field[1:])
                        elif field.startswith("name="):
                            el = driver.find_element("name", field[5:])
                    except Exception:
                        el = None
                    if el is not None:
                        break
                    time.sleep(0.3)
            if el is None:
                return {"hit": False, "logs": [], "error": True,
                        "detail": "form field not found: %s" % field}
            try:
                el.clear()
            except Exception:
                pass
            el.send_keys(value)
            btn = None
            if submit:
                try:
                    btn = driver.find_element("css selector", submit)
                except Exception:
                    pass
            has_form = False
            try:
                has_form = driver.execute_script(
                    "return !!(arguments[0].closest && arguments[0].closest('form'))", el)
            except Exception:
                pass
            if btn is None and not submit and has_form:
                # Real form: click its submit control so the page's own handler
                # runs (e.g. localStorage -> innerHTML challenges).
                try:
                    btn = el.find_element(
                        "xpath", "ancestor::form//input[@type='submit' or @type='button']")
                except Exception:
                    try:
                        btn = driver.find_element("css selector", "form input[type=submit]")
                    except Exception:
                        btn = None
            if btn is not None:
                btn.click()
            elif btn is None and not submit:
                # Live textarea with no form: send_keys fires input events. Do
                # NOT press Enter — it appends a newline and can break a
                # single-line JS string context.
                try:
                    driver.execute_script(
                        "arguments[0].dispatchEvent(new Event('input',{bubbles:true}));"
                        "arguments[0].dispatchEvent(new Event('change',{bubbles:true}))", el)
                except Exception:
                    pass
            else:
                if btn is None:
                    btn = el.find_element("xpath", "ancestor::form//input[@type='submit']")
                btn.click()
            time.sleep(0.4)
            try:
                driver.execute_script(_poke_js(token))
            except Exception:
                pass
            logs = self._collect(driver, token, getattr(self.opts, "browser_wait", 3.5))
            try:
                page_text = driver.execute_script(
                    "return document.body ? document.body.innerText : ''") or ""
            except Exception:
                pass
        except Exception as e:
            detail = "browser form error: %s" % str(e)[:180]
            return {"hit": False, "logs": [], "error": True, "detail": detail}
        finally:
            if screenshot_path:
                try:
                    driver.save_screenshot(screenshot_path)
                except Exception:
                    pass
            self._release(driver)
        # Filter out network calls that merely echo the PAGE URL. Analytics
        # (Google Analytics, GTM, etc.) include document.location — which carries
        # the canary in the query — in their beacon URLs. That is NOT script
        # execution; treating it as proof caused false CONFIRMED on reflected
        # (but escaped / non-executable) contexts.
        proof_logs = [x for x in logs if not _is_url_echo_network(str(x))]
        blob = " ".join(str(x) for x in proof_logs)
        win_markers = ("Win!", "Congratulations, you executed", "You solved",
                       "Solved!", "Rate this level")
        for marker in win_markers:
            if marker in page_text:
                return {"hit": True, "logs": logs,
                        "evidence": {"execution_proof": [], "sink_observation": [],
                                     "challenge_proof": marker,
                                     "classification": "challenge_success_signal"},
                        "detail": "challenge win marker: %s" % marker}
        page_host = urlparse(url).hostname or ""
        exec_logs = _exec_logs(proof_logs, token, page_host)
        if exec_logs:
            return {"hit": True, "logs": proof_logs,
                    "evidence": {"execution_proof": exec_logs,
                                 "sink_observation": [], "classification": "execution_proven"},
                    "detail": "execution: " + " ".join(str(x) for x in exec_logs)[:240]}
        if any("SyntaxError" in str(x) for x in proof_logs):
            return {"hit": False, "logs": logs, "syntax_error": True,
                    "detail": "script executed but mangled (SyntaxError): " + blob[:200]}
        if proof_logs:
            return {"hit": False, "logs": proof_logs,
                    "evidence": {"execution_proof": [], "sink_observation": proof_logs,
                                 "classification": "sink_observed_execution_unproven"},
                    "detail": "JS activity without execution proof: " + blob[:200]}
        return {"hit": False, "logs": logs,
                "evidence": {"execution_proof": [], "sink_observation": [],
                             "classification": "no_signal"},
                "detail": detail or "no execution; instrumentation may be bypassed"}

    def _collect(self, driver, token, timeout=3.5):
        end = time.time() + timeout
        out = []
        while time.time() < end:
            # Cross-browser: a real dialog left open (Firefox has no CDP hook)
            # is direct execution proof.
            try:
                a = driver.switch_to.alert
                txt = a.text or ""
                a.dismiss()
                out.append("alert:" + txt)
                return out
            except Exception:
                pass
            try:
                raw = driver.execute_script(
                    "var out=[],seen={};"
                    "(function walk(w,d){try{"
                    "var a=w.__xf||[];"
                    "for(var i=0;i<a.length;i++){var k=String(a[i]);"
                    "if(!seen[k]){seen[k]=1;out.push(k)}}"
                    "if(d<4){for(var j=0;j<w.frames.length;j++){"
                    "try{walk(w.frames[j],d+1)}catch(e){}}}}catch(e){}}"
                    ")(window,0);return out;") or []
                out = list(raw)
            except Exception:
                out = []
            if token in " ".join(str(x) for x in out):
                return out
            time.sleep(0.25)
        return out

    def _origin(self, url):
        p = urlparse(url)
        return "%s://%s" % (p.scheme, p.netloc)

    def _set_cookies(self, driver, url):
        cookie = getattr(self.opts, "cookie", "")
        if not cookie:
            return
        host = urlparse(url).hostname
        try:
            driver.get(self._origin(url))
        except Exception:
            pass
        for part in cookie.split(";"):
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            try:
                driver.add_cookie({"name": k.strip(), "value": v.strip(), "domain": host})
            except Exception:
                pass

    def _inject_script(self, point, kwargs, value):
        loc = point.location
        if loc == "multipart-filename":
            # Replay the upload with a File whose name is the payload, so the
            # browser sends a real multipart body with filename="<payload>".
            fields = dict(point.data) if isinstance(point.data, dict) else {}
            body = kwargs.get("data", "") or ""
            target_field = point.name
            js = (
                "(function(){var fd=new FormData();var d=%s;"
                "for(var k in d){if(k!==%s){fd.append(k,d[k]);}}"
                "fd.append(%s,new File(['x'],%s,{type:'text/plain'}));"
                "fetch(%s,{method:%s,body:fd,credentials:'include'})"
                ".then(function(r){return r.text()})"
                ".then(function(t){try{document.open();document.write(t);document.close();}"
                "catch(e){}});})();"
                % (json.dumps(fields), json.dumps(target_field),
                   json.dumps(target_field), json.dumps(value),
                   json.dumps(kwargs["url"]), json.dumps(kwargs["method"]))
            )
            return js
        if loc in ("form", "multipart"):
            fields = dict(point.data) if isinstance(point.data, dict) else {}
            if point.name:
                fields[point.name] = value
            action = kwargs["url"]
            method = kwargs["method"]
            enc = "multipart/form-data" if loc == "multipart" else "application/x-www-form-urlencoded"
            return (
                "var f=document.createElement('form');"
                "f.method=%s;f.action=%s;f.enctype=%s;"
                "var d=%s;for(var k in d){var i=document.createElement('input');"
                "i.name=k;i.value=d[k];f.appendChild(i);}"
                "document.body.appendChild(f);f.submit();"
                % (json.dumps(method), json.dumps(action), json.dumps(enc), json.dumps(fields))
            )
        if loc == "json":
            body = json.dumps(kwargs.get("json"))
            return (
                "fetch(%s,{method:%s,headers:{'Content-Type':'application/json'},"
                "body:%s,credentials:'include'}).then(function(r){return r.text()})"
                ".then(function(t){try{document.open();document.write(t);document.close()}catch(e){}});"
                % (json.dumps(kwargs["url"]), json.dumps(kwargs["method"]), json.dumps(body))
            )
        if loc == "header":
            headers = dict(kwargs.get("headers") or {})
            return (
                "fetch(%s,{method:%s,headers:%s,credentials:'include'})"
                ".then(function(r){return r.text()}).then(function(t){try{document.open();document.write(t);document.close()}catch(e){}});"
                % (json.dumps(kwargs["url"]), json.dumps(kwargs["method"]), json.dumps(headers))
            )
        return "location.href=%s" % json.dumps(kwargs["url"])
