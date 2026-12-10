"""Evidence grading for findings (Dalfox-style tier + detection method).

Tiers:
  V = browser-verified execution (dialog / DOM execution ack)
  A = actionable (executable reflection, OOB callback, outdated library)
  R = reflection only (echo observed, execution not proven)
  I = informational (static candidate, or an inconsistent finding)

Invariant enforced here: tier V requires browser_evidence. A blind callback is
an OOB interaction, which can be produced by non-JS causes (link previewers,
asset fetchers, logging pipelines), so it can never be V.
"""

TIER_RANK = {"V": 3, "A": 2, "R": 1, "I": 0}
TIER_LABEL = {"V": "verified", "A": "actionable", "R": "reflection",
              "I": "informational"}

# Verification verdicts have a single source of truth (xf_verify) so the tier
# grader and the verification layer agree on the vocabulary. A finding may only
# carry FINDING_CONFIRMED when browser_evidence is present.
from xf_verify import FINDING_CONFIRMED, FINDING_NOT_VERIFIED


def detection_method(result, cand):
    status = (cand.get("status") or "").upper()
    loc = (result.get("location") or "").lower()
    name = str(cand.get("name") or "")
    if cand.get("css_exfil"):
        return "css-exfil"
    if result.get("blind_confirmed") or status == "BLIND":
        return "oob"
    if loc == "libscan":
        return "library"
    if status == "CONFIRMED":
        if not cand.get("browser_evidence"):
            # Nothing ran: do not imply a browser/DOM oracle was used.
            return "none"
        if loc in ("fragment", "dom", "stored") or name.startswith(
                ("dom:", "fragment:")):
            return "dom-verification"
        return "browser"
    if "csti" in name or (cand.get("context") or "").lower() == "csti":
        return "csti"
    refl = cand.get("reflection") or {}
    enc = str(refl.get("encoding") or "").lower()
    if name.startswith(("enc:", "firsthit:", "encoded-echo")) or enc in (
            "encoded", "url", "html", "js", "unicode", "fullwidth",
            "percent-encoded", "html-entity-escaped", "tag-stripped"):
        return "encoded-reflection"
    if loc in ("dom", "fragment"):
        return "ast"
    return "reflection"


def grade(result, cand):
    status = (cand.get("status") or "").upper()
    method = detection_method(result, cand)
    conf = int(cand.get("confidence") or 0)
    loc = (result.get("location") or "").lower()
    if status == "CONFIRMED":
        if cand.get("browser_evidence"):
            return ("V", method,
                    "browser execution confirmed (canary/dialog evidence recorded)")
        # Status without proof is a defect upstream: surface it, never upgrade it.
        return ("I", method,
                "status CONFIRMED without browser_evidence (inconsistent finding)")
    if cand.get("css_exfil") and (status == "BLIND" or result.get("blind_confirmed")):
        return ("A", method,
                "CSS exfil callback observed; proves attacker CSS was fetched, "
                "never browser-confirmed script execution")
    if status == "BLIND" or result.get("blind_confirmed"):
        return ("A", method,
                "out-of-band interaction observed; non-JS fetch/preview causes "
                "possible, browser execution not established")
    if cand.get("css_exfil"):
        if str(cand.get("grade_cap") or "").upper() == "I":
            return ("I", method,
                    "CSS injection blocked by CSP; no exfil channel available")
        return ("R", method,
                "CSS injection reflected; no exfil callback observed")
    if conf >= 90:
        return "A", method, "high-confidence context evidence; execution not proven"
    if loc == "libscan":
        return "A", method, "outdated JS library with a known XSS advisory"
    if status == "LIKELY" and conf >= 70:
        return "A", method, "executable reflection context (unproven browser execution)"
    if method == "csti":
        return "A", method, "client-side template injection candidate"
    if status == "ENCODED":
        return "I", method, ("canary echoed encoded (percent/entity); inert text, "
                             "not parsed as markup")
    if status in ("LIKELY", "REFLECTED"):
        return "R", method, "canary reflected but execution not proven"
    return "I", method, "static/low-confidence candidate"


def _dedupe_key(result, cand):
    """One finding per (point, sink context, reflected-ness)."""
    refl = cand.get("reflection") or {}
    return (
        str(result.get("location") or ""),
        str(cand.get("name") or ""),
        str(cand.get("context") or ""),
        str(cand.get("tag") or ""),
        str(cand.get("attribute") or ""),
        str(refl.get("encoding") or ""),
    )


def _stamp_verification(cand):
    """Keep verification status consistent with actual proof."""
    status = (cand.get("status") or "").upper()
    if status == "CONFIRMED":
        # Assignment, not setdefault: a stale verdict/reason from an earlier
        # pass (or from a loaded JSON) must never survive re-annotation.
        if cand.get("browser_evidence"):
            cand["verification"] = FINDING_CONFIRMED
            cand["verification_reason"] = "browser canary execution proof"
        else:
            cand["verification"] = FINDING_NOT_VERIFIED
            cand["verification_reason"] = (
                "CONFIRMED status recorded without browser_evidence")


def annotate(results, dedupe=True):
    """Attach tier/detection_method/confidence_reason and the best per-result
    grade. Keeps the highest-ranked candidate of each duplicate group so a
    vulnerable parameter yields one proof per sink, not fifty near-identical ones."""
    for r in results:
        cands = r.get("candidates") or []
        if dedupe and cands:
            best_by_key = {}
            for cand in cands:
                tier, method, reason = grade(r, cand)
                cand["tier"], cand["detection_method"], cand["confidence_reason"] = (
                    tier, method, reason)
                _stamp_verification(cand)
                key = _dedupe_key(r, cand)
                cur = best_by_key.get(key)
                if cur is None or TIER_RANK[tier] > TIER_RANK[cur["tier"]]:
                    best_by_key[key] = cand
            keep = {id(c) for c in best_by_key.values()}
            r["candidates"] = [c for c in cands if id(c) in keep]
        else:
            for cand in cands:
                tier, method, reason = grade(r, cand)
                cand["tier"], cand["detection_method"], cand["confidence_reason"] = (
                    tier, method, reason)
                _stamp_verification(cand)

        best, best_rank = None, -1
        for cand in r.get("candidates") or []:
            rank = TIER_RANK.get(cand.get("tier", "I"), 0)
            if rank > best_rank:
                best_rank, best = rank, cand
        if best is not None:
            r["tier"], r["detection_method"] = best["tier"], best["detection_method"]
        elif r.get("blind_confirmed"):
            r["tier"], r["detection_method"] = "A", "oob"
        for d in r.get("dom_findings") or []:
            d.setdefault("tier", "I")
            d.setdefault("detection_method", "ast")
            d.setdefault("confidence_reason", "static source-to-sink dataflow")
    return results


def only_poc(results):
    """Keep only verified/actionable execution evidence (tier V/A)."""
    dropped = 0
    for r in results:
        kept = [c for c in (r.get("candidates") or []) if c.get("tier") in ("V", "A")]
        dropped += len(r.get("candidates") or []) - len(kept)
        r["candidates"] = kept
    return dropped


def counts(results):
    out = {"V": 0, "A": 0, "R": 0, "I": 0}
    for r in results:
        for c in r.get("candidates") or []:
            out[c.get("tier", "I")] = out.get(c.get("tier", "I"), 0) + 1
        for _ in r.get("dom_findings") or []:
            out["I"] += 1
    return out


def assert_consistent(results):
    """Raise if any finding claims more proof than it carries."""
    bad = []
    for r in results or []:
        for c in r.get("candidates") or []:
            if (str(c.get("status") or "").upper() == "CONFIRMED"
                    and not c.get("browser_evidence")):
                bad.append((r.get("location"), c.get("name")))
            if c.get("verification") == FINDING_CONFIRMED and not c.get("browser_evidence"):
                bad.append((r.get("location"), c.get("name")))
    if bad:
        raise AssertionError("inconsistent findings: %r" % (bad[:10],))
    return True
