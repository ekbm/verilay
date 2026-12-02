"""Small report-page fixes, kept out of app.py (the no-bloat rule). 2 Dec 2026.

1. Browser-saved copies get their grade from the server. A copy saved from the page ("Share link", "Export",
   "IT review") used to keep whatever grade the browser sent, so a copy with no areas and no findings was shown
   as B while the real scans of the same code were D. Now the grade is worked out again from the areas in the
   copy, by the same rules as a scan; a copy with no checked areas has no grade ("did not finish").
2. "Where the critical problems are": when the header counts more critical problems than the area cards show
   (the extra ones come from the fixed checks, such as "Who can do what"), one line says where they are.
3. A critical package problem always gets its own fix in the fix list.
4. After paying for the Fix pack, or cancelling on Stripe, the report says so.
"""
import html as _html
import re
from datetime import datetime

AREAS = ["Auth", "Config", "Database", "API", "Frontend", "Libraries"]
AUTHZ_GRADE_CAP = 5        # same cap as verilay_authz_check.GRADE_CAP: the grade counts at most 5 access problems
_e = _html.escape


def _n(v):
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def _plural(n, one, many=None):
    return one if n == 1 else (many or one + "s")


# ---------------------------------------------------------------- 1. browser-saved copies

def is_browser_copy(row):
    """An admin row (or report data) that the browser saved, not a scan the server ran."""
    v = (row or {}).get("copy", (row or {}).get("_client_saved"))
    return str(v).lower() == "true"


def _layer_counts(layers):
    c = w = p = 0
    for layer in layers:
        for f in ((layer.get("expert") or {}).get("findings") or []):
            if not isinstance(f, dict) or f.get("repeat_of"):
                continue
            sev = (f.get("severity") or "").lower()
            if sev == "critical":
                c += 1
            elif sev == "warning":
                w += 1
            elif sev == "passing":
                p += 1
    return c, w, p


def _floors(data):
    sec, osv = data.get("secret_scan") or {}, data.get("osv_scan") or {}
    az, cr = data.get("authz_scan") or {}, data.get("crypto_scan") or {}
    crypto_w = _n(cr.get("warnings")) or len(cr.get("findings") or [])
    return (max(_n(sec.get("critical")), _n(osv.get("critical")), min(_n(az.get("critical")), AUTHZ_GRADE_CAP)),
            max(_n(sec.get("warnings")), _n(osv.get("warnings")), crypto_w))


def regrade_saved_copy(data, mark_repeated, from_counts, with_unchecked, with_coverage):
    """Work the grade out again on the server, from what the copy actually contains (same rules as a scan)."""
    if not isinstance(data, dict) or data.get("input_method") == "url" or data.get("preview_only"):
        return data                                      # live-address previews are never graded
    layers = [l for l in (data.get("layers") or []) if isinstance(l, dict)] if isinstance(data.get("layers"), list) else []
    not_checked = [x for x in (data.get("layers_not_checked") or []) if isinstance(x, str)]
    checked = [l for l in layers if l.get("status") != "not_checked" and l.get("name") not in not_checked]
    if not checked or data.get("analysis_incomplete"):
        data["health"] = {"critical": 0, "warnings": 0, "passing": 0, "score": ""}
        if not data.get("analysis_incomplete"):
            data["analysis_incomplete"] = [l.get("name") for l in layers if l.get("name")] or list(AREAS)
        data["top_fixes"] = []
        return data
    mark_repeated(layers)
    c, w, p = _layer_counts(layers)
    fc, fw = _floors(data)
    c, w = max(c, fc), max(w, fw)
    score = with_coverage(with_unchecked(from_counts(c, w), not_checked), data.get("files_read"), data.get("files_total"))
    health = {"critical": c, "warnings": w, "passing": p, "score": score}
    if (data.get("health") or {}).get("limited_coverage"):
        health["limited_coverage"] = True
    data["health"] = health
    return data


# ---------------------------------------------------------------- 2. where the critical problems are

def critical_sources(data):
    """(lines, total) when the grade counts more critical problems than the area cards show; ([], 0) otherwise."""
    data = data or {}
    if data.get("analysis_incomplete") or data.get("input_method") == "url":
        return [], 0
    layers = [l for l in (data.get("layers") or []) if isinstance(l, dict)]
    in_areas = _layer_counts(layers)[0]
    total = _n((data.get("health") or {}).get("critical"))
    if total <= in_areas:
        return [], 0
    lines = []
    az = _n((data.get("authz_scan") or {}).get("critical"))
    if az:
        lines.append(f"{az} serious {_plural(az, 'access problem')} in your database: see &ldquo;Who can do what&rdquo; below"
                     + (f" (the grade counts at most {AUTHZ_GRADE_CAP})" if az > AUTHZ_GRADE_CAP else ""))
    sec = _n((data.get("secret_scan") or {}).get("critical"))
    if sec:
        lines.append(f"{sec} exposed {_plural(sec, 'key or password', 'keys or passwords')}")
    osv = _n((data.get("osv_scan") or {}).get("critical"))
    if osv:
        lines.append(f"{osv} {_plural(osv, 'package')} with a serious known security problem")
    if in_areas:
        lines.append(f"{in_areas} in the areas below")
    return lines, total


def critical_sources_html(data):
    lines, total = critical_sources(data)
    if not lines:
        return ""
    az = _n(((data or {}).get("authz_scan") or {}).get("critical"))
    more = (" The free report shows one example of the access problems; the "
            '<a href="/deep-scan" style="color:#534AB7">deep scan</a> lists every one.') if az > 1 and not (data or {}).get("is_deep_scan") else ""
    return ('<div class="card" id="critical-sources" style="font-size:13px;line-height:1.55;background:#FCEBEB;border-color:#F7C1C1;color:#501313">'
            f'<strong>Where the {total} critical {_plural(total, "problem")} come from:</strong><ul style="margin:.3rem 0 .3rem;padding-left:1.1rem">'
            + "".join(f"<li>{l}</li>" for l in lines) + "</ul>"
            "Each check finds problems its own way, and some overlap, so the grade uses the largest count instead of adding them up."
            + more + "</div>")


# ---------------------------------------------------------------- 3. a fix for a critical package problem

_PACKAGE_WORDS = re.compile(r"package|dependenc|librar|outdated|npm|upgrade", re.I)


def package_fix(n):
    prompt = (
        "Please review my app's packages (libraries) without changing anything yet.\n\n"
        f"A security check found {n} {_plural(n, 'package')} with known security problems, at least one of them serious. "
        "1) List every package in my app that has a known security problem: its name, the version I use, the version that "
        "fixes it, and in plain English what the problem could let someone do. Include packages my packages depend on. "
        "2) For each one, tell me whether updating it could break anything, especially a big jump in version number. "
        "3) Suggest the order to update them, one at a time, starting with the most serious.\n\n"
        "Wait for my OK. Then update ONE package, show me how you checked the app still works (sign-in, the main pages, "
        "and anything that uses that package), and stop before the next one.")
    return {
        "title": f"Update the {n} {_plural(n, 'package')} with known security problems",
        "severity": "critical",
        "priority": 99,
        "why_it_matters": "Outdated packages with known security problems are one of the most common ways apps get broken "
                          "into, and the fixes are usually already published: updating the package fixes every problem listed for it.",
        "how_to_fix": "1) Ask your AI builder to list the packages with known problems and the version that fixes each. "
                      "2) Update them one at a time, most serious first. 3) After each update, check sign-in and the main pages still work. "
                      "4) Re-scan to confirm.",
        "estimated_effort": "30 minutes to 2 hours",
        "general_prompt": prompt, "lovable_prompt": prompt, "replit_prompt": prompt, "fix_prompt": prompt,
        "added_by": "package_fix",
    }


def add_missing_package_fix(result, report):
    """When the package check found a serious problem and the fix list has nothing about packages, add one fix for
    it, after the other critical fixes. Never changes the grade."""
    fixes = (result or {}).get("top_fixes")
    osv = ((report or {}).get("osv_scan") or {})
    n = _n(osv.get("vulnerabilities_found"))
    if not isinstance(fixes, list) or not n or not _n(osv.get("critical")):
        return result
    for f in fixes:
        if isinstance(f, dict) and _PACKAGE_WORDS.search(f"{f.get('title', '')} {f.get('how_to_fix', '')}"):
            return result
    at = sum(1 for f in fixes if isinstance(f, dict) and (f.get("severity") or "").lower() == "critical")
    fixes.insert(at, package_fix(n))
    for i, f in enumerate(fixes, 1):
        if isinstance(f, dict) and isinstance(f.get("priority"), int):
            f["priority"] = i
    return result


# ---------------------------------------------------------------- 5. the deep scan, in the user's own numbers (item 89)

def _sample_deep_id():
    import os
    v = os.getenv("VERILAY_SAMPLE_REPORT_ID", "").strip().lower()
    return v if re.fullmatch(r"[0-9a-f]{12}", v) else ""


def deep_offer(data, advice):
    """What a deep scan would add for THIS app, or None. Only for big apps: the same rule as the "To see more" line
    (size_advice kind "deep": more than 50 files and more than the free scan read). Never on a deep scan, a live
    address, or a scan that didn't finish."""
    d = data or {}
    if not advice or advice.get("kind") != "deep" or d.get("is_deep_scan") or d.get("analysis_incomplete"):
        return None
    read, total, code = _n(d.get("files_read")), _n(d.get("files_total")), _n(d.get("code_files_total"))
    size = code if 0 < code <= total else total
    if not read or size <= read:
        return None
    return {"read": read, "size": size, "code": bool(code and code <= total), "pct": max(1, round(100 * read / size)),
            "access": _n((d.get("authz_scan") or {}).get("critical")), "zip": d.get("input_method") == "zip",
            "whole": size <= 150}


def deep_offer_html(data, advice, deep_price="A$19", bigger_price="A$4.99", on_sale=True):
    o = deep_offer(data, advice) if on_sale else None
    if not o:
        return ""
    files = "code files" if o["code"] else "files"
    hidden = (f' It found <strong>{o["access"]} serious access problems</strong> but can show you only one.' if o["access"] > 1 else "")
    reads = "reads your whole app" if o["whole"] else "reads the 150 most important files"
    gets = (f"lists <strong>all {o['access']} access problems</strong> and every other problem it finds, each with a ready-to-paste fix"
            if o["access"] > 1 else "gives a ready-to-paste fix for every problem it finds")
    sample = _sample_deep_id()
    sample_a = (f' &nbsp;<a href="/report/{sample}" target="_blank" rel="noopener" style="color:#3C3489;font-weight:600">'
                "See a real deep scan report</a>") if sample else ""
    if o["zip"]:
        action = ('<div style="margin-top:.5rem">The deep scan needs your code in a <strong>public GitHub repository</strong> for now. '
                  f'If you can put a copy there, <a href="/deep-scan" style="color:#3C3489;font-weight:600">run the deep scan &rarr;</a> '
                  f'Or the bigger scan below works with this ZIP: up to 50 files, {_e(bigger_price)}. '
                  'Want the deep scan for a ZIP or private code? <a href="/private-repos" style="color:#3C3489">Tell us</a>.'
                  + sample_a + "</div>")
    else:
        action = ('<div style="margin-top:.6rem"><a href="/deep-scan" style="display:inline-block;background:#534AB7;color:#fff;'
                  'border-radius:10px;padding:9px 16px;font-weight:600;text-decoration:none">Run the deep scan, '
                  f'{_e(deep_price)} &rarr;</a>' + sample_a + "</div>")
    return ('<div class="card" id="deep-offer" style="border:1.5px solid #534AB7;background:#EEEDFE;color:#26215C;font-size:14px;line-height:1.55">'
            f'<div style="font-size:15.5px;font-weight:700;color:#3C3489">This scan read {o["read"]} of your {o["size"]} {files} '
            f'({o["pct"]}%).</div><div>{hidden.strip()} The deep scan {reads} and {gets}, plus every risky package by name with '
            f'the version that fixes it. {_e(deep_price)}, one-off.</div>' + action + "</div>")


def extra_js(folder):
    """Scripts served together with app.js (/static/app.js), kept in their own files so app.js doesn't grow."""
    import os
    out = ""
    for name in ("app_report_notes.js",):
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                out += "\n" + fh.read()
        except OSError:
            pass
    return out


# ---------------------------------------------------------------- 4. after Stripe

def _date(iso):
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        return f"{d.day} {d.strftime('%B %Y')}"
    except (TypeError, ValueError):
        return ""


def payment_banner_html(args, data):
    """After the Stripe page: ?unlocked=1 (paid) or ?unlock=cancelled."""
    args, data = args or {}, data or {}
    if args.get("unlocked") == "1":
        until = _date(data.get("prompts_unlocked_until"))
        body = ("<strong>Payment received. Thank you!</strong> Every fix prompt for this app is unlocked"
                + (f" until {_e(until)}" if until else " for 7 days")
                + ", with unlimited Ask Verilay questions. Stripe emails your receipt."
                if until else
                "<strong>Payment received. Thank you!</strong> Your fix prompts are being unlocked: refresh this page in a few "
                "seconds. Stripe emails your receipt.")
        return ('<div class="card" id="payment-banner" style="background:#E1F5EE;border-color:#9FE1CB;color:#085041;font-size:14px">'
                f"&#10003; {body}</div>")
    if args.get("unlock") == "cancelled":
        return ('<div class="card" id="payment-banner" style="background:#F1EFE8;border-color:#e5e3dc;color:#444441;font-size:14px">'
                "<strong>No payment was taken.</strong> You can get the Fix pack any time from this report.</div>")
    return ""
