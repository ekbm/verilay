"""Verilay in your AI builder (MCP), v0: the Verilay side (11 Dec 2026, Moses: "yes lets build it").

An AI builder (Lovable, Bolt, Replit, v0, Base44, Cursor, Claude Code...) can call an outside "MCP server" while it builds.
Verilay's MCP server is a SEPARATE small service. It has no database and no AI
of its own: it asks this app to run the normal free scan, then hands the findings to the builder's AI. This file is the
part that lives in Verilay:

- Access on request (Moses, 11 Dec): /mcp explains how it works and the terms; /mcp/request takes a request; the admin
  approves it on /admin/mcp, which shows a personal link ONCE (only a hash of its secret is stored). Moses sends it.
- Limits per link: a few free scans a month (VERILAY_MCP_MONTHLY_SCANS, default 5). The usual daily budget still applies.
- claim(request): called at the start of /analyse-stream. A scan that comes from the MCP service (right service key AND
  an active personal link) is counted on that link instead of on the service's own address. Anything else: None, and
  the scan is handled exactly as before.
- POST /api/mcp/link: lets the MCP service check a link (and how many scans are left) WITHOUT using a scan.
- The request form asks which optional extras people would want; the admin page counts them.

The info page and request form open to anyone with the link (not indexed); VERILAY_MCP_ON=1 lists them publicly. Links (which only exist once the admin
approves a request) work whenever VERILAY_MCP_KEY (24+ random characters, the same value in both services) is set, so the
admin can test before the pages go public. Nothing here changes how a scan reads code or grades it.
"""
import datetime as _dt
import hashlib
import hmac
import html as _html
import os
import re
import secrets
import threading
import urllib.parse

from flask import Blueprint, Response, jsonify, redirect, request

bp = Blueprint("mcp", __name__)
_deps = {"sb": None, "is_admin": lambda: False, "page": None, "alert": None}
TABLE = "mcp_links"
_e = _html.escape
_lock = threading.Lock()
_mem = {"rows": [], "next": 1}      # used when Supabase isn't set up (tests, local runs)

BUILDERS = [("lovable", "Lovable"), ("bolt", "Bolt"), ("replit", "Replit"), ("v0", "v0"), ("base44", "Base44"),
            ("cursor", "Cursor"), ("claude_code", "Claude Code"), ("other", "Something else")]
ADDONS = [("build_pass", "Build pass: one app, 30 days, more scans"), ("top_up", "Top-ups when I run low"),
          ("bigger_scan", "Bigger scan (up to 50 files)"), ("deep_scan", "Deep scan (every file)"),
          ("extra_app", "More than one app"), ("launch_check", "Launch check + Checked by Verilay stamp")]
_ADDON_KEYS = {k for k, _ in ADDONS}
_BUILDER_KEYS = {k for k, _ in BUILDERS}
_EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[^@\s<>\"']{1,190}\.[A-Za-z]{2,}$")


def init(app, sb=None, is_admin=None, page=None, alert=None):
    _deps["sb"] = sb
    if is_admin:
        _deps["is_admin"] = is_admin
    _deps["page"] = page
    _deps["alert"] = alert
    app.register_blueprint(bp)
    return bp


# ── settings ───────────────────────────────────────────────────────────────────────────────────────────────────────────
def enabled():
    return os.getenv("VERILAY_MCP_ON", "") == "1"


def _service_key():
    k = os.getenv("VERILAY_MCP_KEY", "")
    return k if len(k) >= 24 else ""


def monthly_scans():
    try:
        return max(0, min(100, int(os.getenv("VERILAY_MCP_MONTHLY_SCANS", "5"))))
    except Exception:
        return 5


def server_url():
    # Default = the live Railway address (11 Dec: mcp.verilay.dev isn't set up yet, and links came out with it). When the
    # nicer address is ready, set VERILAY_MCP_URL=https://mcp.verilay.dev on the verilay service.
    return (os.getenv("VERILAY_MCP_URL", "") or "https://verilay-mcp-production.up.railway.app").rstrip("/")


def _now():
    return _dt.datetime.now(_dt.timezone.utc)


def _month(now=None):
    return (now or _now()).strftime("%Y-%m")


def _hash(token):
    return hashlib.sha256(("verilay-mcp:" + str(token or "")).encode("utf-8")).hexdigest()


# ── storage (Supabase table mcp_links, supabase_mcp.sql; memory in tests) ─────────────────────────────────────────────
def _sb():
    return _deps["sb"]


def _rows(status=None):
    sb = _sb()
    if sb is None:
        rows = [dict(r) for r in _mem["rows"]]
        return [r for r in rows if status is None or r.get("status") == status]
    q = sb.table(TABLE).select("*")
    if status:
        q = q.eq("status", status)
    return q.order("created_at", desc=True).limit(500).execute().data or []


def _get(field, value):
    sb = _sb()
    if sb is None:
        for r in _mem["rows"]:
            if r.get(field) == value:
                return dict(r)
        return None
    res = sb.table(TABLE).select("*").eq(field, value).limit(1).execute()
    return (res.data or [None])[0]


def _insert(row):
    sb = _sb()
    row = dict(row, created_at=_now().isoformat())
    if sb is None:
        with _lock:
            row["id"] = _mem["next"]
            _mem["next"] += 1
            _mem["rows"].append(row)
        return row
    res = sb.table(TABLE).insert(row).execute()
    return (res.data or [row])[0]


def _update(row_id, fields):
    sb = _sb()
    if sb is None:
        with _lock:
            for r in _mem["rows"]:
                if str(r["id"]) == str(row_id):
                    r.update(fields)
        return
    sb.table(TABLE).update(fields).eq("id", row_id).execute()


# ── links ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
def new_request(email, builder, interests, agreed):
    """Store a request. Returns (row, error_message)."""
    email = str(email or "").strip().lower()[:254]
    if not _EMAIL.match(email):
        return None, "Enter a valid email address."
    if not agreed:
        return None, "Please tick that you've read how it works and agree to the terms."
    builder = builder if builder in _BUILDER_KEYS else "other"
    picked = [k for k in (interests or []) if k in _ADDON_KEYS]
    for r in _rows():
        if r.get("email") == email and r.get("status") in ("requested", "active"):
            return r, ""                     # asked before: nothing new to store, same friendly answer
    row = _insert({"email": email, "builder": builder, "interests": ",".join(picked), "status": "requested",
                   "monthly_limit": monthly_scans(), "month": _month(), "used": 0,
                   "agreed_terms_at": _now().isoformat()})
    alert = _deps.get("alert")
    if alert:
        try:
            alert("Verilay MCP: new access request", [f"Builder: {dict(BUILDERS).get(builder, builder)}",
                  "Interested in: " + (", ".join(picked) or "nothing paid yet"),
                  "Approve or decline at https://verilay.dev/admin/mcp"])
        except Exception:
            pass
    return row, ""


def invite(email, builder):
    """Admin only (11 Dec, for testers met in person): make an approved link at once. Returns (link, error)."""
    email = str(email or "").strip().lower()[:254]
    if not _EMAIL.match(email):
        return "", "Enter a valid email address."
    builder = builder if builder in _BUILDER_KEYS else "other"
    row = next((r for r in _rows() if r.get("email") == email and r.get("status") in ("requested", "active", "off")), None)
    if not row:
        row = _insert({"email": email, "builder": builder, "interests": "", "status": "requested",
                       "monthly_limit": monthly_scans(), "month": _month(), "used": 0, "agreed_terms_at": None})
    return approve(row["id"]), ""


def approve(row_id):
    """Make (or remake) the personal link. Returns the full link ONCE; only its hash is kept."""
    token = secrets.token_urlsafe(24)
    _update(row_id, {"status": "active", "token_hash": _hash(token), "approved_at": _now().isoformat(),
                     "monthly_limit": monthly_scans(), "month": _month(), "used": 0})
    return f"{server_url()}/mcp?key={token}"


def switch_off(row_id):
    _update(row_id, {"status": "off", "token_hash": None})


def _active_link(token):
    if not token or len(str(token)) < 20 or len(str(token)) > 200:
        return None
    row = _get("token_hash", _hash(token))
    return row if row and row.get("status") == "active" else None


def _usage(row, now=None):
    """(used, limit) for this month; a new month starts again from 0."""
    limit = int(row.get("monthly_limit") or monthly_scans())
    used = int(row.get("used") or 0) if row.get("month") == _month(now) else 0
    return used, limit


def _from_service(req):
    key = _service_key()
    given = req.headers.get("X-Verilay-MCP-Key", "")
    return bool(key) and isinstance(given, str) and hmac.compare_digest(key, given)


def claim(req, now=None):
    """Called by /analyse-stream. None = not an MCP scan (handled exactly as before). Otherwise a dict with "ip" (the
    key the usual limits are counted on) and, when the scan must not run, "error" (a plain message)."""
    if not req.headers.get("X-Verilay-MCP-Link") or not _from_service(req):     # links work before the pages go public (admin testing)
        return None
    try:
        row = _active_link(req.headers.get("X-Verilay-MCP-Link"))
    except Exception as e:
        print(f"[mcp] link lookup failed: {type(e).__name__}", flush=True)
        return {"ip": "mcp-service", "error": "Verilay couldn't check your access link just now. Try again in a minute."}
    if not row:
        return {"ip": "mcp-service", "error": "This Verilay link isn't active. Ask for access at https://verilay.dev/mcp"}
    used, limit = _usage(row, now)
    ip = f"mcp-link-{row['id']}"
    if used >= limit:
        return {"ip": ip, "id": row["id"], "error": (f"You've used this month's {limit} free Verilay checks. They start "
                "again on the 1st. You can still scan on https://verilay.dev, and paid options are coming.")}
    try:
        _update(row["id"], {"used": used + 1, "month": _month(now), "last_used_at": _now().isoformat()})
    except Exception as e:
        print(f"[mcp] usage update failed: {type(e).__name__}", flush=True)     # never block a scan on the counter
    return {"ip": ip, "id": row["id"], "left": max(0, limit - used - 1)}


@bp.route("/api/mcp/link", methods=["POST"])
def api_link():
    """For the MCP service only: is this link active, and how many checks are left? Uses no scan."""
    if not _from_service(request):            # works while the pages are hidden, so the admin can test first
        return jsonify({"error": "not found"}), 404
    row = _active_link(request.headers.get("X-Verilay-MCP-Link"))
    if not row:
        return jsonify({"ok": False, "message": "This Verilay link isn't active. Ask for access at https://verilay.dev/mcp"})
    used, limit = _usage(row)
    return jsonify({"ok": True, "used": used, "limit": limit, "left": max(0, limit - used)})


# ── pages ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
TITLE = "Verilay MCP: Security Checks in Your AI Builder"
DESCRIPTION = ("Connect Verilay to Lovable, Bolt, Replit, v0, Base44 or Cursor through MCP, so your AI builder checks "
               "your app's security while it builds, in plain English.")

COMPARISON = [
    ("Starting a check", "You paste your app's link on verilay.dev",
     "You say \"check my app with Verilay\", or your AI checks before it says it's finished"),
    ("Getting the results to your AI", "You copy the report or fix prompts into your builder",
     "Your AI reads Verilay's answer directly"),
    ("Fixing and checking again", "You go back and forth between the two",
     "Your AI explains each problem, fixes it with your OK, and checks again"),
    ("Who decides", "You", "Still you: you ask, you agree to each fix, and you approve anything paid"),
]

TERMS = [
    "Verilay only reads your code and reports what it finds. It never changes your code: your AI builder makes any "
    "changes, with your agreement.",
    "Each check reads the version of your app saved on GitHub. Every answer says which version was checked, so save your "
    "latest changes to GitHub first.",
    "Your code is read to run the check and is not kept. Parts of it are sent to Claude, an AI service made by "
    "Anthropic, whose business terms say that content is not used to train its models. Reports are kept as described "
    "on the privacy page.",
    "Your personal link is like a password: don't share it or put it in public code. If it leaks, ask for a new one.",
    "The free pass has a monthly limit and may change or stop while it's an early version. Nothing is ever charged "
    "through it; paid options, if they come, will always ask you first.",
    "Verilay is an automated check, not a penetration test or a professional security audit, and a clean result doesn't "
    "promise your app is safe. Verilay's general terms and AI disclaimer apply.",
]


def _head(title, desc, robots):
    return (f'\n<meta name="description" content="{_e(desc)}">'
            f'\n<link rel="canonical" href="https://verilay.dev/mcp">')


def _render(title, body, robots="index,follow", desc=DESCRIPTION):
    page = _deps["page"]
    if page:
        try:
            return page(_e(title), body, robots=robots, head=_head(title, desc, robots))   # one robots tag (11 Dec)
        except TypeError:
            return page(_e(title), body)
    return f"<!doctype html><title>{_e(title)}</title>{body}"


def _visible():
    """The info page and request form open to anyone with the link (14 Dec, Moses: mcp.verilay.dev looked offline and
    nobody could ask). Every request is still approved by hand. VERILAY_MCP_ON=1 later only LISTS it (Google, sitemap)."""
    return True


_PAGE_CSS = """<style>
.mp .badge{display:inline-block;font-size:12px;font-weight:700;padding:4px 12px;border-radius:999px;background:#EEEDFE;color:#3C3489;margin-bottom:.8rem}
.mp-hero{background:#EEEDFE;border-radius:18px;padding:2.2rem 1.5rem;text-align:center;margin-bottom:2rem}
.mp-hero h1{font-size:clamp(26px,4vw,38px);line-height:1.15;margin:0 auto .8rem;max-width:760px}
.mp-hero .badge{background:#fff}
.mp-lead{font-size:16px;color:#3c3b38;max-width:640px;margin:0 auto 1.2rem;line-height:1.6}
.mp-ctas{display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
.mp-quiet{display:inline-block;font-size:14px;font-weight:600;padding:11px 22px;border-radius:20px;border:1px solid #d8d6d0;background:#fff;color:#1a1917;text-decoration:none}
.mp h2{font-size:21px;font-weight:700;margin:2.2rem 0 1rem}
.mp-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.mp-card{background:#fff;border:0.5px solid #e8e6e0;border-radius:12px;padding:1.1rem 1.15rem}
.mp-card h3{font-size:15px;font-weight:700;margin:0 0 .35rem}.mp-card p{font-size:14px;margin:0}
.mp-num{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:50%;background:#534AB7;color:#fff;font-weight:700;font-size:13px;margin-bottom:.6rem}
.mp-vs{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.mp-vs .mp-card.new{border:2px solid #534AB7}
.mp-vs dl{margin:0}.mp-vs dt{font-size:12px;font-weight:700;color:#6b6966;text-transform:uppercase;letter-spacing:.04em;margin-top:.8rem}
.mp-vs dd{margin:.15rem 0 0;font-size:14px;color:#1a1917;line-height:1.5}
.mp-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:.6rem}.mp-chip{font-size:12px;background:#f8f8f7;border:0.5px solid #e8e6e0;border-radius:999px;padding:4px 10px}
.mp-ticks{list-style:none;padding:0;margin:0}.mp-ticks li{padding:.35rem 0 .35rem 1.6rem;position:relative;font-size:14px}
.mp-ticks li:before{content:"\\2713";position:absolute;left:0;color:#0F6E56;font-weight:700}
.mp-notes li:before{content:"!";color:#854F0B}
.mp-end{background:#1a1917;color:#fff;border-radius:16px;padding:1.8rem 1.5rem;text-align:center;margin-top:2.2rem}
.mp-end h2{color:#fff;margin:0 0 .5rem}.mp-end p{color:#d3d1c7;margin:0 auto 1rem;max-width:560px}
</style>"""


def how_it_works_html():
    """The MCP page (14 Dec, Moses: 'formatting is not right'): wide layout, beta badge, step cards, side-by-side
    comparison, free pass, honest limits, terms, and a clear Ask for access."""
    builders = "".join('<span class="mp-chip">' + _e(lbl) + '</span>' for k, lbl in BUILDERS if k != "other")
    steps = [("Ask your AI", 'In your builder, say: "Check my app with Verilay."'),
             ("Verilay checks", "It reads your app's code and explains what it finds in plain English, most serious first."),
             ("Your AI explains and fixes", "One problem at a time, and only with your OK. Nothing changes without you."),
             ("Check again", "Verilay confirms the fix worked, so you can see your app getting safer as you build.")]
    step_html = "".join('<div class="mp-card"><span class="mp-num">' + str(i) + '</span><h3>' + _e(t) + '</h3><p>' + _e(d)
                        + '</p></div>' for i, (t, d) in enumerate(steps, 1))
    today = "".join('<dt>' + _e(a) + '</dt><dd>' + _e(b) + '</dd>' for a, b, c in COMPARISON)
    mcp = "".join('<dt>' + _e(a) + '</dt><dd>' + _e(c) + '</dd>' for a, b, c in COMPARISON)
    terms = "".join("<li>" + _e(t) + "</li>" for t in TERMS)
    return (_PAGE_CSS + '<div class="page-wide mp">'
            '<div class="mp-hero"><span class="badge">Beta &middot; free &middot; access on request</span>'
            '<h1>' + _e(TITLE) + '</h1>'
            '<p class="mp-lead">Many AI builders can now call outside tools while they build, through MCP (Model Context '
            'Protocol). Connect Verilay, and your builder\'s AI can check your app\'s security as it goes, explain what it '
            'finds, and fix it with your OK.</p>'
            '<div class="mp-ctas"><a class="btn" href="/mcp/request">Ask for access</a>'
            '<a class="mp-quiet" href="#terms">Read the terms</a></div></div>'
            '<h2>How it works</h2><div class="mp-grid">' + step_html + '</div>'
            '<h2>Today vs with Verilay in your builder</h2><div class="mp-vs">'
            '<div class="mp-card"><h3>Today (verilay.dev)</h3><dl>' + today + '</dl></div>'
            '<div class="mp-card new"><h3>With Verilay MCP</h3><dl>' + mcp + '</dl></div></div>'
            '<h2>Connect in about 2 minutes</h2><div class="mp-grid">'
            '<div class="mp-card"><span class="mp-num">1</span><h3>Ask for access</h3><p>You\'ll get your own private link '
            'by email.</p></div>'
            '<div class="mp-card"><span class="mp-num">2</span><h3>Add it to your builder</h3><p>Add a custom MCP server '
            'and paste the link.</p><div class="mp-chips">' + builders + '</div></div>'
            '<div class="mp-card"><span class="mp-num">3</span><h3>Save to GitHub</h3><p>Connect your app to GitHub and save '
            'your latest changes there.</p></div>'
            '<div class="mp-card"><span class="mp-num">4</span><h3>Ask your AI</h3><p><em>"Check my app with Verilay."</em>'
            '</p></div></div>'
            '<div class="mp-vs" style="margin-top:2.2rem"><div class="mp-card"><h3>The free pass (beta)</h3><ul class="mp-ticks">'
            '<li>' + str(monthly_scans()) + ' free checks a month, the same check as the free scan on verilay.dev</li>'
            '<li>Plain-English findings, most serious first, with a link to the full report</li>'
            '<li>Every answer says which version of your app it checked</li></ul>'
            '<p class="note" style="margin-top:.6rem">Paid options (a build pass with more checks, top-ups, bigger and deep '
            'scans) aren\'t available yet. Tell us which you\'d want when you ask for access.</p></div>'
            '<div class="mp-card"><h3>Good to know</h3><ul class="mp-ticks mp-notes">'
            '<li>Public GitHub repos only, for now</li>'
            '<li>The free check reads up to 25 files, and says how much it read</li>'
            '<li>It reads your code; it never attacks your app or changes your code</li>'
            '<li>An extra, independent check alongside your builder\'s own tools</li></ul></div></div>'
            '<h2 id="terms">Terms for Verilay MCP</h2><div class="mp-card"><ul style="margin:0">' + terms + '</ul>'
            '<p class="note" style="margin:.6rem 0 0">Also see the <a href="/terms">terms</a>, the <a href="/privacy">privacy '
            'page</a> and the <a href="/ai-disclaimer">AI disclaimer</a>.</p></div>'
            '<div class="mp-end"><h2>Try it on your app</h2><p>Free during the beta. I read every request and email your '
            'personal link.</p><a class="btn" href="/mcp/request">Ask for access</a></div></div>')


@bp.route("/mcp")
def mcp_page():
    if not _visible():
        return "Not found", 404
    return _render(TITLE, how_it_works_html(), robots="index,follow" if enabled() else "noindex")


def terms_html():
    terms = "".join(f"<li>{_e(t)}</li>" for t in TERMS)
    return f"""<div class="eyebrow">Verilay MCP</div><h1>Terms for Verilay MCP</h1>
<p>These apply when you connect Verilay to your AI builder (Claude, Lovable, Bolt, Replit, v0, Cursor and others) with
your personal link.</p><ul>{terms}</ul>
<p class="note">Verilay's <a href="/terms">terms</a>, <a href="/privacy">privacy page</a> and
<a href="/ai-disclaimer">AI disclaimer</a> also apply. Questions: <a href="mailto:moses@verilay.dev">moses@verilay.dev</a></p>"""


@bp.route("/mcp/terms")
def mcp_terms():
    """Always visible (11 Dec): testers are sent this link with their personal link, before the other pages go public."""
    return _render("Terms for Verilay MCP", terms_html(), robots="noindex")


def _form_html(msg="", email=""):
    b = "".join(f'<option value="{k}">{_e(lbl)}</option>' for k, lbl in BUILDERS)
    a = "".join(f'<label style="display:block;margin:.25rem 0"><input type="checkbox" name="interest" value="{k}"> '
                f'{_e(lbl)}</label>' for k, lbl in ADDONS)
    err = f'<p style="color:#a32d2d">{_e(msg)}</p>' if msg else ""
    terms = "".join(f"<li>{_e(t)}</li>" for t in TERMS)
    return f"""<div class="eyebrow">Early access</div><h1>Ask for Verilay MCP access</h1>
<p>See <a href="/mcp" target="_blank" rel="noopener">how Verilay MCP works</a> (opens in a new tab).</p>{err}
<form method="post" action="/mcp/request" class="card">
<label>Your email<br><input type="email" name="email" required maxlength="254" value="{_e(email)}" style="width:100%"></label>
<label style="display:block;margin-top:.75rem">Which builder do you use?<br><select name="builder">{b}</select></label>
<fieldset style="margin-top:.75rem;border:none;padding:0"><legend>Paid options you'd be interested in later (optional)</legend>{a}</fieldset>
<div style="margin-top:.75rem;border:0.5px solid #e8e6e0;border-radius:10px;padding:.6rem .9rem;background:#fafaf8">
<strong style="font-size:14px">Terms for Verilay MCP</strong>
<ul style="font-size:13px;margin:.4rem 0 0;padding-left:1.1rem">{terms}</ul>
<p class="note" style="margin:.4rem 0 0">Verilay's <a href="/terms" target="_blank" rel="noopener">terms</a>,
<a href="/privacy" target="_blank" rel="noopener">privacy page</a> and
<a href="/ai-disclaimer" target="_blank" rel="noopener">AI disclaimer</a> also apply.</p></div>
<label style="display:block;margin-top:.75rem"><input type="checkbox" name="agree" value="1" required> I agree to
the terms above</label>
<button class="btn" type="submit" style="margin-top:.75rem">Ask for access</button></form>"""


@bp.route("/mcp/request", methods=["GET", "POST"])
def mcp_request():
    if not _visible():
        return "Not found", 404
    if request.method == "GET":
        return _render("Ask for Verilay MCP access", _form_html(), robots="noindex")
    row, err = new_request(request.form.get("email"), request.form.get("builder"), request.form.getlist("interest"),
                           request.form.get("agree") == "1")
    if err:
        return _render("Ask for Verilay MCP access", _form_html(err, request.form.get("email", "")), robots="noindex"), 400
    return _render("Request received", "<h1>Thanks, request received</h1><p>Moses reads every request and will email your "
                   "personal link. Meanwhile you can <a href=\"/\">run a free scan</a> on verilay.dev.</p>", robots="noindex")


def _same_origin():
    src = request.headers.get("Origin") or request.headers.get("Referer") or ""
    try:
        return urllib.parse.urlsplit(src).netloc == request.host
    except Exception:
        return False


def invite_message(link):
    """What the admin sends a tester (11 Dec, Moses: the terms as a link too)."""
    return ("Hi! Here's your personal link to try Verilay inside your AI builder:\n\n"
            f"{link}\n\n"
            "Keep it private: it works like a password, so please don't share it or screenshot it.\n\n"
            "How to add it:\n"
            "- Claude: Settings > Connectors > Add custom connector, paste the link.\n"
            "- Lovable: Connectors > Add custom > MCP server, paste the link, authentication: none.\n"
            "- Others (Bolt, Replit, v0, Cursor): add a custom MCP server and paste the link.\n\n"
            "Then ask your AI: \"Check my app with Verilay: <your public GitHub link>\"\n\n"
            f"You get {monthly_scans()} free checks a month. By using the link you agree to the terms: "
            "https://verilay.dev/mcp/terms\n\n"
            "I'd love to hear how it goes. Thanks for trying it!\nMoses")


_ADMIN_CSS = """<style>
.ma-top{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;margin:.2rem 0 1rem}
.ma-pill{display:inline-block;font-size:12px;font-weight:600;padding:3px 10px;border-radius:999px}
.ma-off{background:#FAEEDA;color:#633806}.ma-on{background:#E1F5EE;color:#085041}.ma-req{background:#EEEDFE;color:#3C3489}.ma-gone{background:#f0efec;color:#6b6966}
.ma-addr{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:13px;color:#6b6966}
.ma-addr code{background:#fff;border:0.5px solid #e8e6e0;border-radius:8px;padding:4px 8px;color:#1a1917}
.ma-small{font-size:12px;font-weight:600;padding:6px 12px;border-radius:999px;border:1px solid #d8d6d0;background:#fff;color:#1a1917;cursor:pointer;font-family:inherit}
.ma-small.danger{color:#A32D2D;border-color:#F7C1C1}.ma-small.primary{background:#534AB7;border-color:#534AB7;color:#fff}
.ma-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:0 0 1rem}
.ma-stat{background:#fff;border:0.5px solid #e8e6e0;border-radius:10px;padding:.75rem .9rem}
.ma-stat b{display:block;font-size:22px;color:#1a1917}.ma-stat span{font-size:12px;color:#6b6966}
.ma-h{font-size:15px;font-weight:700;margin:1.4rem 0 .6rem}
.ma-row{background:#fff;border:0.5px solid #e8e6e0;border-radius:10px;padding:.8rem 1rem;margin-bottom:.6rem;display:flex;flex-wrap:wrap;align-items:center;gap:8px 14px}
.ma-who{flex:1 1 220px;min-width:0}.ma-who b{display:block;font-size:14px;overflow-wrap:anywhere}.ma-who span{font-size:12px;color:#6b6966}
.ma-use{flex:0 1 150px;font-size:12px;color:#6b6966}.ma-bar{height:6px;background:#f0efec;border-radius:3px;margin-top:4px;overflow:hidden}
.ma-bar i{display:block;height:6px;background:#534AB7;border-radius:3px}.ma-bar i.full{background:#E24B4A}
.ma-acts{display:flex;gap:6px;flex-wrap:wrap}.ma-acts form{margin:0}
.ma-chips{display:flex;flex-wrap:wrap;gap:6px}.ma-chip{font-size:12px;background:#fff;border:0.5px solid #e8e6e0;border-radius:999px;padding:4px 10px;color:#4a4846}
.ma-chip b{color:#534AB7;margin-left:4px}
</style>"""

_STATUS = {"active": ("Active", "ma-on"), "requested": ("Waiting", "ma-req"), "off": ("Switched off", "ma-gone")}


def _copy_js(target_id):
    return ("var t=document.getElementById('" + target_id + "');var v=t.value!==undefined?t.value:t.textContent;"
            "try{navigator.clipboard.writeText(v);}catch(e){if(t.select){t.select();document.execCommand('copy');}}"
            "this.textContent='Copied';")


def _admin_html(new_link=""):
    """The admin page (14 Dec, Moses: 'format this page properly and better UI'): status, totals, invite, people, interest."""
    rows = _rows()
    counts = {k: sum(1 for r in rows if k in (r.get("interests") or "").split(",")) for k, _ in ADDONS}
    active = [r for r in rows if r.get("status") == "active"]
    used_month = sum(_usage(r)[0] for r in active)
    waiting = sum(1 for r in rows if r.get("status") == "requested")
    off = sum(1 for r in rows if r.get("status") == "off")
    shown = ""
    if new_link:
        msg = invite_message(new_link)
        shown = ('<div class="card" style="border:2px solid #534AB7"><strong>Their personal link</strong> '
                 '<span class="note">(shown once: copy it now)</span><br><code id="mcp-link" style="word-break:break-all">'
                 + _e(new_link) + '</code><p style="margin:.8rem 0 .3rem"><strong>Message to send them</strong> '
                 '<span class="note">(link, steps and terms)</span></p><textarea id="mcp-msg" readonly rows="12" '
                 'style="width:100%;font-size:13px">' + _e(msg) + '</textarea><button class="btn" type="button" '
                 'style="width:100%;margin-top:.5rem" onclick="' + _copy_js("mcp-msg") + '">Copy message</button>'
                 '<p class="note" style="margin:.5rem 0 0">Send it privately (email or direct message), never in a public '
                 'comment or post.</p></div>')
    people = ""
    for r in rows:
        st = r.get("status") or "requested"
        label, cls = _STATUS.get(st, (st, "ma-gone"))
        rid = _e(str(r["id"]))
        acts = []
        if st == "requested":
            acts.append(("approve", "Approve", "primary"))
        elif st == "off":
            acts.append(("approve", "Turn on again", ""))
        else:
            acts += [("approve", "New link", ""), ("off", "Switch off", "danger")]
        btns = "".join('<form method="post" action="/admin/mcp/' + rid + '"><input type="hidden" name="do" value="' + a
                       + '"><button class="ma-small ' + c + '">' + _e(l) + '</button></form>' for a, l, c in acts)
        use = ""
        if st == "active":
            u, lim = _usage(r)
            pct = 0 if not lim else min(100, round(100 * u / lim))
            use = ('<div class="ma-use">' + str(u) + ' of ' + str(lim) + ' checks this month<div class="ma-bar"><i class="'
                   + ("full" if lim and u >= lim else "") + '" style="width:' + str(pct) + '%"></i></div></div>')
        wants = ", ".join(dict(ADDONS).get(k, k).split(":")[0].split(" (")[0] for k in (r.get("interests") or "").split(",") if k)
        sub = " · ".join(x for x in (dict(BUILDERS).get(r.get("builder"), ""), "asked " + str(r.get("created_at", ""))[:10],
                                      ("wants: " + wants) if wants else "") if x)
        people += ('<div class="ma-row"><div class="ma-who"><b>' + _e(r.get("email", "")) + '</b><span>' + _e(sub)
                   + '</span></div><span class="ma-pill ' + cls + '">' + _e(label) + '</span>' + use
                   + '<div class="ma-acts">' + btns + '</div></div>')
    if not people:
        people = '<p class="note">No one yet. Invite a tester above.</p>'
    chips = "".join('<span class="ma-chip">' + _e(lbl.split(":")[0].split(" (")[0]) + '<b>' + str(counts[k]) + '</b></span>'
                    for k, lbl in ADDONS)
    state = ('<span class="ma-pill ma-on">Listed publicly</span>' if enabled()
             else '<span class="ma-pill ma-off">Open by link, not listed on Google</span>')
    opts = "".join('<option value="' + k + '">' + _e(lbl) + '</option>' for k, lbl in BUILDERS)
    terms = "".join("<li>" + _e(t) + "</li>" for t in TERMS)
    invite = ('<form method="post" action="/admin/mcp/invite" class="card" style="margin:0 0 1rem">'
              '<strong>Invite a tester</strong><p class="note" style="margin:.3rem 0 .6rem">Makes their personal link straight '
              'away. Show them the terms first (below), get their OK, then send the link privately.</p>'
              '<input type="email" name="email" required maxlength="254" placeholder="their@email.com" style="width:100%;margin-bottom:.5rem">'
              '<select name="builder" style="width:100%;margin-bottom:.5rem">' + opts + '</select>'
              '<button class="btn" type="submit" style="width:100%">Make their link</button>'
              '<details style="margin-top:.6rem"><summary style="cursor:pointer;font-size:13px">Terms to show them</summary>'
              '<ul style="font-size:13px;margin-top:.4rem">' + terms + '</ul><p class="note" style="margin:0">Public copy: '
              '<a href="/mcp/terms" target="_blank" rel="noopener">verilay.dev/mcp/terms</a></p></details></form>')
    return (_ADMIN_CSS + '<div class="page-wide"></div><h1>Verilay MCP access</h1><div class="ma-top">' + state
            + '<div class="ma-addr">Server <code id="mcp-addr">' + _e(server_url()) + '</code><button type="button" '
            'class="ma-small" onclick="' + _copy_js("mcp-addr") + '">Copy</button></div></div>' + shown
            + '<div class="ma-stats"><div class="ma-stat"><b>' + str(len(active)) + '</b><span>active links</span></div>'
            '<div class="ma-stat"><b>' + str(waiting) + '</b><span>waiting for approval</span></div>'
            '<div class="ma-stat"><b>' + str(used_month) + '</b><span>checks used this month</span></div>'
            '<div class="ma-stat"><b>' + str(off) + '</b><span>switched off</span></div></div>'
            + invite + '<div class="ma-h">People (' + str(len(rows)) + ')</div>' + people
            + '<div class="ma-h">Interest in paid options</div><div class="ma-chips">' + chips + '</div>'
            + '<p class="note" style="margin-top:1rem">Free checks a month per link: ' + str(monthly_scans()) + '.</p>')


@bp.route("/admin/mcp")
def admin_page():
    if not _deps["is_admin"]():
        return "Not found", 404
    return _render("Verilay MCP access", _admin_html(), robots="noindex")


@bp.route("/admin/mcp/invite", methods=["POST"])
def admin_invite():
    if not _deps["is_admin"]():
        return "Not found", 404
    if not _same_origin():
        return Response("Please use the form on the admin page.", status=403)
    link, err = invite(request.form.get("email"), request.form.get("builder"))
    if err:
        return _render("Verilay MCP access", f'<p style="color:#a32d2d">{_e(err)}</p>' + _admin_html(), robots="noindex"), 400
    return _render("Verilay MCP access", _admin_html(new_link=link), robots="noindex")


@bp.route("/admin/mcp/<row_id>", methods=["POST"])
def admin_action(row_id):
    if not _deps["is_admin"]():
        return "Not found", 404
    if not _same_origin():
        return Response("Please use the buttons on the admin page.", status=403)
    do = request.form.get("do")
    if do == "approve":
        return _render("Verilay MCP access", _admin_html(new_link=approve(row_id)), robots="noindex")
    if do == "off":
        switch_off(row_id)
    return redirect("/admin/mcp")
