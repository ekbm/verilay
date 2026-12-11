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

The pages answer Not found to everyone but the admin until VERILAY_MCP_ON=1. Links (which only exist once the admin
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
    return enabled() or _deps["is_admin"]()


def how_it_works_html():
    rows = "".join(f"<tr><td><strong>{_e(a)}</strong></td><td>{_e(b)}</td><td>{_e(c)}</td></tr>" for a, b, c in COMPARISON)
    builders = ", ".join(lbl for k, lbl in BUILDERS if k != "other")
    terms = "".join(f"<li>{_e(t)}</li>" for t in TERMS)
    return f"""<div class="eyebrow">Early access</div>
<h1>{_e(TITLE)}</h1>
<p>Many AI builders can now call outside tools while they build, through MCP (Model Context Protocol, a common way for
AI tools to talk to each other). Connect Verilay, and your builder's AI can check your app's security as it goes,
then explain and fix what it finds, with your OK.</p>
<h2 style="font-size:18px;margin-top:1.5rem">Today vs with Verilay in your builder</h2>
<div style="overflow-x:auto"><table class="cmp" style="width:100%;border-collapse:collapse;font-size:14px">
<thead><tr><th style="text-align:left"></th><th style="text-align:left">Today (verilay.dev)</th><th style="text-align:left">With Verilay MCP</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<h2 style="font-size:18px;margin-top:1.5rem">How to connect (about 2 minutes)</h2>
<ol><li>Ask for access below. You'll get your own private link by email.</li>
<li>In your builder, add a custom MCP server and paste the link. It works with {_e(builders)}.</li>
<li>Connect your app to GitHub, and save your latest changes there.</li>
<li>Ask your AI: <em>"Check my app with Verilay."</em></li></ol>
<h2 style="font-size:18px;margin-top:1.5rem">What the free pass includes</h2>
<ul><li>{monthly_scans()} free checks a month, the same check as the free scan on verilay.dev (up to 25 files)</li>
<li>Plain-English findings, most serious first, with a link to the full report</li>
<li>One app at a time, from its GitHub link</li></ul>
<p class="note">Paid options (a build pass with more checks, top-ups, bigger and deep scans) aren't available yet. Tell us
which you'd want when you ask for access.</p>
<h2 id="terms" style="font-size:18px;margin-top:1.5rem">Terms for Verilay MCP</h2>
<ul>{terms}</ul>
<p class="note">Also see the <a href="/terms">terms</a>, the <a href="/privacy">privacy page</a> and the
<a href="/ai-disclaimer">AI disclaimer</a>.</p>
<p><a class="btn" href="/mcp/request">Ask for access</a></p>"""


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


def _admin_html(new_link=""):
    rows = _rows()
    counts = {k: sum(1 for r in rows if k in (r.get("interests") or "").split(",")) for k, _ in ADDONS}
    shown = ""
    if new_link:
        msg = invite_message(new_link)
        shown = (f'<div class="card" style="border:2px solid #534AB7"><strong>Personal link (shown once, copy it now and '
                 f'email it to the person):</strong><br><code style="word-break:break-all">{_e(new_link)}</code>'
                 f'<p style="margin:.8rem 0 .3rem"><strong>Message to send them</strong> (link, steps and terms):</p>'
                 f'<textarea id="mcp-msg" readonly rows="12" style="width:100%;font-size:13px">{_e(msg)}</textarea>'
                 f'<button class="btn" type="button" style="width:100%;margin-top:.5rem" onclick="var t=document.getElementById(\'mcp-msg\');'
                 f't.select();try{{navigator.clipboard.writeText(t.value);this.textContent=\'Copied\';}}catch(e){{document.execCommand(\'copy\');this.textContent=\'Copied\';}}">'
                 f'Copy message</button></div>')
    trs = ""
    for r in rows:
        used, limit = _usage(r) if r.get("status") == "active" else (0, 0)
        acts = []
        if r.get("status") in ("requested", "off"):
            acts.append(("approve", "Approve" if r.get("status") == "requested" else "Turn on again"))
        if r.get("status") == "active":
            acts += [("approve", "New link"), ("off", "Switch off")]
        btns = "".join(f'<form method="post" action="/admin/mcp/{_e(str(r["id"]))}" style="display:inline">'
                       f'<input type="hidden" name="do" value="{a}"><button>{_e(l)}</button></form> ' for a, l in acts)
        trs += (f"<tr><td>{_e(r.get('email', ''))}</td><td>{_e(dict(BUILDERS).get(r.get('builder'), ''))}</td>"
                f"<td>{_e(r.get('status', ''))}</td><td>{used}/{limit}</td><td>{_e((r.get('interests') or '').replace(',', ', '))}</td>"
                f"<td>{_e(str(r.get('created_at', ''))[:10])}</td><td>{btns}</td></tr>")
    eoi = ", ".join(f"{_e(lbl.split(':')[0].split(' (')[0])}: {counts[k]}" for k, lbl in ADDONS)
    state = "ON for everyone" if enabled() else "OFF (only you can see the pages)"
    opts = "".join(f'<option value="{k}">{_e(lbl)}</option>' for k, lbl in BUILDERS)
    invite = (f'<form method="post" action="/admin/mcp/invite" class="card" style="margin:1rem 0">'
              f'<strong>Invite a tester</strong><p class="note" style="margin:.3rem 0 .6rem">Makes their personal link straight '
              f'away. Show them the terms (the box below) and get their OK first, then send the link privately.</p>'
              f'<input type="email" name="email" required maxlength="254" placeholder="their@email.com" style="width:100%;margin-bottom:.5rem">'
              f'<select name="builder" style="width:100%;margin-bottom:.5rem">{opts}</select>'
              f'<button class="btn" type="submit" style="width:100%">Make their link</button>'
              f'<details style="margin-top:.6rem"><summary style="cursor:pointer;font-size:13px">Terms to show them</summary>'
              f'<ul style="font-size:13px">{"".join(f"<li>{_e(t)}</li>" for t in TERMS)}</ul></details></form>')
    return f"""<h1>Verilay MCP access</h1><p>Pages: {state}. Free checks a month per link: {monthly_scans()}.
MCP server address: <code>{_e(server_url())}</code></p>{shown}{invite}
<p><strong>Interest in paid options:</strong> {eoi}</p>
<table style="width:100%;font-size:13px"><tr><th>Email</th><th>Builder</th><th>Status</th><th>Used</th><th>Interested in</th>
<th>Asked</th><th></th></tr>{trs or '<tr><td colspan="7">No requests yet.</td></tr>'}</table>"""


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
