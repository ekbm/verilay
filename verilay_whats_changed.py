"""'What's changed in AI builders' (7 Dec 2026, Moses: "lets build if it adds value to verilay, this way even i get to know
whats happening").

Official, dated changes in AI builders and platforms, written for people who build with AI tools: a headline, three one-line
cards (what changed / why it matters / who's affected), a short "Do this" checklist, and the lesson folded away. Moses,
7 Dec: "this shouldnt look like wall of words".

- /ai-updates                  published entries, newest first, with a filter per builder
- /ai-updates/<slug>           one entry
- /ai-updates/feed.xml         a feed (RSS) anyone can follow
- /admin/whats-changed            admin only: drafts with Publish / Edit / Skip, published and skipped lists
- POST /api/whats-changed/drafts  adds DRAFTS only, with the WHATS_CHANGED_KEY header (the market-watch task uses it);
                                  it can't publish, edit or read anything. No key set on the server = the door is closed.

Entries are data in the Supabase table whats_changed (supabase_whats_changed.sql), so publishing never needs a site update.
Nothing here touches findings or grades.
"""
import datetime as _dt
import hmac
import html as _html
import json
import os
import re
import threading
import time
import urllib.parse
from email.utils import format_datetime

from flask import Blueprint, Response, jsonify, redirect, request

bp = Blueprint("whats_changed", __name__)
_deps = {"sb": None, "is_admin": lambda: False, "page": None}
TABLE = "whats_changed"
BASE = "https://verilay.dev"
_e = _html.escape

# The filter chips, in order. A key is how an entry names its builder; the label is what people see.
BUILDERS = [("lovable", "Lovable"), ("bolt", "Bolt"), ("replit", "Replit"), ("base44", "Base44"), ("v0", "v0"),
            ("firebase_studio", "Firebase Studio"), ("ai_studio", "Google AI Studio"), ("rork", "Rork"),
            ("flutterflow", "FlutterFlow"), ("supabase", "Supabase"), ("claude", "Claude"), ("openai", "OpenAI"),
            ("grok", "Grok"), ("mcp", "MCP"),
            # 14 Dec 2026 (security alerts): more tools people build with
            ("cursor", "Cursor"), ("vercel", "Vercel"), ("firebase", "Firebase"), ("stripe", "Stripe"),
            ("vite", "Vite"), ("nextjs", "Next.js"), ("react", "React"), ("express", "Express"), ("python", "Flask / Django")]
_LABEL = dict(BUILDERS)
# The chips, grouped so the row stays short (Moses, 14 Dec: "sort/filter for users").
GROUPS = [("Builders", ["lovable", "bolt", "replit", "base44", "v0", "cursor", "firebase_studio", "ai_studio", "rork",
                        "flutterflow"]),
          ("Platforms", ["supabase", "firebase", "vercel", "stripe"]),
          ("AI", ["claude", "openai", "grok", "mcp"]),
          ("App building blocks", ["vite", "nextjs", "react", "express", "python"])]
# Entry kinds: "check" (something to do), "know" (good to know), "alert" (security alert), "urgent" (security alert,
# being exploited now: on CISA's Known Exploited Vulnerabilities list). Stored in the label column: no database change.
KINDS = ("check", "know", "alert", "urgent")
TYPES = [("", "All"), ("updates", "Platform updates"), ("alerts", "Security alerts")]

# Lengths that keep an entry short (no walls of words). Longer text is cut, never refused, so a draft always arrives.
LIMITS = {"title": 100, "changed": 160, "matters": 160, "affected": 160, "step": 200, "lesson": 900, "source_name": 80,
          "quote": 400, "meaning": 1500,
          "source_url": 400, "origin": 120}
MAX_STEPS = 5
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

# Memory store when Supabase isn't set up (tests, local runs).
_mem = {"rows": [], "next": 1}
_cache = {"at": 0.0, "rows": None}
_CACHE_SECONDS = 20   # each server copy keeps its own; short so a newly published entry shows up quickly
_lock = threading.Lock()


def init(app, sb=None, is_admin=None, page=None, alert=None):
    """Wire the part into the app. Call once, from app.py. `alert(subject, lines)` emails the admin."""
    _deps["sb"] = sb
    _deps["alert"] = alert
    if is_admin:
        _deps["is_admin"] = is_admin
    _deps["page"] = page
    app.register_blueprint(bp)
    return bp


# ── storage ────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _clean(s, limit):
    return _CTRL.sub(" ", str(s if s is not None else "")).strip()[:limit]


def slugify(title, date=""):
    s = re.sub(r"[^a-z0-9]+", "-", str(title or "").lower()).strip("-")[:70].strip("-") or "update"
    return s


def _safe_url(u):
    u = _clean(u, LIMITS["source_url"])
    p = urllib.parse.urlsplit(u)
    return u if p.scheme == "https" and p.netloc and not re.search(r"[\s\"'<>]", u) else ""


def _date(d):
    try:
        return _dt.date.fromisoformat(str(d)[:10]).isoformat()
    except Exception:
        return None


def _kind(e):
    k = str(e.get("label") or "").lower()
    if str(e.get("kind") or "").lower() == "security":          # the security watch sends kind + urgent
        k = "urgent" if str(e.get("urgent")).lower() in ("true", "1", "yes") else "alert"
    return k if k in KINDS else "know"


def is_alert(r):
    return (r or {}).get("label") in ("alert", "urgent")


def normalise(entry):
    """A clean entry from whatever arrived (the task, or the edit form). Unknown builders are dropped."""
    e = entry if isinstance(entry, dict) else {}
    steps = e.get("steps")
    if isinstance(steps, str):
        steps = [x for x in steps.splitlines()]
    steps = [_clean(x, LIMITS["step"]) for x in (steps or []) if _clean(x, LIMITS["step"])][:MAX_STEPS]
    builders = e.get("builders")
    if isinstance(builders, str):
        builders = re.split(r"[,\s]+", builders)
    builders = [b for b in dict.fromkeys(str(x).strip().lower() for x in (builders or [])) if b in _LABEL]
    try:
        minutes = max(1, min(60, int(e.get("minutes")))) if str(e.get("minutes") or "").strip() else None
    except (TypeError, ValueError):
        minutes = None
    title = _clean(e.get("title"), LIMITS["title"])
    out = {"title": title, "builders": ",".join(builders),
           "label": _kind(e), "minutes": minutes,
           "changed": _clean(e.get("changed"), LIMITS["changed"]), "matters": _clean(e.get("matters"), LIMITS["matters"]),
           "affected": _clean(e.get("affected"), LIMITS["affected"]), "steps": steps,
           "lesson": _clean(e.get("lesson"), LIMITS["lesson"]), "quote": _clean(e.get("quote"), LIMITS["quote"]),
           "meaning": _CTRL.sub(" ", str(e.get("meaning") or "").replace("\r\n", "\n")).strip()[:LIMITS["meaning"]], "source_name": _clean(e.get("source_name"), LIMITS["source_name"]),
           "source_url": _safe_url(e.get("source_url")), "change_date": _date(e.get("change_date")),
           "date_kind": "seen" if str(e.get("date_kind") or "").lower() == "seen" else "changed",
           "origin": _clean(e.get("origin"), LIMITS["origin"])}
    out["slug"] = _clean(e.get("slug"), 80) or slugify(title)
    out["slug"] = re.sub(r"[^a-z0-9-]+", "-", out["slug"].lower()).strip("-")[:80] or "update"
    return out


def _now():
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _rows(status=None):
    sb = _deps["sb"]
    if sb is None:
        rows = [dict(r) for r in _mem["rows"]]
    else:
        q = sb.table(TABLE).select("*")
        if status:
            q = q.eq("status", status)
        rows = q.order("change_date", desc=True).limit(500).execute().data or []
    if status:
        rows = [r for r in rows if r.get("status") == status]
    for r in rows:
        if isinstance(r.get("steps"), str):
            try:
                r["steps"] = json.loads(r["steps"])
            except Exception:
                r["steps"] = []
    return sorted(rows, key=lambda r: (str(r.get("change_date") or ""), str(r.get("created_at") or "")), reverse=True)


def published():
    """Published entries, newest first; remembered for a minute so a busy page doesn't read the database every time."""
    with _lock:
        if _cache["rows"] is not None and time.time() - _cache["at"] < _CACHE_SECONDS:
            return _cache["rows"]
    try:
        rows = _rows("published")
    except Exception as e:
        print(f"[whats-changed] read failed: {type(e).__name__}", flush=True)
        rows = []
    with _lock:
        _cache.update(at=time.time(), rows=rows)
    return rows


def _forget():
    with _lock:
        _cache.update(at=0.0, rows=None)


def add_draft(entry):
    """Adds one draft. Returns 'added', 'exists' (same slug already there) or 'invalid'."""
    e = normalise(entry)
    if not e["title"] or not e["changed"] or not e["source_url"]:
        return "invalid"
    e.update(status="draft", created_at=_now(), updated_at=_now())
    sb = _deps["sb"]
    if sb is None:
        if any(r["slug"] == e["slug"] for r in _mem["rows"]):
            return "exists"
        e["id"] = _mem["next"]; _mem["next"] += 1
        _mem["rows"].append(e)
        return "added"
    if sb.table(TABLE).select("id").eq("slug", e["slug"]).limit(1).execute().data:
        return "exists"
    sb.table(TABLE).insert(e).execute()
    return "added"


def _get(entry_id=None, slug=None):
    sb = _deps["sb"]
    if sb is None:
        for r in _mem["rows"]:
            if (entry_id is not None and str(r["id"]) == str(entry_id)) or (slug is not None and r["slug"] == slug):
                return dict(r)
        return None
    q = sb.table(TABLE).select("*")
    q = q.eq("id", int(entry_id)) if entry_id is not None else q.eq("slug", slug)
    rows = q.limit(1).execute().data or []
    return rows[0] if rows else None


def _update(entry_id, fields):
    fields = dict(fields, updated_at=_now())
    sb = _deps["sb"]
    if sb is None:
        for r in _mem["rows"]:
            if str(r["id"]) == str(entry_id):
                r.update(fields)
    else:
        sb.table(TABLE).update(fields).eq("id", int(entry_id)).execute()
    _forget()


# ── showing entries ────────────────────────────────────────────────────────────────────────────────────────────────────
def _when(r):
    d = _date(r.get("change_date"))
    if not d:
        return ""
    day = _dt.date.fromisoformat(d)
    text = f"{day.day} {day.strftime('%b %Y')}"
    return ("seen " + text) if r.get("date_kind") == "seen" else text


def _tags(r):
    tags = "".join(f'<span class="wc-tag">{_e(_LABEL.get(b, b))}</span>' for b in str(r.get("builders") or "").split(",") if b)
    if r.get("label") == "urgent":
        tags += '<span class="wc-alert">Security alert</span><span class="wc-urgent">Being exploited now</span>'
    elif r.get("label") == "alert":
        tags += '<span class="wc-alert">Security alert</span>'
    elif r.get("label") == "check":
        tags += f'<span class="wc-act">Check this{(" &middot; " + str(int(r["minutes"])) + " min") if r.get("minutes") else ""}</span>'
    else:
        tags += '<span class="wc-know">Good to know</span>'
    return tags


_CSS = ("<style>.wc-tag{display:inline-block;font-size:11px;font-weight:600;padding:2px 9px;border-radius:20px;background:#EEEDFE;"
        "color:#3C3489;margin:0 5px 4px 0}.wc-act{display:inline-block;font-size:11px;font-weight:600;padding:2px 9px;"
        "border-radius:20px;background:#FAEEDA;color:#633806;margin:0 5px 4px 0}.wc-know{display:inline-block;font-size:11px;"
        "font-weight:600;padding:2px 9px;border-radius:20px;background:#E1F5EE;color:#085041;margin:0 5px 4px 0}"
        ".wc-alert{display:inline-block;font-size:11px;font-weight:700;padding:2px 9px;border-radius:20px;background:#FCEBEB;"
        "color:#A32D2D;margin:0 5px 4px 0}.wc-urgent{display:inline-block;font-size:11px;font-weight:700;padding:2px 9px;"
        "border-radius:20px;background:#A32D2D;color:#fff;margin:0 5px 4px 0}.wc-gl{font-size:11px;font-weight:600;color:#6b6966;"
        "text-transform:uppercase;letter-spacing:.05em;margin:.5rem 0 .25rem}"
        ".wc-date{font-size:12px;color:#6b6966}.wc-chips a{display:inline-block;font-size:12px;padding:4px 11px;border-radius:20px;"
        "border:0.5px solid #d9d6ce;margin:0 4px 6px 0;text-decoration:none;color:#1a1917;background:#fff}.wc-chips a.on{"
        "background:#EEEDFE;color:#3C3489;border-color:#AFA9EC}.wc-item{display:block;text-decoration:none;color:inherit;"
        "border-top:0.5px solid #e8e6e0;padding:.8rem 0}.wc-item b{display:block;font-size:16px;color:#1a1917;margin:.2rem 0}"
        ".wc-item span.l{font-size:14px;color:#4a4846}.wc-g3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;"
        "margin:1rem 0}.wc-c{background:#fff;border:0.5px solid #e8e6e0;border-radius:10px;padding:.65rem .75rem}.wc-c small{"
        "display:block;font-size:12px;color:#6b6966;margin-bottom:3px}.wc-c div{font-size:14px;line-height:1.45;color:#1a1917}"
        ".wc-do{background:#fff;border:0.5px solid #e8e6e0;border-radius:10px;padding:.5rem .85rem;margin:.3rem 0 1rem}"
        ".wc-do div{display:flex;gap:9px;align-items:flex-start;font-size:14px;padding:5px 0;color:#1a1917}.wc-do i{width:15px;"
        "height:15px;border:1.5px solid #b4b2a9;border-radius:4px;flex:none;margin-top:3px}details.wc-why{border-top:0.5px solid "
        "#e8e6e0;padding:.7rem 0;font-size:14px}details.wc-why summary{cursor:pointer;color:#534AB7}details.wc-why p{margin:.5rem 0 0}"
        ".wc-foot{border-top:0.5px solid #e8e6e0;padding-top:.7rem;display:flex;justify-content:space-between;flex-wrap:wrap;"
        "gap:8px;font-size:13px}@media(max-width:560px){.wc-g3{grid-template-columns:1fr}}"
        ".wc-h{font-size:12px;font-weight:600;color:#6b6966;letter-spacing:.06em;text-transform:uppercase;margin:1.3rem 0 .4rem}"
        ".wc-q{border-left:3px solid #AFA9EC;padding:.3rem 0 .3rem 1rem;margin:0;font-family:Georgia,'Times New Roman',serif;"
        "font-size:17px;line-height:1.6;color:#1a1917}.wc-q cite{display:block;font-family:inherit;font-style:normal;font-size:12px;"
        "color:#6b6966;margin-top:.4rem;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}"
        ".wc-p{font-size:15.5px;line-height:1.75;color:#2c2b29;margin:0 0 .7rem}.wc-ol{margin:.1rem 0 0 1.2rem;padding:0;"
        "font-size:15.5px;line-height:1.75;color:#2c2b29}.wc-ol li{margin-bottom:.35rem}</style>")


def _page(title, body, robots="index,follow", head=""):
    title = _e(title)      # titles come from entries: never put raw text into the page's <title>
    if _deps["page"]:
        try:
            return _deps["page"](title, body, robots=robots, head=head)
        except TypeError:   # an older page template without the head slot
            return _deps["page"](title, body, robots=robots)
    return f"<!doctype html><title>{title}</title>{head}{body}"


def _head(title, description, url, kind="website", data=None):
    """Search tags (7 Dec 2026, Moses: "SEO compatible... and also AI search compatible"): a description for the result
    snippet, the canonical address, preview tags for links shared on social media, and schema.org data that says what the
    page is (an article with a date, a source and a publisher)."""
    d = _e(description[:300])
    out = (f'\n<meta name="description" content="{d}">\n<link rel="canonical" href="{_e(url)}">'
           f'\n<meta property="og:type" content="{kind}"><meta property="og:site_name" content="Verilay">'
           f'\n<meta property="og:title" content="{_e(title)}"><meta property="og:description" content="{d}">'
           f'\n<meta property="og:url" content="{_e(url)}"><meta name="twitter:card" content="summary">'
           f'\n<link rel="alternate" type="application/rss+xml" title="Verilay AI updates" href="{BASE}/ai-updates/feed.xml">')
    if data:
        out += '\n<script type="application/ld+json">' + json.dumps(data, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e") + "</script>"
    return out


def _article_data(r, url):
    org = {"@type": "Organization", "name": "Verilay", "url": BASE}
    when = _date(r.get("change_date")) or str(r.get("published_at") or "")[:10]
    data = {"@context": "https://schema.org", "@type": "Article", "headline": str(r.get("title") or "")[:110],
            "description": str(r.get("changed") or r.get("matters") or "")[:300], "url": url, "mainEntityOfPage": url,
            "datePublished": str(r.get("published_at") or when)[:25], "dateModified": str(r.get("updated_at") or r.get("published_at") or when)[:25],
            "author": org, "publisher": org, "inLanguage": "en",
            "about": [_LABEL.get(b, b) for b in str(r.get("builders") or "").split(",") if b]}
    if r.get("source_url"):
        data["isBasedOn"] = r["source_url"]
        data["citation"] = {"@type": "CreativeWork", "name": str(r.get("source_name") or "Official source"), "url": r["source_url"]}
    return data


@bp.route("/whats-changed")
@bp.route("/whats-changed/<path:rest>")
def old_address(rest=""):
    """The page was first called "What's changed" (7 Dec 2026); old links keep working."""
    return redirect("/ai-updates" + ("/" + rest if rest else "") + (("?" + request.query_string.decode("utf-8", "ignore")) if request.query_string else ""), code=301)


@bp.route("/ai-updates")
def list_page():
    want = str(request.args.get("b") or "").lower()
    want = want if want in _LABEL else ""
    kind = str(request.args.get("t") or "").lower()
    kind = kind if kind in ("updates", "alerts") else ""
    rows = published()
    shown = [r for r in rows if (not want or want in str(r.get("builders") or "").split(","))
             and (not kind or (kind == "alerts") == is_alert(r))]

    def link(b=None, t=None):
        b = want if b is None else b
        t = kind if t is None else t
        q = "&".join(x for x in (f"t={t}" if t else "", f"b={b}" if b else "") if x)
        return "/ai-updates" + ("?" + q if q else "")
    used = {b for r in rows for b in str(r.get("builders") or "").split(",") if b}
    types = "".join(f'<a href="{link(t=k)}"' + (' class="on"' if k == kind else '') + f'>{_e(v)}</a>' for k, v in TYPES)
    groups = ""
    for gname, keys in GROUPS:
        ks = [k for k in keys if k in used or k == want]
        if ks:
            groups += (f'<div class="wc-gl">{_e(gname)}</div>' + "".join(
                f'<a href="{link(b=k)}"' + (' class="on"' if k == want else '') + f'>{_e(_LABEL[k])}</a>' for k in ks))
    chips = (types + f'<div class="wc-gl">Tool</div><a href="{link(b="")}"' + ('' if want else ' class="on"') + '>All tools</a>'
             + groups)
    items = "".join(
        f'<a class="wc-item" href="/ai-updates/{_e(r["slug"])}">{_tags(r)}<span class="wc-date">{_e(_when(r))}</span>'
        f'<b>{_e(r.get("title"))}</b><span class="l">{_e(r.get("changed") or r.get("matters"))}</span></a>' for r in shown)
    if not items:
        items = ('<p class="note" style="border-top:0.5px solid #e8e6e0;padding-top:.8rem">Nothing here yet. '
                 'We only add changes we can confirm on the company&rsquo;s own pages.</p>' if (want or kind) else
                 '<p class="note">The first entries are on their way.</p>')
    body = (_CSS + '<div class="page-wide"></div><div class="eyebrow">AI updates</div><h1>What&rsquo;s changed in AI builders</h1>'
            '<p>Official changes and security alerts for the tools you build with, in plain English: what it means for your app '
            'and what to do. '
            'Every entry links to the company&rsquo;s own page. <a href="/ai-updates/feed.xml">Follow (RSS)</a></p>'
            f'<div class="wc-chips" style="margin:.8rem 0">{chips}</div>{items}')
    url = BASE + link()
    data = {"@context": "https://schema.org", "@type": "CollectionPage", "name": "AI updates: what's changed in AI builders",
            "url": url, "publisher": {"@type": "Organization", "name": "Verilay", "url": BASE},
            "hasPart": [{"@type": "Article", "headline": str(r.get("title") or ""), "url": f'{BASE}/ai-updates/{r["slug"]}'} for r in shown[:50]]}
    desc = ("Official changes in AI app builders and platforms (Lovable, Bolt, Replit, Base44, v0, Supabase and more), "
            "explained in plain English: what changed, what it means for your app, and what to do.")
    return _page("AI updates: what's changed in AI builders", body,
                 head=_head("AI updates: what's changed in AI builders", desc, url, data=data))


@bp.route("/ai-updates/<slug>")
def entry_page(slug):
    r = next((x for x in published() if x.get("slug") == slug), None)
    if not r and re.fullmatch(r"[a-z0-9-]{1,80}", slug or ""):
        # Not in this server copy's remembered list: it may have been published a moment ago in another copy.
        _forget()
        r = next((x for x in published() if x.get("slug") == slug), None)
    if not r:
        return _page("Not found", '<h1>Not found</h1><p><a href="/ai-updates">See all AI updates</a></p>',
                     robots="noindex"), 404
    url = f'{BASE}/ai-updates/{r["slug"]}'
    return _page(str(r.get("title") or "AI update"), _CSS + entry_html(r),
                 head=_head(str(r.get("title") or ""), str(r.get("changed") or r.get("matters") or ""), url, "article",
                            _article_data(r, url)))


def _paras(text):
    return "".join(f'<p class="wc-p">{_e(x.strip())}</p>' for x in str(text or "").split("\n\n") if x.strip())


def entry_html(r):
    if r.get("quote") or r.get("meaning"):
        return _entry_in_depth(r)
    cards = "".join(f'<div class="wc-c"><small>{name}</small><div>{_e(r.get(key))}</div></div>'
                    for name, key in (("What changed", "changed"), ("Why it matters", "matters"), ("Who&rsquo;s affected", "affected"))
                    if r.get(key))
    steps = r.get("steps") or []
    do = ('<div style="font-size:14px;font-weight:600">Do this</div><div class="wc-do">'
          + "".join(f'<div><i></i><span>{_e(s)}</span></div>' for s in steps) + '</div>') if steps else ""
    why = (f'<details class="wc-why"><summary>Why this happened, and the lesson</summary><p>{_e(r.get("lesson"))}</p></details>'
           if r.get("lesson") else "")
    first = (str(r.get("builders") or "").split(",") or [""])[0]
    built = f'Built with {_e(_LABEL[first])}? ' if first in _LABEL and first not in ("claude", "openai", "mcp", "supabase") else ""
    src = (f'<a href="{_e(r.get("source_url"))}" target="_blank" rel="noopener noreferrer">'
           f'{_e(r.get("source_name") or "Official source")} &#8599;</a>') if r.get("source_url") else ""
    return (f'<p style="margin:0"><a href="/ai-updates" style="font-size:13px;text-decoration:none">&larr; All AI updates</a></p>'
            f'<div style="margin-top:.6rem">{_tags(r)}<span class="wc-date">{_e(_when(r))}</span></div>'
            f'<h1 style="margin-top:.3rem">{_e(r.get("title"))}</h1>'
            f'<div class="wc-g3">{cards}</div>{do}{why}'
            f'<div class="wc-foot"><span>{src}</span><span>{built}<a href="/">Check your app free &rarr;</a></span></div>')


def _entry_in_depth(r):
    """From the source (a short quote) / What this means / What to do / The engineering view / Read the full post."""
    first = (str(r.get("builders") or "").split(",") or [""])[0]
    built = f'Built with {_e(_LABEL[first])}? ' if first in _LABEL and first not in ("claude", "openai", "mcp", "supabase") else ""
    url = _e(r.get("source_url"))
    name = _e(r.get("source_name") or "the official page")
    quote = (f'<div class="wc-h">From the source</div><blockquote class="wc-q">&ldquo;{_e(r.get("quote"))}&rdquo;'
             f'<cite>{name}' + (f' &middot; <a href="{url}" target="_blank" rel="noopener noreferrer">read it &#8599;</a>' if url else "")
             + '</cite></blockquote>') if r.get("quote") else ""
    meaning = (f'<div class="wc-h">What this means</div>{_paras(r.get("meaning"))}'
               + (f'<p class="wc-p"><b>Who it affects:</b> {_e(r.get("affected"))}</p>' if r.get("affected") else "")) if r.get("meaning") else ""
    steps = r.get("steps") or []
    todo = ('<div class="wc-h">What to do</div><ol class="wc-ol">' + "".join(f"<li>{_e(x)}</li>" for x in steps) + "</ol>") if steps else ""
    view = f'<div class="wc-h">The engineering view</div>{_paras(r.get("lesson"))}' if r.get("lesson") else ""
    more = f'<a href="{url}" target="_blank" rel="noopener noreferrer">Read the full post: {name} &#8599;</a>' if url else ""
    return (f'<p style="margin:0"><a href="/ai-updates" style="font-size:13px;text-decoration:none">&larr; All AI updates</a></p>'
            f'<div style="margin-top:.6rem">{_tags(r)}<span class="wc-date">{_e(_when(r))}</span></div>'
            f'<h1 style="margin-top:.3rem">{_e(r.get("title"))}</h1>'
            f'{quote}{meaning}{todo}{view}'
            f'<div class="wc-foot" style="margin-top:1.2rem"><span>{more}</span><span>{built}<a href="/">Check your app free &rarr;</a></span></div>')


@bp.route("/ai-updates/feed.xml")
def feed():
    items = []
    for r in published()[:30]:
        link = f'{BASE}/ai-updates/{r["slug"]}'
        try:
            when = format_datetime(_dt.datetime.fromisoformat(str(r.get("published_at") or r.get("created_at") or _now())))
        except Exception:
            when = format_datetime(_dt.datetime.now(_dt.timezone.utc))
        items.append(f'<item><title>{_e(r.get("title"))}</title><link>{link}</link><guid>{link}</guid>'
                     f'<pubDate>{when}</pubDate><description>{_e(r.get("changed") or r.get("matters"))}</description></item>')
    xml = ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Verilay AI updates: what&apos;s changed in AI builders</title>'
           f'<link>{BASE}/ai-updates</link><description>Official changes in AI builders and platforms, in plain English.</description>'
           + "".join(items) + '</channel></rss>')
    return Response(xml, mimetype="application/rss+xml")


NEW_DAYS = 14


def new_count(days=NEW_DAYS):
    """How many entries were published in the last `days` days (for the "New" badge)."""
    cut = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)
    n = 0
    for r in published():
        try:
            when = _dt.datetime.fromisoformat(str(r.get("published_at") or "").replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=_dt.timezone.utc)
            n += when >= cut
        except Exception:
            continue
    return n


def new_badge(where):
    """A small "New" badge next to "AI updates" when something was published in the last two weeks (Moses, 7 Dec 2026:
    a name that makes people click; chosen: keep "AI updates" and show a New badge). Never raises: no badge on error."""
    try:
        n = new_count()
    except Exception:
        return ""
    if not n:
        return ""
    if where == "landing":
        return f' &middot; {n} new'
    return (' <span style="display:inline-flex;align-items:center;gap:3px;margin-left:2px;font-size:10px;font-weight:600;'
            'color:#534AB7"><span style="width:6px;height:6px;border-radius:50%;background:#534AB7;display:inline-block">'
            '</span>New</span>')


def sitemap_entries():
    return [(f"{BASE}/ai-updates", "daily", "0.7")] + [(f'{BASE}/ai-updates/{r["slug"]}', "monthly", "0.6") for r in published()]


# ── adding drafts (the market-watch task) ──────────────────────────────────────────────────────────────────────────────
@bp.route("/api/whats-changed/drafts", methods=["POST"])
def api_drafts():
    key = os.environ.get("WHATS_CHANGED_KEY", "")
    given = request.headers.get("X-Whats-Changed-Key", "")[:200]
    if len(key) < 32 or not given or not hmac.compare_digest(given, key):
        return jsonify({"error": "Not found"}), 404
    body = request.get_json(silent=True) or {}
    entries = body.get("entries") if isinstance(body.get("entries"), list) else [body]
    result = {"added": 0, "exists": 0, "invalid": 0}
    new = []
    for entry in entries[:10]:
        try:
            got = add_draft(entry)
            result[got] += 1
            if got == "added":
                new.append(normalise(entry))
        except Exception as e:
            print(f"[whats-changed] draft not stored: {type(e).__name__}", flush=True)
            result["invalid"] += 1
    if new:
        _email_new_drafts(new)
    return jsonify(result)


def draft_email(new):
    """(subject, lines) for the admin email about new drafts (14 Dec, Moses: "notification via email")."""
    urgent = [e for e in new if e.get("label") == "urgent"]
    alerts = [e for e in new if e.get("label") in ("alert", "urgent")]
    n = len(new)
    subject = (f"URGENT security alert waiting: {urgent[0]['title'][:70]}" if urgent else
               f"AI updates: {n} new draft{'s' if n != 1 else ''} waiting" + (f" ({len(alerts)} security alert{'s' if len(alerts) != 1 else ''})" if alerts else ""))
    mark = {"urgent": "URGENT security alert", "alert": "Security alert", "check": "Check this", "know": "Good to know"}
    lines = [f"{mark.get(e.get('label'), 'Update')}: {e.get('title')}" for e in new]
    lines += ["", "Review, then Publish, Edit or Skip: https://verilay.dev/admin/whats-changed",
              "Nothing is public until you publish it."]
    return subject, lines


def _email_new_drafts(new):
    alert = _deps.get("alert")
    if not alert:
        return
    subject, lines = draft_email(new)
    try:
        threading.Thread(target=alert, args=(subject, lines), daemon=True).start()
    except Exception as e:
        print(f"[whats-changed] draft email not sent: {type(e).__name__}", flush=True)


# ── admin: Publish / Edit / Skip ───────────────────────────────────────────────────────────────────────────────────────
def _same_origin():
    src = request.headers.get("Origin") or request.headers.get("Referer") or ""
    try:
        return urllib.parse.urlsplit(src).netloc == request.host
    except Exception:
        return False


def _buttons(r):
    acts = {"draft": [("publish", "Publish"), ("edit", "Edit"), ("skip", "Skip")],
            "published": [("edit", "Edit"), ("unpublish", "Unpublish")],
            "skipped": [("draft", "Back to drafts")]}.get(r.get("status"), [])
    out = []
    for act, name in acts:
        if act == "edit":
            out.append(f'<a class="btn btn-quiet" style="padding:6px 14px;font-size:13px" href="/admin/whats-changed/{r["id"]}/edit">{name}</a>')
        else:
            cls = "btn" if act == "publish" else "btn btn-quiet"
            out.append(f'<form method="post" action="/admin/whats-changed/{r["id"]}" style="display:inline">'
                       f'<input type="hidden" name="action" value="{act}"><button class="{cls}" style="padding:6px 14px;font-size:13px">'
                       f'{name}</button></form>')
    return '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:.5rem">' + "".join(out) + '</div>'


@bp.route("/admin/whats-changed")
def admin_page():
    if not _deps["is_admin"]():
        return "Not found", 404
    try:
        rows = _rows()
        problem = ""
    except Exception as e:
        rows, problem = [], f"Couldn't read the entries ({type(e).__name__}). Has supabase_whats_changed.sql been run?"
    groups = []
    for status, name in (("draft", "Drafts waiting"), ("published", "Published"), ("skipped", "Skipped")):
        rs = [r for r in rows if r.get("status") == status]
        items = "".join(
            f'<div class="card">{_tags(r)}<span class="wc-date">{_e(_when(r))}'
            f'{(" &middot; from " + _e(r.get("origin"))) if r.get("origin") else ""}</span>'
            f'<div style="font-weight:600;margin:.3rem 0">{_e(r.get("title"))}</div>'
            f'<p style="margin:0">{_e(r.get("matters") or r.get("changed"))}</p>'
            + '<p class="note" style="margin:.3rem 0 0">'
            + (f'<a href="{_e(r.get("source_url"))}" target="_blank" rel="noopener noreferrer">Check the source: {_e(r.get("source_name") or "official page")} &#8599;</a>'
               if r.get("source_url") else "")
            + (f' &middot; <a href="/ai-updates/{_e(r["slug"])}" target="_blank" rel="noopener">See it live &#8599;</a>'
               if status == "published" else "") + '</p>'
            + _buttons(r) + '</div>' for r in rs)
        groups.append(f'<h2>{name} ({len(rs)})</h2>' + (items or '<p class="note">None.</p>'))
    key_note = ("" if len(os.environ.get("WHATS_CHANGED_KEY", "")) >= 32 else
                '<div class="warn">WHATS_CHANGED_KEY isn&rsquo;t set in Railway, so the market-watch task can&rsquo;t send drafts yet.</div>')
    body = (_CSS + '<div class="eyebrow">Admin</div><h1>AI updates: approvals</h1>'
            '<p>Only published entries appear on <a href="/ai-updates" target="_blank" rel="noopener">/ai-updates</a>. '
            'Publishing needs no site update.</p>' + (f'<div class="err">{_e(problem)}</div>' if problem else "") + key_note
            + (('<form method="post" action="/admin/whats-changed/publish-all" style="margin:.4rem 0 1rem">'
                f'<button class="btn">Publish all {sum(1 for r in rows if r.get("status") == "draft")} drafts</button></form>')
               if sum(1 for r in rows if r.get("status") == "draft") > 1 else "")
            + "".join(groups))
    return _page("AI updates: approvals", body, robots="noindex,nofollow")


@bp.route("/admin/whats-changed/publish-all", methods=["POST"])
def admin_publish_all():
    """One tap for every draft (Moses, 7 Dec 2026, so the first entries don't take 15 taps)."""
    if not _deps["is_admin"]():
        return "Not found", 404
    if not _same_origin():
        return Response("Please use the button on the approvals page.", status=403)
    try:
        for r in _rows("draft"):
            _update(r["id"], {"status": "published", "published_at": _now()})
    except Exception as e:
        print(f"[whats-changed] publish all failed: {type(e).__name__}", flush=True)
    return redirect("/admin/whats-changed")


@bp.route("/admin/whats-changed/<entry_id>", methods=["POST"])
def admin_action(entry_id):
    if not _deps["is_admin"]():
        return "Not found", 404
    if not _same_origin():
        return Response("Please use the buttons on the approvals page.", status=403)
    if not re.fullmatch(r"\d{1,12}", str(entry_id or "")):
        return redirect("/admin/whats-changed")
    act = request.form.get("action", "")
    fields = {"publish": {"status": "published", "published_at": _now()}, "skip": {"status": "skipped"},
              "unpublish": {"status": "draft"}, "draft": {"status": "draft"}}.get(act)
    if fields:
        try:
            _update(entry_id, fields)
        except Exception as e:
            print(f"[whats-changed] update failed: {type(e).__name__}", flush=True)
    return redirect("/admin/whats-changed")


@bp.route("/admin/whats-changed/<entry_id>/edit", methods=["GET", "POST"])
def admin_edit(entry_id):
    if not _deps["is_admin"]():
        return "Not found", 404
    if not re.fullmatch(r"\d{1,12}", str(entry_id or "")):
        return redirect("/admin/whats-changed")
    r = _get(entry_id=entry_id)
    if not r:
        return redirect("/admin/whats-changed")
    msg = ""
    if request.method == "POST":
        if not _same_origin():
            return Response("Please use the form on the edit page.", status=403)
        e = normalise(dict(request.form, steps=request.form.get("steps", ""), slug=r["slug"]))
        if not e["title"] or not e["changed"]:
            msg = '<div class="err">A title and "What changed" are needed.</div>'
        else:
            e.pop("slug", None)
            e.pop("origin", None)
            _update(entry_id, e)
            return redirect("/admin/whats-changed")
    steps = "\n".join(r.get("steps") or [])

    def field(name, label, value, limit, area=False):
        box = (f'<textarea name="{name}" rows="{4 if name == "steps" else 3}" maxlength="{limit}">{_e(value or "")}</textarea>' if area
               else f'<input type="text" name="{name}" value="{_e(value or "")}" maxlength="{limit}">')
        return f'<div style="margin-bottom:.8rem"><label>{label}</label>{box}</div>'

    form = ('<form method="post">'
            + field("title", f"Headline (up to {LIMITS['title']} characters)", r.get("title"), LIMITS["title"])
            + field("builders", "Builders (keys, comma: " + ", ".join(k for k, _ in BUILDERS) + ")", r.get("builders"), 200)
            + field("label", "check (something to do), know (good to know), alert (security alert) or urgent (being exploited now)", r.get("label"), 10)
            + field("minutes", "Minutes it takes (for check)", r.get("minutes"), 3)
            + field("changed", "One-line summary (list page and feed)", r.get("changed"), LIMITS["changed"], True)
            + field("quote", f"From the source: an exact short quote, 1-2 sentences (up to {LIMITS['quote']} characters)", r.get("quote"), LIMITS["quote"], True)
            + field("meaning", "What this means (paragraphs; leave a blank line between them)", r.get("meaning"), LIMITS["meaning"], True)
            + field("matters", "Why it matters (one line)", r.get("matters"), LIMITS["matters"], True)
            + field("affected", "Who's affected (one line)", r.get("affected"), LIMITS["affected"], True)
            + field("steps", f"Do this: one step per line (up to {MAX_STEPS})", steps, 400, True)
            + field("lesson", "The engineering view", r.get("lesson"), LIMITS["lesson"], True)
            + field("source_name", "Source name", r.get("source_name"), LIMITS["source_name"])
            + field("source_url", "Source link (https)", r.get("source_url"), LIMITS["source_url"])
            + field("change_date", "Date (YYYY-MM-DD)", r.get("change_date"), 10)
            + field("date_kind", "changed, or seen (when the exact date is unknown)", r.get("date_kind"), 10)
            + '<button class="btn">Save</button> <a class="btn btn-quiet" href="/admin/whats-changed">Cancel</a></form>')
    body = (_CSS + '<div class="eyebrow">Admin</div><h1>Edit entry</h1>' + msg + form
            + '<h2>Preview</h2><div class="card">' + entry_html(r) + '</div>')
    return _page("Edit entry", body, robots="noindex,nofollow")
