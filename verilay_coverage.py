"""The Coverage map (admin only, 30 Nov 2026).

Moses: "add in admin page where I can check Verilay is stronger in what platforms and what yet to be working on", then
"make the admin view simpler in terms of Verilay ready for type of auth, db, front end, back end".

Four cards: Front end, Back end, Database, Sign-in. In each, every technology gets a traffic light (Ready / Partly ready
/ Not yet) and one plain reason. Built from real scans only (accuracy-check test scans, Verilay's own apps and deleted
reports left out), from what each saved report already holds: the stack the scan detected, the grade and the date.
No AI call.

Each technology scores up to 4 points:
  1. seen in real scans
  2. a practice app for it in the accuracy check
  3. its common problems are tested there
  4. no open false-alarm items in the change list
4 = Ready, 2-3 = Partly ready, 0-1 = Not yet. An area's % weights its technologies by how many real scans used them;
the overall % is the average of the four areas. A planning number, not a security guarantee.

The hand-kept facts (practice apps, fixes, open items, latest accuracy check) are in TECH and LATEST_CHECK: update them
on release day.
"""
import html as _html
import re as _re
import time as _time

LATEST_CHECK = {"date": "29 Nov 2026", "apps": 24, "found": "30 of 30", "fully_right": "45 of 48", "false_alarms": "1 of 32"}

AREAS = [("frontend", "Front end", "what people see: web pages and phone apps"),
         ("backend", "Back end", "the server code behind the app"),
         ("database", "Database", "where the app keeps its data"),
         ("auth", "Sign-in", "how people log in")]

# One technology per row. "match": words looked for in the scan's stack names (whole words, lower case).
# "cat": stack categories that also count (optional). practice / fixes / open: hand-kept, plain words.
TECH = [
    # Front end
    {"key": "web", "area": "frontend", "label": "Web apps (React, Vue, Next.js, plain HTML…)",
     "match": ["react", "next.js", "nextjs", "vue", "svelte", "angular", "vite", "html", "html5", "css", "tailwind",
               "tailwind css", "jquery", "bootstrap", "leaflet", "astro", "nuxt", "remix", "shadcn", "three.js", "typescript", "javascript"],
     "practice": "most practice apps", "tested": True, "fixes": "13, 21, 22, 26, 45, 57, 65, 68", "open": ""},
    {"key": "phone", "area": "frontend", "label": "Phone apps (Flutter, Android, iOS, React Native)",
     "match": ["flutter", "dart", "kotlin", "android", "swift", "swiftui", "ios", "react native", "expo", "capacitor", "webview"],
     "practice": "", "tested": False, "fixes": "58, 62", "open": ""},
    # Back end
    {"key": "node", "area": "backend", "label": "Node.js (Express, NestJS…)",
     "match": ["node", "node.js", "express", "nestjs", "fastify", "koa", "hono", "deno", "bun"],
     "practice": "apps 01, 02, 09-13, 16-24", "tested": True, "fixes": "9 Nov one problem counted once, 21, 55", "open": ""},
    {"key": "python", "area": "backend", "label": "Python (FastAPI, Flask, Django)",
     "match": ["python", "flask", "fastapi", "django", "gunicorn", "uvicorn", "pydantic", "streamlit", "gradio"],
     "practice": "app 25 (30 Nov)", "tested": True, "fixes": "17, 70", "open": ""},
    {"key": "php", "area": "backend", "label": "PHP (Laravel, CodeIgniter, WordPress)",
     "match": ["php", "laravel", "codeigniter", "wordpress", "symfony", "drupal"],
     "practice": "app 26 (30 Nov), DVWA", "tested": True, "fixes": "67", "open": ""},
    {"key": "serverless", "area": "backend", "label": "Cloud functions (Firebase, Supabase Edge)",
     "match": ["firebase-functions", "firebase functions", "cloud functions", "edge functions", "supabase edge functions"],
     "practice": "app 15", "tested": True, "fixes": "44, 66, 67", "open": ""},
    {"key": "other_backend", "area": "backend", "label": "Java, C#, Go, Ruby and others",
     "match": ["java", "spring", "spring boot", "c#", ".net", "asp.net", "go", "golang", "gin", "ruby", "rails", "rust", "elixir"],
     "practice": "", "tested": False, "fixes": "", "open": ""},
    # Database
    {"key": "supabase_db", "area": "database", "label": "Supabase", "match": ["supabase"],
     "practice": "apps 07, 08", "tested": True, "fixes": "row-rules note (8 Nov), 30", "open": ""},
    {"key": "firebase_db", "area": "database", "label": "Firebase (Firestore)", "match": ["firestore", "cloud firestore", "firebase"],
     "practice": "apps 06, 15", "tested": True, "fixes": "44", "open": ""},
    {"key": "sql", "area": "database", "label": "Own SQL database (Postgres, MySQL, SQLite)",
     "match": ["postgres", "postgresql", "mysql", "mariadb", "sqlite", "sqlalchemy", "prisma", "drizzle", "sequelize", "knex", "pdo"],
     "practice": "apps 12, 17-26", "tested": True, "fixes": "12 Nov injection checks", "open": ""},
    {"key": "nosql", "area": "database", "label": "MongoDB and other NoSQL", "match": ["mongodb", "mongoose", "dynamodb", "redis", "couchdb"],
     "practice": "", "tested": False, "fixes": "", "open": ""},
    {"key": "on_device", "area": "database", "label": "Data kept on the phone or in the browser", "match": ["localstorage", "indexeddb", "service worker"],
     "practice": "", "tested": False, "fixes": "58, 62, 68", "open": ""},
    # Sign-in
    {"key": "supabase_auth", "area": "auth", "label": "Supabase Auth", "match": ["supabase auth", "supabase"],
     "practice": "apps 07, 08", "tested": True, "fixes": "", "open": ""},
    {"key": "firebase_auth", "area": "auth", "label": "Firebase Auth", "match": ["firebase auth", "firebase authentication", "firebase"],
     "practice": "app 15", "tested": True, "fixes": "66 (staff roles)", "open": ""},
    {"key": "own_login", "area": "auth", "label": "Own login (sessions, JWT, Passport)",
     "match": ["jwt", "pyjwt", "jsonwebtoken", "passport", "express-session", "session", "bcrypt", "flask-login", "codeigniter shield", "pyotp"],
     "practice": "apps 09, 17-25", "tested": True, "fixes": "55", "open": ""},
    {"key": "hosted_login", "area": "auth", "label": "Login services (Clerk, Auth0, NextAuth)",
     "match": ["clerk", "auth0", "nextauth", "next-auth", "auth.js", "kinde", "cognito", "okta", "lucia"],
     "practice": "", "tested": False, "fixes": "", "open": ""},
]


def _names(stack):
    names, cats = [], []
    for x in stack or []:
        if isinstance(x, dict):
            names.append(str(x.get("name") or "").lower())
            cats.append(str(x.get("category") or "").lower())
    return names, cats


def _has(names, words):
    for n in names:
        for w in words:
            if _re.search(r"(?<![a-z0-9])" + _re.escape(w) + r"(?![a-z0-9])", n):
                return True
    return False


def classify(stack):
    """{area: [tech keys]} for one report's stack. A technology counts once per scan."""
    names, cats = _names(stack)
    out = {a: [] for a, _l, _d in AREAS}
    for t in TECH:
        if _has(names, t["match"]):
            out[t["area"]].append(t["key"])
    # a phone app with no server keeps its data on the device (item 58)
    if out["frontend"] and "phone" in out["frontend"] and not any(c in ("backend", "database", "auth") for c in cats) \
            and "on_device" not in out["database"]:
        out["database"].append("on_device")
    return out


def _on(v):
    return str(v or "").lower() in ("true", "1")


_GRADE = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}


def status_of(points, has_practice=True):
    """Ready = all 4. Not yet = no practice app (nothing about it is checked). Partly ready = in between."""
    if points == 4:
        return "ready"
    return "partly" if has_practice else "not_yet"


# Moses (30 Nov): "this should get automatically updated when a new app with a new language or back end / front end is
# used". A stack item that no row above recognises, in one of these categories, becomes its own row automatically
# (Not yet: seen, nothing else), in the matching card, with its first-seen date. Styling and build tools are left out.
_NEW_AREA = {"frontend": "frontend", "backend": "backend", "database": "database", "auth": "auth"}


def _new_key(name):
    return "new:" + _re.sub(r"[^a-z0-9.+#]+", " ", name.lower()).strip()


def _unrecognised(stack):
    """[(key, label, area)] for stack items in a tracked category that no TECH row matches."""
    out = []
    for x in stack or []:
        if not isinstance(x, dict):
            continue
        name, cat = str(x.get("name") or "").strip(), str(x.get("category") or "").lower()
        if not name or cat not in _NEW_AREA or len(name) > 60:
            continue
        if any(_has([name.lower()], t["match"]) for t in TECH):
            continue
        out.append((_new_key(name), name, _NEW_AREA[cat]))
    return out


def build(rows, excluded=lambda repo: False):
    real = [r for r in rows or [] if not _on(r.get("eval")) and not _on(r.get("deleted")) and not excluded(r.get("repo"))]
    st = {t["key"]: {"scans": 0, "apps": set(), "first": None, "grades": []} for t in TECH}
    new_rows = {}
    unmatched = 0
    for r in real:
        day = str(r.get("created_at") or "")[:10]
        stack = r.get("stack") if isinstance(r.get("stack"), list) else []
        found = classify(stack)
        keys = [k for ks in found.values() for k in ks]
        for nk, label, area in _unrecognised(stack):
            if nk not in st:
                st[nk] = {"scans": 0, "apps": set(), "first": None, "grades": []}
                new_rows[nk] = {"key": nk, "area": area, "label": label, "match": [], "practice": "", "tested": False,
                                "fixes": "", "open": "", "new": True}
            if nk not in keys:
                keys.append(nk)
        if not keys:
            unmatched += 1
        for k in keys:
            s = st[k]
            s["scans"] += 1
            s["apps"].add(str(r.get("repo") or "").lower())
            if day and (not s["first"] or day < s["first"]):
                s["first"] = day
            g = _GRADE.get(str(r.get("score") or "")[:1].upper())
            if g is not None:
                s["grades"].append(g)
    techs = []
    for t in TECH + list(new_rows.values()):
        s = st[t["key"]]
        # "nothing open" only counts once there is a practice app: with no checks at all, "no open items" proves nothing
        checks = [s["scans"] > 0, bool(t["practice"]), bool(t["practice"]) and bool(t["tested"]),
                  bool(t["practice"]) and not t["open"]]
        techs.append(dict(t, scans=s["scans"], apps=len(s["apps"] - {""}), first=s["first"],
                          avg=(sum(s["grades"]) / len(s["grades"])) if s["grades"] else None,
                          points=sum(checks), checks=checks, status=status_of(sum(checks), bool(t["practice"]))))
    areas = []
    for a, label, desc in AREAS:
        ts = [t for t in techs if t["area"] == a]
        total = sum(t["scans"] for t in ts)
        pct = (sum(t["scans"] * t["points"] / 4 for t in ts) / total * 100) if total else None
        areas.append({"key": a, "label": label, "desc": desc, "pct": pct, "scans": total,
                      "techs": sorted(ts, key=lambda t: (-t["scans"], t["label"]))})
    known = [x["pct"] for x in areas if x["pct"] is not None]
    overall = sum(known) / len(known) if known else 0.0
    timeline = sorted((t["first"], t["label"], dict((a, l) for a, l, _d in AREAS)[t["area"]]) for t in techs if t["first"])
    return {"real_scans": len(real), "unmatched": unmatched, "overall": overall, "areas": areas, "techs": techs,
            "timeline": timeline}


_CACHE = {"at": 0.0, "map": None}


def load(sb, excluded=lambda repo: False, page=500, cap=20000):
    """Read every report (paged) and build the map; cached 10 minutes. None when the database can't be read."""
    if _CACHE["map"] is not None and _time.time() - _CACHE["at"] < 600:
        return _CACHE["map"]
    rows, start = [], 0
    try:
        while start < cap:
            part = (sb.table("reports").select("created_at,repo,score,stack:data->stack,eval:data->>eval,deleted:data->>deleted")
                    .order("created_at", desc=False).range(start, start + page - 1).execute().data) or []
            rows.extend(part)
            if len(part) < page:
                break
            start += page
    except Exception as e:
        print(f"[coverage] reports unavailable: {type(e).__name__}", flush=True)
        return None
    m = build(rows, excluded)
    _CACHE.update(at=_time.time(), map=m)
    return m


_PILL = {"ready": ("Ready", "#E1F5EE", "#085041", "&#128994;"),
         "partly": ("Partly ready", "#FAEEDA", "#633806", "&#128993;"),
         "not_yet": ("Not yet", "#FCEBEB", "#A32D2D", "&#128308;")}


def _reason(t):
    if t.get("new"):
        return (f'New, first seen {t["first"] or "recently"} ({t["scans"]} real scan{"" if t["scans"] == 1 else "s"}); '
                'not on the map yet: no practice app or checks for it.')
    if t["status"] == "ready":
        return f'{t["scans"]} real scan{"" if t["scans"] == 1 else "s"}; tested by {t["practice"]}.'
    bits = [f'{t["scans"]} real scan{"" if t["scans"] == 1 else "s"}' if t["scans"] else "No real scans yet"]
    if not t["practice"]:
        bits.append("no practice app yet")
    elif not t["tested"]:
        bits.append("common problems not tested yet")
    if t["open"]:
        bits.append("open: " + t["open"])
    return "; ".join(bits) + "."


def _pct(p):
    return "–" if p is None else f"{p:.0f}%"


def render(m):
    """The page body (escapes everything itself)."""
    e = _html.escape
    if m is None:
        return '<div class="card">The scans could not be read just now (see the Railway log line "[coverage]").</div>'
    o = m["overall"]
    head = (f'<div class="card"><div class="note">How ready Verilay is, by part of an app (real scans only)</div>'
            f'<div style="font-size:36px;font-weight:800;line-height:1.2">{o:.0f}%</div>'
            f'<div style="background:#E5E3DC;border-radius:8px;height:12px;overflow:hidden;margin:.3rem 0 .5rem">'
            f'<div style="background:#1D9E75;height:12px;width:{max(0, min(100, o)):.0f}%"></div></div>'
            f'<div style="font-size:13px">Latest accuracy check ({e(LATEST_CHECK["date"])}): {e(LATEST_CHECK["found"])} planted '
            f'problems found, {e(LATEST_CHECK["fully_right"])} scans fully right, {e(LATEST_CHECK["false_alarms"])} false alarms.</div>'
            '<div class="note" style="margin-top:.3rem">&#128994; Ready: seen in real scans, has a practice app, its common problems '
            'tested, nothing open. &#128993; Partly ready. &#128308; Not yet. A planning number, not a security guarantee.</div></div>')
    # Moses (30 Nov): each part folds up, closed by default, so the page reads well on a phone.
    cards = ('<div class="note" style="margin:.2rem 0 .5rem">Each part\'s % = how ready Verilay is for the technologies people '
             'actually scan in that part. Every technology scores 4 points (seen in real scans, a practice app, its common '
             'problems tested, nothing open), and counts in proportion to how many real scans used it. Tap a part to see why.</div>'
             '<div class="grid">')
    for a in m["areas"]:
        rows = ""
        cnt = {k: sum(1 for t in a["techs"] if t["status"] == k) for k in ("ready", "partly", "not_yet")}
        counts = " &middot; ".join(f'{n} {lab}' for n, lab in ((cnt["ready"], "ready"), (cnt["partly"], "partly"),
                                                                     (cnt["not_yet"], "not yet")) if n)
        for t in a["techs"]:
            lab, bg, fg, dot = _PILL[t["status"]]
            new = ' <span class="pill" style="background:#E6F1FB;color:#0C447C">NEW</span>' if t.get("new") else ""
            rows += (f'<div class="row"><span class="pill" style="background:{bg};color:{fg}">{dot} {lab}</span>'
                     f'<div><div style="font-weight:600">{e(t["label"])}{new}</div><div class="note">{e(_reason(t))}</div></div></div>')
        cards += (f'<details class="card area"><summary><div style="display:flex;justify-content:space-between;'
                  f'align-items:center;gap:8px"><div><div style="font-size:17px;font-weight:700">{e(a["label"])}</div>'
                  f'<div class="note">{e(a["desc"])}{(" &middot; " + counts) if counts else ""}</div></div>'
                  f'<div style="display:flex;align-items:center;gap:8px"><div style="font-size:24px;font-weight:800">{_pct(a["pct"])}</div>'
                  f'<span class="chev">&#9662;</span></div></div></summary>{rows}</details>')
    cards += '</div>'
    todo = sorted([t for t in m["techs"] if t["status"] != "ready" and t["scans"]], key=lambda t: -(t["scans"] * (4 - t["points"])))
    nxt = ('<div class="card"><div style="font-weight:700;margin-bottom:.2rem">Biggest gains next</div>'
           + ("".join(f'<div>&bull; {e(t["label"])}: {e(_reason(t))}</div>' for t in todo[:5]) or "<div>Nothing open.</div>")
           + '</div>')
    det = ('<details class="card"><summary style="cursor:pointer;font-weight:600">Details: first seen, average grade, fixes made</summary>'
           '<table><tr><th>Part</th><th>Technology</th><th>First seen</th><th>Real scans</th><th>Apps</th><th>Avg grade</th>'
           '<th>Practice apps</th><th>Fixes made (change-list items)</th></tr>')
    names = dict((a, l) for a, l, _d in AREAS)
    for t in sorted(m["techs"], key=lambda t: (t["area"], -t["scans"])):
        avg = "–" if t["avg"] is None else "FDCBA"[int(round(t["avg"]))]
        det += (f'<tr><td>{e(names[t["area"]])}</td><td>{e(t["label"])}</td><td>{e(t["first"] or "–")}</td><td>{t["scans"]}</td>'
                f'<td>{t["apps"]}</td><td>{avg}</td><td class="note">{e(t["practice"] or "none yet")}</td>'
                f'<td class="note">{e(t["fixes"] or "–")}</td></tr>')
    det += '</table><div style="font-weight:600;margin-top:.8rem">When each first turned up</div><table>'
    det += "".join(f'<tr><td>{e(d)}</td><td>{e(lbl)}</td><td class="note">{e(area)}</td></tr>' for d, lbl, area in m["timeline"])
    det += (f'</table><div class="note" style="margin-top:.4rem">{m["real_scans"]} real scans read; {m["unmatched"]} had a stack '
            'Verilay could not place in any part.</div></details>')
    return head + cards + nxt + det


PAGE_CSS = (".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;align-items:start}"
            ".area summary{cursor:pointer;list-style:none}.area summary::-webkit-details-marker{display:none}"
            ".chev{color:#6b6966;font-size:14px;transition:transform .15s}.area[open] .chev{transform:rotate(180deg)}"
            ".area .row{display:flex;gap:10px;align-items:flex-start;padding:.45rem 0;border-top:.5px solid #e5e3dc}"
            ".area .row:first-of-type{margin-top:.5rem}"
            ".pill{flex-shrink:0;font-size:12px;font-weight:600;padding:2px 8px;border-radius:20px;white-space:nowrap}")
