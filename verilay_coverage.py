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

LATEST_CHECK = {"date": "30 Nov 2026", "apps": 32, "found": "38 of 38", "fully_right": "62 of 64", "false_alarms": "2 of 42"}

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
               "tailwind css", "jquery", "bootstrap", "leaflet", "astro", "nuxt", "remix", "shadcn", "three.js", "typescript", "javascript",
               "tanstack", "tanstack start", "tanstack router"],   # Lovable apps since 13 May 2026 use TanStack Start
     "practice": "most practice apps", "tested": True, "fixes": "13, 21, 22, 26, 45, 57, 65, 68", "open": ""},
    {"key": "phone", "area": "frontend", "label": "Phone apps (Flutter, Android, iOS, React Native)",
     "match": ["flutter", "dart", "kotlin", "android", "swift", "swiftui", "ios", "react native", "expo", "capacitor", "webview"],
     "practice": "", "tested": False, "fixes": "58, 62", "open": ""},
    # Back end
    {"key": "node", "area": "backend", "label": "Node.js (Express, NestJS…)",
     "match": ["node", "node.js", "express", "nestjs", "fastify", "koa", "hono", "deno", "bun"],
     "practice": "apps 01, 02, 09-13, 16-24", "tested": True, "fixes": "9 Nov one problem counted once, 21, 55", "open": ""},
    {"key": "nextjs_server", "area": "backend", "label": "Next.js server code (server actions, API routes)",
     "match": ["next.js", "nextjs", "next.js app router", "server actions"],
     "practice": "apps 27, 28 (30 Nov)", "tested": True, "fixes": "", "open": ""},
    {"key": "python", "area": "backend", "label": "Python (FastAPI, Flask, Django)",
     "match": ["python", "flask", "fastapi", "django", "gunicorn", "uvicorn", "pydantic", "streamlit", "gradio"],
     "practice": "app 25 (30 Nov)", "tested": True, "fixes": "17, 70", "open": ""},
    {"key": "php", "area": "backend", "label": "PHP (Laravel, CodeIgniter, WordPress)",
     "match": ["php", "laravel", "codeigniter", "wordpress", "symfony", "drupal"],
     "practice": "app 26 (30 Nov), DVWA", "tested": True, "fixes": "67", "open": ""},
    {"key": "serverless", "area": "backend", "label": "Cloud functions (Firebase, Supabase Edge)",
     "match": ["firebase-functions", "firebase functions", "cloud functions", "edge functions", "supabase edge functions"],
     "practice": "apps 15, 29, 30", "tested": True, "fixes": "44, 66, 67", "open": ""},
    {"key": "other_backend", "area": "backend", "label": "Java, C#, Go, Ruby and others",
     "match": ["java", "spring", "spring boot", "c#", ".net", "asp.net", "go", "golang", "gin", "ruby", "rails", "rust", "elixir"],
     "practice": "", "tested": False, "fixes": "", "open": ""},
    # Database
    {"key": "supabase_db", "area": "database", "label": "Supabase (incl. Bolt Database, built on it)", "match": ["supabase", "bolt database"],
     "practice": "apps 07, 08", "tested": True, "fixes": "row-rules note (8 Nov), 30", "open": ""},
    {"key": "firebase_db", "area": "database", "label": "Firebase (Firestore)", "match": ["firestore", "cloud firestore", "firebase"],
     "practice": "apps 06, 15", "tested": True, "fixes": "44", "open": ""},
    {"key": "sql", "area": "database", "label": "Own SQL database (Postgres, MySQL, SQLite)",
     "match": ["postgres", "postgresql", "mysql", "mariadb", "sqlite", "sqlalchemy", "prisma", "drizzle", "sequelize", "knex", "pdo",
               "neon", "replit database"],
     "practice": "apps 12, 17-26", "tested": True, "fixes": "12 Nov injection checks", "open": ""},
    {"key": "base44_db", "area": "database", "label": "Base44 entities (its own data platform)", "match": ["base44", "base44 entities"],
     "practice": "apps 31, 32 (30 Nov)", "tested": True, "fixes": "7 (named in fix prompts), 72 (rules read as facts)",
     "open": ""},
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
     "match": ["clerk", "auth0", "nextauth", "next-auth", "auth.js", "kinde", "cognito", "okta", "lucia", "replit auth"],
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
    scan_keys = []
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
        scan_keys.append((r, keys))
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
            "timeline": timeline, "builders": _by_builder(scan_keys, {t["key"]: t["points"] for t in techs}, {t["key"]: t["label"] for t in techs})}


# ── By AI builder (30 Nov 2026, step 1 of PLATFORM-COVERAGE-PLAN.md) ───────────────────────────────────────────────
# Each scan's "Built with" (free text from the scan) is grouped into one platform. A platform's readiness = the average,
# over its real scans, of how ready Verilay is for the technologies that scan used (no stack recognised = 0), so it
# follows real use by itself. "usual" and "gap" are hand-kept from each platform's own docs (confirmed 30 Nov 2026).
PLATFORMS = [
    {"key": "lovable", "label": "Lovable", "words": ["lovable"],
     "usual": "React + Vite (apps made before 13 May 2026) or TanStack Start (newer, renders on the server); built-in backend "
              "(managed Postgres, login, storage, functions) or your own Supabase",
     "gap": "newer server-rendered apps and the built-in backend have no practice app",
     "source": "docs.lovable.dev"},
    {"key": "bolt", "label": "Bolt", "words": ["bolt", "bolt.new", "stackblitz"],
     "usual": "React/Vite or Next.js; Bolt Database (built on Supabase) or your own Supabase; Supabase sign-in; server functions",
     "gap": "none known: Supabase database, sign-in and server functions are all practised (apps 07, 08, 29, 30)", "source": "support.bolt.new"},
    {"key": "v0", "label": "v0 (Vercel)", "words": ["v0", "v0.dev", "v0.app", "vercel v0"],
     "usual": "Next.js (server actions, API routes); Supabase or Neon; Supabase Auth, Clerk or NextAuth",
     "gap": "login services (Clerk, NextAuth) have no practice app yet; Next.js server code is practised (apps 27, 28)", "source": "vercel.com/docs/integrations"},
    {"key": "replit", "label": "Replit", "words": ["replit"],
     "usual": "React or plain web + Node/Express or Python; managed Postgres (Neon); Replit Auth or Clerk",
     "gap": "Replit Auth / Clerk have no practice app", "source": "docs.replit.com"},
    {"key": "base44", "label": "Base44", "words": ["base44"],
     "usual": "React on Base44's platform; data in 'entities' with row and field rules (base44/entities/*.jsonc); "
              "backend functions (a service role there skips every rule)",
     "gap": "access rules now read as facts (item 72): open rules found, safe apps graded fairly; service-role functions not yet practised", "source": "docs.base44.com"},
    {"key": "firebase_studio", "label": "Firebase Studio", "words": ["firebase studio", "project idx", "idx"],
     "usual": "Next.js only; Cloud Firestore + Firebase Authentication; Firebase App Hosting",
     "gap": "none known: Next.js server code (apps 27, 28) and Firebase (06, 15) are practised", "source": "firebase.google.com/docs/studio"},
    {"key": "ai_studio", "label": "Google AI Studio", "words": ["ai studio", "google ai studio", "gemini canvas"],
     "usual": "React front end + Node.js server (Gemini key on the server since 14 May 2026); Cloud Run; or a native Android app",
     "gap": "older apps with the key in the browser are covered (app 05); the Node server pattern has no practice app",
     "source": "ai.google.dev/gemini-api/docs/aistudio-build-mode"},
    {"key": "rork", "label": "Rork", "words": ["rork"],
     "usual": "new apps: native Swift, Kotlin or web (Expo/React Native for older projects); Rork Cloud, Supabase or Firebase",
     "gap": "phone apps have no practice app", "source": "docs.rork.com"},
    {"key": "flutterflow", "label": "FlutterFlow", "words": ["flutterflow"],
     "usual": "Flutter; Firebase or Supabase (Supabase Edge Functions can have 'Verify JWT' switched off)",
     "gap": "phone apps have no practice app; its Supabase functions are practised (apps 29, 30)", "source": "docs.flutterflow.io"},
    {"key": "ai_editor", "label": "AI code editors (Cursor, Windsurf, Claude Code, Copilot)",
     "words": ["cursor", "windsurf", "claude code", "claude", "copilot", "codex", "cline", "aider"],
     "usual": "anything; often Next.js + Supabase or Postgres + Clerk", "gap": "depends on the stack (see the parts above)",
     "source": ""},
    {"key": "other_builder", "label": "Other AI builders", "words": ["bubble", "create.xyz", "anything", "a0", "softgen",
                                                                    "tempo", "same.new", "mocha", "emergent", "chatgpt", "gemini"],
     "usual": "varies", "gap": "not studied yet", "source": ""},
]


# Practice apps (accuracy check, eval/cases.md) built the way each builder builds. Moses (30 Nov): "add how many practice
# apps are there for each AI platform". Hand-kept: update when practice apps are added.
PRACTICE_APPS = {
    "lovable": ["07", "08", "29", "30"],          # React + Supabase database, sign-in and functions
    "bolt": ["07", "08", "29", "30"],             # Bolt Database is built on Supabase
    "v0": ["07", "08", "27", "28"],               # Next.js server code + Supabase
    "replit": ["09", "10", "11", "12", "13", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25"],  # Node/Express, Python
    "base44": ["31", "32"],
    "firebase_studio": ["06", "15", "27", "28"],  # Next.js + Firebase
    "ai_studio": ["04", "05"],                    # browser apps, Gemini key
    "rork": [],
    "flutterflow": ["29", "30"],                  # its Supabase functions
    "ai_editor": ["all"],                         # any stack: every practice app applies
    "other_builder": [],
}


def _practice_text(key):
    apps = PRACTICE_APPS.get(key, [])
    if apps == ["all"]:
        return "all of them (these tools build any kind of app)"
    if not apps:
        return "none yet"
    return f"{len(apps)} (" + ", ".join(apps) + ")"


def platform_of(built_with):
    """The platform key for a scan's "Built with" text, or "unknown"."""
    b = str(built_with or "").lower()
    if not b or b in ("unknown", "none", "n/a", "not sure", "hand-written", "manual"):
        return "unknown"
    for p in PLATFORMS:
        if _has([b], p["words"]):
            return p["key"]
    return "unknown"


def _by_builder(scan_keys, points, labels=None):
    labels = labels or {}
    acc = {p["key"]: {"scans": 0, "ready": 0.0, "grades": [], "first": None, "apps": set(), "pull": {}} for p in PLATFORMS}
    acc["unknown"] = {"scans": 0, "ready": 0.0, "grades": [], "first": None, "apps": set(), "pull": {}}
    for r, keys in scan_keys:
        k = platform_of(r.get("built"))
        a = acc[k]
        a["scans"] += 1
        # what keeps this scan below fully ready (a technology counts once per scan)
        weak = [x for x in dict.fromkeys(keys) if points.get(x, 0) < 4] if keys else ["__none__"]
        for x in weak:
            a["pull"][x] = a["pull"].get(x, 0) + 1
        a["apps"].add(str(r.get("repo") or "").lower())
        a["ready"] += (sum(points.get(x, 0) for x in keys) / (4 * len(keys))) if keys else 0.0
        g = _GRADE.get(str(r.get("score") or "")[:1].upper())
        if g is not None:
            a["grades"].append(g)
        day = str(r.get("created_at") or "")[:10]
        if day and (not a["first"] or day < a["first"]):
            a["first"] = day
    out = []
    for p in PLATFORMS + [{"key": "unknown", "label": "Not sure / built by hand", "usual": "Verilay couldn't tell the builder",
                           "gap": "", "source": ""}]:
        a = acc[p["key"]]
        pct = (a["ready"] / a["scans"] * 100) if a["scans"] else None
        pull = sorted(a["pull"].items(), key=lambda kv: (-kv[1], kv[0]))
        pull = [((labels.get(x, x.replace("new:", "")) if x != "__none__" else "stack Verilay couldn't recognise"), n)
                for x, n in pull]
        out.append(dict(p, scans=a["scans"], apps=len(a["apps"] - {""}), first=a["first"], pct=pct, pulling=pull,
                        practice_text=_practice_text(p["key"]),
                        avg=(sum(a["grades"]) / len(a["grades"])) if a["grades"] else None))
    seen = sorted([o for o in out if o["scans"]], key=lambda o: -o["scans"])
    return seen + [o for o in out if not o["scans"] and o["key"] != "unknown"]


_CACHE = {"at": 0.0, "map": None}


def load(sb, excluded=lambda repo: False, page=500, cap=20000):
    """Read every report (paged) and build the map; cached 10 minutes. None when the database can't be read."""
    if _CACHE["map"] is not None and _time.time() - _CACHE["at"] < 600:
        return _CACHE["map"]
    rows, start = [], 0
    try:
        while start < cap:
            part = (sb.table("reports").select("created_at,repo,score,built:data->>built_with,stack:data->stack,"
                                               "eval:data->>eval,deleted:data->>deleted")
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
    # By AI builder (step 1 of PLATFORM-COVERAGE-PLAN.md): one fold-out per platform, busiest first.
    bl = ""
    for b in m.get("builders") or []:
        st = "ready" if (b["pct"] or 0) >= 90 else ("partly" if (b["pct"] or 0) >= 50 else "not_yet")
        lab, bg, fg, dot = _PILL[st] if b["scans"] else ("No scans yet", "#F1EFE8", "#5F5E5A", "&#9898;")
        avg = "–" if b["avg"] is None else "FDCBA"[int(round(b["avg"]))]
        meta = (f'{b["scans"]} real scan{"" if b["scans"] == 1 else "s"} &middot; {b["apps"]} app{"" if b["apps"] == 1 else "s"} '
                f'&middot; avg grade {avg}') if b["scans"] else "not seen in real scans yet"
        src = f' <span class="note">(source: {e(b["source"])})</span>' if b.get("source") else ""
        bl += (f'<details class="card area"><summary><div style="display:flex;justify-content:space-between;align-items:center;gap:8px">'
               f'<div><div style="font-size:15px;font-weight:700">{e(b["label"])}</div><div class="note">{meta}</div></div>'
               f'<div style="display:flex;align-items:center;gap:8px"><span class="pill" style="background:{bg};color:{fg}">{dot} {lab}</span>'
               f'<div style="font-size:20px;font-weight:800">{_pct(b["pct"])}</div><span class="chev">&#9662;</span></div></div></summary>'
               f'<div class="row"><div><div><strong>Usually builds with:</strong> {e(b["usual"])}{src}</div>'
               f'<div style="margin-top:.2rem"><strong>Practice apps:</strong> {e(b.get("practice_text", ""))}</div>'
               + (f'<div style="margin-top:.2rem"><strong>Pulling it down:</strong> '
                  + e(", ".join(f"{lbl} ({n} scan{'' if n == 1 else 's'})" for lbl, n in b["pulling"][:4])) + '</div>'
                  if b.get("pulling") else (f'<div style="margin-top:.2rem"><strong>Pulling it down:</strong> nothing: every '
                                            'technology its scans used is Ready</div>' if b["scans"] else ""))
               + (f'<div style="margin-top:.2rem"><strong>Verilay\'s gap:</strong> {e(b["gap"])}</div>' if b.get("gap") else "")
               + '</div></div></details>')
    builders = ('<h2 style="margin-top:1.4rem">By AI builder</h2>'
                '<div class="note" style="margin-bottom:.4rem">How ready Verilay is for apps made with each builder, from the '
                'technologies those real scans used. <strong>What it means for you:</strong> on a &#128308; Not yet builder, a scan '
                'can miss or misjudge things because Verilay has no practice app for that kind of app yet: expected, and the next '
                'thing to build. A mistake on a &#128994; Ready builder is a real bug to fix.</div>'
                + (bl or '<div class="card">No real scans yet.</div>'))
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
    return head + cards + builders + nxt + det


PAGE_CSS = (".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;align-items:start}"
            ".area summary{cursor:pointer;list-style:none}.area summary::-webkit-details-marker{display:none}"
            ".chev{color:#6b6966;font-size:14px;transition:transform .15s}.area[open] .chev{transform:rotate(180deg)}"
            ".area .row{display:flex;gap:10px;align-items:flex-start;padding:.45rem 0;border-top:.5px solid #e5e3dc}"
            ".area .row:first-of-type{margin-top:.5rem}"
            ".pill{flex-shrink:0;font-size:12px;font-weight:600;padding:2px 8px;border-radius:20px;white-space:nowrap}")
