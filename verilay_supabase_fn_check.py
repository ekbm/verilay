"""Supabase server functions read as facts (1 Dec 2026, change-list item 81).

Supabase server functions (supabase/functions/<name>/index.ts) are where apps from Lovable, Bolt and FlutterFlow do
things the browser must not: deleting an account, charging a card. Two facts decide whether one is safe, and both can
be read with fixed code:
- login checking: supabase/config.toml can switch it off per function ([functions.<name>] verify_jwt = false); it is on
  by default;
- the code itself: does it read the caller's login token and look up the signed-in user (auth.getUser), and does it use
  the full-access (service role) key only on that user's own records?
Using the service role key after confirming the user, on that user's own data only, is Supabase's normal pattern: for
example, deleting your own account needs auth.admin.deleteUser, which only the service role key can call.

Reports as PROBLEMS (fixed code, no AI): login checking off AND no signed-in user check in the code (anyone on the
internet can call it); the service role key used on an id taken from the request body with no user check.
Reports as FACTS: the safe pattern above, so the AI doesn't call the key itself a problem.
No AI, no network. Its own file per the no-bloat guardrail; app.py only calls prompt_block().
"""
import re

_FN_FILE = re.compile(r"(?:^|/)supabase/functions/([^/]+)/index\.(?:ts|js|mjs|tsx)$", re.I)
_CONFIG = re.compile(r"(?:^|/)supabase/config\.toml$", re.I)
_SERVICE_KEY = re.compile(r"SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY|service_role", re.I)
_GET_USER = re.compile(r"auth\.getUser\(|getClaims\(|verifyJWT\(|jwtVerify\(|jose\.|auth\.getSession\(")
_READS_TOKEN = re.compile(r"""headers\.get\(\s*["']authorization["']\s*\)|["']Authorization["']""", re.I)
_SCOPED = re.compile(r"""\.eq\(\s*["'][\w.]*(?:owner|user)[\w.]*["']\s*,\s*user\.id\s*\)|deleteUser\(\s*user\.id\s*\)|"""
                     r"""updateUserById\(\s*user\.id\b|\.eq\(\s*["']id["']\s*,\s*user\.id\s*\)""")
_BODY_ID = re.compile(r"""(?:req|request)\.json\(\)[\s\S]{0,200}?\b(?:user_id|userId|uid|account_id|owner_id)\b""")


def _verify_jwt_off(config_text):
    """{function name: False} for functions whose login checking is switched off in config.toml."""
    off, current = set(), None
    for line in (config_text or "").splitlines():
        s = line.strip()
        m = re.match(r"\[functions\.([^\]]+)\]", s)
        if m:
            current = m.group(1).strip().strip('"')
            continue
        if s.startswith("["):
            current = None
            continue
        m = re.match(r"verify_jwt\s*=\s*(true|false)", s, re.I)
        if current and m and m.group(1).lower() == "false":
            off.add(current)
    return off


def check(files):
    """{"functions": [...], "problems": [...]}; empty when the app has no Supabase functions."""
    files = files or {}
    config = next((t for p, t in files.items() if isinstance(t, str) and _CONFIG.search(str(p).replace("\\", "/"))), "")
    off = _verify_jwt_off(config)
    fns, problems = [], []
    for path, text in files.items():
        if not isinstance(text, str):
            continue
        p = str(path).replace("\\", "/")
        m = _FN_FILE.search(p)
        if not m:
            continue
        name = m.group(1)
        info = {"name": name, "file": p, "login_checking": name not in off,
                "checks_user": bool(_GET_USER.search(text) and _READS_TOKEN.search(text)),
                "service_key": bool(_SERVICE_KEY.search(text)), "scoped": bool(_SCOPED.search(text)),
                "id_from_body": bool(_BODY_ID.search(text))}
        fns.append(info)
        if not info["login_checking"] and not info["checks_user"]:
            problems.append({"severity": "critical", "file": p, "text":
                             f"The server function '{name}' has login checking switched off (verify_jwt = false in "
                             f"supabase/config.toml) and its code doesn't check who is signed in, so anyone on the internet "
                             f"can call it" + (" with the full-access key, on any record they name" if info["service_key"] else "") + "."})
        elif info["service_key"] and info["id_from_body"] and not info["checks_user"]:
            problems.append({"severity": "critical", "file": p, "text":
                             f"The server function '{name}' uses the full-access (service role) key on an id taken from the "
                             f"request, without checking who is signed in, so a caller can act on someone else's record."})
    return {"functions": fns[:30], "problems": problems[:20]}


def prompt_block(files):
    """Facts for the AI prompt ("" when there are no Supabase functions)."""
    r = check(files)
    if not r["functions"]:
        return ""
    lines = ["", "", "CONFIRMED SUPABASE SERVER FUNCTIONS (read by Verilay with fixed code from supabase/functions and "
             "supabase/config.toml; these are FACTS). Login checking (verify_jwt) is on unless config.toml switches it off. "
             "Using the full-access (service role) key inside a function AFTER confirming the signed-in user with "
             "auth.getUser, and only on that user's own records, is Supabase's normal, safe pattern (deleting your own "
             "account needs auth.admin.deleteUser, which only that key can call). Do not report the key's use itself as a "
             "problem when this pattern holds; do not call such a function critical."]
    for f in r["functions"]:
        safe = f["login_checking"] and f["checks_user"] and (f["scoped"] or not f["service_key"])
        lines.append(f"- {f['name']} ({f['file']}): login checking {'ON' if f['login_checking'] else 'OFF'}; "
                     f"{'checks' if f['checks_user'] else 'does NOT check'} who is signed in in its code; "
                     f"{'uses' if f['service_key'] else 'does not use'} the full-access key"
                     + ("; acts only on the signed-in user's own records" if f["scoped"] else "")
                     + (". This is the safe pattern." if safe else "."))
    if r["problems"]:
        lines.append("CONFIRMED PROBLEMS (report each at the level given, in plain English):")
        for pb in r["problems"]:
            lines.append(f"- [{pb['severity'].upper()}] {pb['file']}: {pb['text']}")
    return "\n".join(lines) + "\n\n"
