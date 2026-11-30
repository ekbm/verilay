"""Base44 access rules, read as facts (30 Nov 2026, change-list item 72; step 3 of PLATFORM-COVERAGE-PLAN.md).

Why: a Base44 app with exactly the right rule ("read": {"created_by": "{{user.email}}"}) was called critical in both
accuracy-check scans (practice app 32): the AI saw a page calling PatientNote.list() with no filter and said access
"rests entirely on Base44 enforcing these rules". Base44 does enforce them, on its servers (docs.base44.com, entity
security): a denied list() simply returns fewer records. So, like the key scanner, this reads the rule files with fixed
code and hands the AI the facts.

What it reads: entity schemas in base44/entities/*.json (the documented default folder; .jsonc tolerated). Each entity's
"rls" block has create / read / update / delete, each true (all users), false (nobody) or a condition such as
{"created_by": "{{user.email}}"}. A missing key: create and read are allowed for all users; update and delete follow the
read rule if there is one, otherwise all users (the docs' defaults).

What it reports:
- a FACT per entity: who can read, change and delete its records, and that Base44 enforces it on the server.
- a PROBLEM when an entity that holds personal details (names, contact details, health, money, notes...) can be read by
  every user (read true or missing).
- a PROBLEM when a backend function uses base44.asServiceRole (which skips every rule) with no sign-in check in the same
  file (base44.auth.me() or similar).
No AI, no network. Kept in its own file per the no-bloat guardrail; app.py only calls prompt_block().
"""
import json
import re

_ENTITY_FILE = re.compile(r"(?:^|/)base44/entities/([^/]+)\.jsonc?$", re.I)
_FUNCTION_FILE = re.compile(r"(?:^|/)(?:base44/)?functions/.+\.(?:js|ts|mjs)$", re.I)
_PERSONAL = re.compile(r"(?i)(name|email|phone|mobile|address|birth|dob|age|gender|health|diagnos|medical|patient|client|"
                       r"symptom|medication|therapy|session|note|salary|income|bank|card|passport|licen[cs]e|tax|ssn|"
                       r"social_security|national_id|location|lat|lng|message|private)")
_SIGN_IN_CHECK = re.compile(r"auth\.me\(|auth\.isAuthenticated\(|getUser\(|currentUser|requireUser|user\s*=\s*await")
_OPS = ("create", "read", "update", "delete")


def _strip_comments(text):
    out, i, n, in_str, esc = [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _rule_words(rule):
    if rule is True:
        return "every signed-in user"
    if rule is False:
        return "nobody (blocked)"
    if isinstance(rule, dict):
        s = json.dumps(rule)
        if "created_by" in s and "{{user." in s and "$or" not in s and "user_condition" not in s:
            return "only the person who created the record"
        if "user_condition" in s and '"role"' in s and "created_by" not in s:
            return "only users with a given role (" + s[:80] + ")"
        return "users matching the condition " + s[:120]
    return "every signed-in user (no rule set)"


def _effective(rls):
    rls = rls if isinstance(rls, dict) else {}
    read = rls.get("read", True)
    eff = {"create": rls.get("create", True), "read": read}
    for op in ("update", "delete"):
        eff[op] = rls[op] if op in rls else (read if "read" in rls else True)
    return eff


def check(files):
    """{"entities": [...], "problems": [...]} for the app's Base44 files; empty lists when it isn't a Base44 app."""
    entities, problems = [], []
    for path, text in (files or {}).items():
        if not isinstance(text, str):
            continue
        p = str(path).replace("\\", "/")
        m = _ENTITY_FILE.search(p)
        if m:
            try:
                schema = json.loads(_strip_comments(text))
            except (ValueError, TypeError):
                continue
            if not isinstance(schema, dict):
                continue
            name = str(schema.get("name") or m.group(1))[:60]
            fields = [k for k in (schema.get("properties") or {}) if isinstance(k, str)]
            eff = _effective(schema.get("rls"))
            personal = [f for f in fields if _PERSONAL.search(f)]
            entities.append({"name": name, "file": p, "rules": eff, "personal": personal[:8]})
            if eff["read"] is True and personal:
                problems.append({"severity": "critical", "file": p, "entity": name,
                                 "text": (f"{name} holds personal details ({', '.join(personal[:5])}) and its read rule lets "
                                          f"every signed-in user read every {name} record"
                                          + (" (no read rule is set, and Base44 then allows all users)"
                                             if "read" not in (schema.get("rls") or {}) else "") + ".")})
        elif _FUNCTION_FILE.search(p) and "asServiceRole" in text and not _SIGN_IN_CHECK.search(text):
            problems.append({"severity": "warning", "file": p, "entity": "",
                             "text": ("This backend function uses base44.asServiceRole, which skips every access rule, and "
                                      "doesn't check who is signed in first, so anyone who can call it reaches every record.")})
    return {"entities": entities[:40], "problems": problems[:20]}


def prompt_block(files):
    """Facts for the AI prompt ("" when the app has no Base44 entity files)."""
    r = check(files)
    if not r["entities"] and not r["problems"]:
        return ""
    lines = ["", "", "CONFIRMED BASE44 ACCESS RULES (read by Verilay from the app's base44/entities files with fixed code; "
             "these are FACTS). Base44 enforces each entity's rules on its own servers for every request from the app: "
             "a list() or filter() call only ever returns the records the signed-in person is allowed to read, and a "
             "blocked create or update is refused. So a page that calls list() with no filter of its own is NOT an "
             "access problem when the entity's read rule limits who can read; do not report it as one, and do not say "
             "the rules are missing, unseen or unverified. Base44 fills in created_by itself (the app can't fake it), so "
             "'create: every signed-in user' is the normal setting for records people add for themselves, not a problem."]
    for e in r["entities"]:
        rl = e["rules"]
        lines.append(f"- {e['name']} ({e['file']}): read: {_rule_words(rl['read'])}; create: {_rule_words(rl['create'])}; "
                     f"update: {_rule_words(rl['update'])}; delete: {_rule_words(rl['delete'])}.")
    if r["problems"]:
        lines.append("CONFIRMED PROBLEMS in these rules (report each at the level given, in plain English):")
        for pb in r["problems"]:
            lines.append(f"- [{pb['severity'].upper()}] {pb['file']}: {pb['text']}")
    else:
        lines.append("No problem was found in these rules.")
    return "\n".join(lines) + "\n\n"
