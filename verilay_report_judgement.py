"""Three report rules from two real scans on 6 Dec 2026, kept out of app.py (the no-bloat rule).

1. Packages Verilay can't read are "Not checked", never "passing". A C# app's report said "No dependency check was
   available" under Libraries, marked passing, and the admin list said "6 of 6 areas checked". (C# project files are now
   read by verilay_osv_check; other package lists it can't read yet are listed in UNSUPPORTED_MANIFESTS.)
2. A privacy or consent switch that the page itself says isn't connected to any tracking is a note, not a warning: nothing
   is hidden from visitors. (A simple front-end site got a B instead of an A for this alone.)
3. In an app with user accounts, "anyone can change or delete X without signing in" is critical, not a warning. An open
   catalogue is fine in a tutorial, but once there are accounts, open edit/delete lets anyone wipe or alter shared data.
   Public-on-purpose features (comment walls, guestbooks: item 67b) are never raised, and adding/posting alone isn't.
"""
import re

# ---------------------------------------------------------------- 1. packages not checked

NOT_CHECKED_DETAIL = ("Your app lists its packages in {what}, which Verilay can't check yet, so known security problems in "
                      "those packages weren't looked for. Ask your AI builder to check them for known vulnerabilities.")


def mark_libraries_not_checked(s3, osv_checked, files):
    """When the package check read nothing but the app has a package list it can't read, the Libraries area is
    "Not checked" (so the grade and the "areas checked" count are honest). Never raises; returns s3."""
    try:
        if osv_checked or not isinstance(s3, dict):
            return s3
        import verilay_osv_check as _osv
        what = _osv.unsupported_manifests(files or {})
        if not what:
            return s3
        for layer in s3.get("layers") or []:
            if isinstance(layer, dict) and layer.get("name") == "Libraries":
                detail = NOT_CHECKED_DETAIL.format(what=", ".join(what))
                layer["status"] = "not_checked"
                layer["packages_not_checked"] = what
                layer.setdefault("expert", {})
                layer["expert"]["summary"] = "Not checked: Verilay can't read this app's package list yet."
                layer["expert"]["findings"] = [{"severity": "not_checked", "title": "Packages not checked", "detail": detail,
                                                "file": "", "why_it_matters": "Outdated packages are a common way apps get broken into."}]
                learner = layer.setdefault("learner", {})
                learner["findings_plain"] = [{"plain_title": "Packages not checked", "plain_detail": detail,
                                              "action": "Ask your AI builder to list your packages and check each for known security problems."}]
        return s3
    except Exception:
        return s3


# ---------------------------------------------------------------- 2. decorative consent switches, disclosed

_CONSENT = re.compile(r"(?i)\b(?:consent|privacy|cookie|tracking|analytics)\b.{0,40}\b(?:switch|switches|toggle|toggles|choices?|"
                      r"settings?|preferences?|banner|options?)\b|\b(?:switch|switches|toggle|toggles|choices?|settings?|preferences?)"
                      r"\b.{0,40}\b(?:consent|privacy|cookie|tracking|analytics)\b")
_NOT_WIRED = re.compile(r"(?i)\bnot (?:connected|wired|linked)\b|\bno (?:real |actual )?(?:tracking|analytics)\b|"
                        r"\b(?:do|does|don't|doesn't) not? ?(?:independently )?(?:activate|control|enable|disable|turn)")
_DISCLOSED = re.compile(r"(?i)\b(?:page|site|text|notice|modal|footer|policy)\b.{0,30}\b(?:states?|says|tells|explains|"
                        r"discloses?|notes)\b|\bstates? (?:that|they)\b")
DECORATIVE_NOTE = "The page itself says so, so visitors aren't misled: a note, not a problem."


def demote_disclosed_decorative(layers):
    for layer in layers or []:
        if not isinstance(layer, dict):
            continue
        fs = (layer.get("expert") or {}).get("findings") or []
        had = False
        for f in fs:
            if not (isinstance(f, dict) and f.get("severity") == "warning"):
                continue
            title, detail = str(f.get("title") or ""), str(f.get("detail") or "")
            text = title + " " + detail
            if _CONSENT.search(text) and _NOT_WIRED.search(text) and _DISCLOSED.search(detail):
                f["severity"] = "info"
                f["disclosed_decorative"] = True
                if DECORATIVE_NOTE not in detail:
                    f["detail"] = (detail.rstrip() + " " + DECORATIVE_NOTE).strip()
                had = True
        if had and not any(isinstance(f, dict) and f.get("severity") in ("critical", "warning") for f in fs):
            layer["status"] = "passing"
    return layers


# ---------------------------------------------------------------- 4. no critical for code Verilay couldn't see (7 Dec 2026)
# A Laravel app got a C for "Admin actions have no visible role check in the code shown": the finding itself said access
# "depends entirely on route middleware that was not included" (routes/web.php wasn't among the files read), while the app's
# IsAdmin middleware WAS read. A critical must rest on code Verilay saw. Such a finding becomes a warning with a plain note;
# its self-check (try it as a normal user) lets the person confirm.
_UNSEEN = re.compile(r"(?i)\bin the (?:code|files?) (?:shown|read|reviewed|provided)\b|\b(?:was|were|is|are) not "
                     r"(?:included|shown|read|reviewed|provided|visible)\b|\b(?:wasn't|weren't|isn't|aren't) (?:included|shown|read|"
                     r"reviewed|visible)\b|\bnot among the files\b|\bcould not (?:see|be seen|check)\b|"
                     r"\bcouldn't (?:see|check)\b|\bnot (?:in|part of) the (?:files|code) (?:read|reviewed|shown)\b")
UNSEEN_NOTE = "Verilay couldn't see where this is checked, so it isn't called critical. Use the test below to confirm."


def cap_unseen_criticals(layers):
    for layer in layers or []:
        if not isinstance(layer, dict):
            continue
        fs = (layer.get("expert") or {}).get("findings") or []
        had = False
        for f in fs:
            if not (isinstance(f, dict) and f.get("severity") == "critical"):
                continue
            title, detail = str(f.get("title") or ""), str(f.get("detail") or "")
            if _UNSEEN.search(title) or _UNSEEN.search(detail):
                f["severity"] = "warning"
                f["unseen_cap"] = True
                if UNSEEN_NOTE not in detail:
                    f["detail"] = (detail.rstrip() + " " + UNSEEN_NOTE).strip()
                had = True
        if had and not any(isinstance(f, dict) and f.get("severity") == "critical" for f in fs) and layer.get("status") == "critical":
            layer["status"] = "warning"
    return layers


# ---------------------------------------------------------------- 3. open change/delete in an app with accounts

_OPEN = re.compile(r"(?i)\b(?:anyone|anybody|any (?:visitor|caller|user))\b|\bwithout (?:any )?(?:signing|logging) in\b|"
                   r"\bopen to (?:anyone|everyone)\b|\bno (?:sign[- ]?in|login|authentication|auth) (?:check|required)?")
_CHANGE = re.compile(r"(?i)\b(?:delet\w*|edit\w*|chang\w*|modif\w*|wip\w*|alter\w*|overwrit\w*|remov\w*)\b")
_ACCOUNTS = re.compile(r"(?i)\buser accounts?\b|\baccounts?\b|\bsign[- ]?(?:in|up)\b|\blog ?in\b|\bregistration\b|\bmembers?\b|"
                       r"\busers?\b")
RAISED_NOTE = ("Your app has user accounts, so letting anyone change or delete shared data without signing in is serious.")


def raise_open_change_with_accounts(layers, step1=None):
    s1 = step1 or {}
    about = " ".join([str(s1.get("summary") or "")] + [str((x or {}).get("name", "")) + " " + str((x or {}).get("plain_english", ""))
                                                       for x in (s1.get("stack") or []) if isinstance(x, dict)])
    if not _ACCOUNTS.search(about):
        return layers
    for layer in layers or []:
        if not isinstance(layer, dict):
            continue
        for f in (layer.get("expert") or {}).get("findings") or []:
            if not (isinstance(f, dict) and f.get("severity") == "warning") or f.get("public_feature_cap") or f.get("self_cleared"):
                continue
            title = str(f.get("title") or "")
            if _OPEN.search(title) and _CHANGE.search(title):
                f["severity"] = "critical"
                f["raised_open_change"] = True
                detail = str(f.get("detail") or "")
                if RAISED_NOTE not in detail:
                    f["detail"] = (detail.rstrip() + " " + RAISED_NOTE).strip()
                layer["status"] = "critical"
    return layers
