"""verilay_private_deep.py - the deep scan of a PRIVATE GitHub repository (change-list item 91, 15 Dec 2026).

Behind the switch VERILAY_PRIVATE_DEEP: "0" off (default), "admin" only a signed-in admin, "1" everyone.

It reuses the private-repository connect flow (verilay_private.py + verilay_ghapp.py) and changes nothing in the deep-scan
engine. The flow:
  /deep-scan "Private repository?" -> /github/connect?for=deep (sign-in, read-only GitHub app, ONE repository)
  /github/pick   -> remember_pick(): this browser picked this repository for a deep scan (60 minutes, never shared)
  /checkout      -> a repository GitHub does not show publicly is accepted ONLY when it is this browser's pick
  /deep/<o>/<r>/start -> open_access(): a one-hour read-only key for that ONE repository, marked for this repository's job
  the job's first read (deep_fetch_all_files in app.py) -> read(): takes the key once, reads every file once, then
                       REMOVES Verilay's installation straight away, whatever happened
  save_report_data -> the report is saved private (owner-only, never cached, in the directory or in monitoring; shorter expiry)

Re-scans (included for 30 days) connect again each time: access is removed after every read.

Rules: nothing secret is logged or shown; every failure removes access (fail closed); a pick or a key is used once.
"""
import os
import threading
import time

import verilay_ghapp as gh

SWITCH = "VERILAY_PRIVATE_DEEP"
PICK_MAX_AGE = 60 * 60         # connect -> pay at Stripe -> start: an hour is plenty
MARK_SECONDS = 15 * 60         # start -> the job's first read takes seconds; a mark never outlives this

NOT_CONNECTED = ("This repository is private, so Verilay needs your permission to read it each time. "
                 "Connect GitHub (read-only, this one repository), then start the deep scan.")
READ_FAILED = ("Verilay couldn't read your private repository, so nothing was counted against your scans. "
               "Its access has been removed. Connect GitHub again and start the deep scan once more.")

_marks = {}
_lock = threading.Lock()
_local = threading.local()


def mode():
    v = os.getenv(SWITCH, "0").strip().lower()
    if v in ("1", "open", "on", "true", "yes"):
        return "open"
    return "admin" if v == "admin" else "off"


def allowed(is_admin=False):
    """May this visitor use the private deep scan right now?"""
    m = mode()
    if m == "off" or not gh.configured():
        return False
    return True if m == "open" else bool(is_admin)


def _key(repo):
    return str(repo or "").strip().lower()


# ── the pick, kept in this browser's signed session ─────────────────────────

def remember_pick(session, repo, installation_id, account_hash):
    session["gh_deep"] = {"repo": str(repo), "inst": int(installation_id), "uh": account_hash, "t": time.time()}


def pick_for(session, repo, is_admin=False):
    """The fresh pick for exactly this repository, or None. Off switch = never."""
    if not allowed(is_admin):
        return None
    p = session.get("gh_deep")
    if not (isinstance(p, dict) and isinstance(p.get("t"), (int, float)) and isinstance(p.get("inst"), int)):
        return None
    if not 0 <= time.time() - p["t"] <= PICK_MAX_AGE or _key(p.get("repo")) != _key(repo):
        return None
    return p


def remove_access(installation_id):
    """Remove Verilay's GitHub installation. Never raises."""
    try:
        ok = gh.delete_installation(installation_id)
        print(f"[private-deep] access removed: {'yes' if ok else 'NOT CONFIRMED'}", flush=True)
        return bool(ok)
    except Exception:
        print("[private-deep] access removal failed", flush=True)
        return False


def _drop_stale(now):
    stale = [k for k, m in _marks.items() if m["exp"] <= now]
    for k in stale:
        m = _marks.pop(k)
        m["token"] = None
        remove_access(m["inst"])       # a key minted but never used: its access goes too


def open_access(session, repo, pick):
    """In the start request: mint a one-hour read-only key for this ONE repository and mark it for this repository's job.
    The pick is used up. Returns None when ready, else the message to show (access already removed)."""
    session.pop("gh_deep", None)                         # single use: a refresh or a second tab cannot repeat it
    inst = pick["inst"]
    owner, _, name = str(repo).partition("/")
    try:
        token = gh.installation_token(inst, name)
    except Exception as e:
        detail = getattr(e, "detail", "") or type(e).__name__
        print(f"[private-deep] key refused: {detail}", flush=True)
        remove_access(inst)
        return READ_FAILED
    now = time.time()
    with _lock:
        _drop_stale(now)
        old = _marks.pop(_key(repo), None)
        if old:
            remove_access(old["inst"])
        _marks[_key(repo)] = {"token": token, "inst": inst, "exp": now + MARK_SECONDS}
    return None


def _take(repo):
    with _lock:
        _drop_stale(time.time())
        return _marks.pop(_key(repo), None)


# ── the job's read ──────────────────────────────────────────────────────────

def read(owner, name, fetch_tarball):
    """Called first by the deep job's read. Returns every file when this repository was opened for a private deep scan,
    or None when it was not (the normal public read goes ahead). Access is removed after the read, whatever happened."""
    _local.private = False
    m = _take(f"{owner}/{name}")
    if not m:
        return None
    token, m["token"] = m["token"], None
    try:
        files = fetch_tarball(owner, name, token)
    except ValueError:
        raise                                          # already a plain message (e.g. archive too large)
    except Exception as e:
        print(f"[private-deep] read failed: {type(e).__name__}", flush=True)
        raise ValueError(READ_FAILED)
    finally:
        token = None
        remove_access(m["inst"])
    _local.private = True
    return files


def mark_report(data):
    """In save_report_data, on the job's own thread: a report from a private read is private to its owner."""
    if isinstance(data, dict) and data.get("is_deep_scan") and getattr(_local, "private", False):
        data["private"] = True
        data["owner_only"] = True
        _local.private = False
    return data


# ── wording for the pages ───────────────────────────────────────────────────

def connect_link():
    return "/github/connect?for=deep"


def intro_html(private_days):
    """The 'limits' part of the connect page, for a deep scan instead of the free beta."""
    return ('<h2 style="font-size:16px;margin:1.25rem 0 .4rem">For your deep scan</h2>'
            '<ul style="margin:0 0 .75rem 1.2rem;font-size:14px;color:#4a4846;line-height:1.65">'
            '<li>After you choose the repository, you pay for the deep scan (or start it, if you already have one for this app).</li>'
            '<li><strong>Re-scans of this app are included for 30 days.</strong> Each one asks you to connect again, because '
            'Verilay removes its access after every read.</li>'
            f'<li>The report is private to your account and removed after {int(private_days)} days.</li>'
            '<li>It is a <strong>review of your code</strong>, not a penetration test, and not a guarantee that an app is secure. '
            'It can miss things and can be wrong.</li></ul>')


def cancel_access(repo):
    """The start failed before the job could read: drop the key and remove access now. Never raises."""
    try:
        m = _take(repo)
        if m:
            m["token"] = None
            remove_access(m["inst"])
    except Exception:
        pass


class access_released_on_error:
    """`with access_released_on_error(repo, pick):` around starting the job: on any error, access is removed now."""
    def __init__(self, repo, pick):
        self.repo, self.pick = repo, pick

    def __enter__(self):
        return self

    def __exit__(self, kind, value, tb):
        if kind is not None and self.pick:
            cancel_access(self.repo)
        return False


_TAB = ('border:0.5px solid #AFA9EC;border-radius:10px;padding:.55rem .9rem;font:inherit;font-size:14px;font-weight:600;'
        'cursor:pointer;flex:1;background:#fff;color:#3C3489')


def _choice_html():
    """Two clear choices at the top of the deep-scan form, like the free scan's tabs (Moses, 15 Dec 2026).
    'Private' hides the address box and the pay button and shows a Connect GitHub button instead. Without script the
    choices stay below the form and the Connect button still works."""
    return (
        '<div id="dp-choice" role="tablist" aria-label="Which kind of repository?" style="display:flex;gap:8px;margin:0 0 1rem">'
        f'<button type="button" role="tab" data-k="pub" aria-selected="true" style="{_TAB}">Public GitHub repo</button>'
        f'<button type="button" role="tab" data-k="priv" aria-selected="false" style="{_TAB}">Private GitHub repo</button></div>'
        '<div id="dp-priv" style="display:none">'
        '<p style="font-size:14px;margin:0 0 .6rem">Connect your private repository with GitHub first: <strong>read-only, one '
        'repository</strong>. You sign in with your email, choose the repository on GitHub, then come back here to pay.</p>'
        '<ul style="margin:0 0 1rem 1.2rem;font-size:13.5px;color:#4a4846;line-height:1.6">'
        '<li>Verilay reads your code once for each scan, then removes its own access.</li>'
        '<li>The report is private to your account. We keep the report, never your code.</li></ul>'
        f'<a class="btn" href="{connect_link()}">Connect GitHub</a></div>'
        '<script>(function(){var f=document.querySelector(\'form[action="/checkout"]\'),t=document.getElementById("dp-choice"),'
        'pv=document.getElementById("dp-priv");if(!f||!t||!pv)return;f.insertBefore(t,f.firstChild);f.insertBefore(pv,t.nextSibling);'
        'function show(k){var hide=[f.querySelector("label[for=repo]"),f.querySelector("#repo"),f.querySelector("p.note"),f.querySelector("button[type=submit]")];'
        't.querySelectorAll("button").forEach(function(b){var on=b.getAttribute("data-k")===k;'
        'b.setAttribute("aria-selected",on?"true":"false");b.style.background=on?"#534AB7":"#fff";b.style.color=on?"#fff":"#3C3489";});'
        'pv.style.display=k==="priv"?"block":"none";hide.forEach(function(e){if(e)e.style.display=k==="priv"?"none":"";});}'
        't.addEventListener("click",function(e){var b=e.target.closest("button[data-k]");if(b)show(b.getAttribute("data-k"));});'
        'function go(){show(location.hash==="#private"?"priv":"pub");}'
        'if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",go);else go();})();</script>')


def landing_bits(session, private_repo, is_admin, esc):
    """(input value attribute, the repository rule, the extra html) for the deep-scan form."""
    repo = str(private_repo or "")[:200]
    if repo and pick_for(session, repo, is_admin):
        return (f' value="{esc(repo)}" readonly', "Your private repository is connected.",
                f'<p class="note" style="margin:.25rem 0 1rem;color:#3C3489"><strong>Connected: {esc(repo)}</strong> (private, '
                'read-only). Verilay reads it once when you start the scan, then removes its own access. '
                '<a href="/deep-scan#start">Use a public repo instead</a></p>')
    if allowed(is_admin):
        return "", "It must be a public GitHub repo.", _choice_html()
    return "", "It must be a public GitHub repo.", ""


def start_form_html(session, owner, repo, full, is_admin, public_repo_error, esc):
    """The start button, or a 'Connect GitHub' button for a private repository this browser has not connected."""
    form = (f'<form method="POST" action="/deep/{esc(owner)}/{esc(repo)}/start">'
            '<button class="btn" type="submit">Start the deep scan</button></form>')
    if is_admin or not allowed(is_admin) or pick_for(session, full) or not public_repo_error(full):
        return form
    return f'<p>{esc(NOT_CONNECTED)}</p><a class="btn" href="{connect_link()}">Connect GitHub</a>'


def refusal_html(title, message, esc):
    return (f'<h1>{esc(title)}</h1><p>{esc(message)}</p>'
            f'<p><a class="btn" href="{connect_link()}">Connect GitHub</a></p>')
