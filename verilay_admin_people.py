"""Who ran a scan (admin only, 1 Dec 2026, item 79).

On the admin "Latest scans" page a signed-in scan used to say only "signed in", so finding the person (for example
someone who left a rating) meant matching times on the Users page. This turns a scan's account id into its email,
says which lists the person chose to join (so nobody who said no gets an email), and links to all their scans.
Admin pages only; nothing here is ever shown to visitors, and nothing sends email.
"""
import html as _html


def lookup(accounts, waitlist, list_label):
    """{account id: (email, [lists they joined])}. accounts: [(email, joined, last sign-in, id)] from _accounts();
    waitlist: rows {email, source}; list_label: turns a source into a plain list name."""
    lists = {}
    for r in waitlist or []:
        em = str((r or {}).get("email") or "").strip().lower()
        if em:
            lab = list_label((r or {}).get("source") or "")
            if lab not in lists.setdefault(em, []):
                lists[em].append(lab)
    out = {}
    for acc in accounts or []:
        try:
            email, _joined, _last, uid = acc
        except (TypeError, ValueError):
            continue
        if uid:
            out[str(uid)] = (str(email or ""), lists.get(str(email or "").strip().lower(), []))
    return out


def load(sb, accounts_fn, list_label):
    """The lookup, read once per page view. {} when the accounts or lists can't be read (the page still works)."""
    try:
        accounts = accounts_fn() or []
        waitlist = (sb.table("waitlist").select("email,source").limit(5000).execute().data or []) if sb is not None else []
        return lookup(accounts, waitlist, list_label)
    except Exception as ex:
        print(f"[admin people] lookup skipped: {type(ex).__name__}", flush=True)
        return {}


def signed_in_html(uid, people):
    """The Notes text for a signed-in scan: the email (linking to all their scans) and whether they agreed to emails."""
    e = _html.escape
    who = (people or {}).get(str(uid or ""))
    if not who:
        return "signed in"
    email, labs = who
    ok = ('<span style="color:#085041">OK to email about: ' + e("; ".join(labs)) + '</span>') if labs else \
         '<span style="color:#A32D2D">no emails except about their own scans</span>'
    return (f'signed in: <a href="/admin/scans?user={e(str(uid))}" title="See all their scans">{e(email)}</a> ({ok})')


def filter_rows(rows, uid):
    """Only this person's scans (from the rows already read)."""
    return [r for r in rows or [] if str((r or {}).get("user_id") or "") == str(uid or "")]


def filter_banner(uid, people, shown):
    e = _html.escape
    who = (people or {}).get(str(uid or ""))
    name = who[0] if who else "this account"
    return (f'<div class="card" style="background:#EEEDFE">Showing <b>{shown}</b> scan{"" if shown == 1 else "s"} by '
            f'<b>{e(name)}</b> among the newest reports. <a href="/admin/scans">Show everyone</a></div>')
