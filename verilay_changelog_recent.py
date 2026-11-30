"""Newest changelog entries for /changelog (from December 2026). Kept out of app.py so monthly entries never make it
grow. Entries are plain, user-facing and short: what changed for the user, never how, and nothing about plans.
Each entry is published only with Moses's yes. Newest first.
"""
import datetime as _dt

# (date shown, title, tags, paragraphs as HTML, publish-from date (UTC, so it appears with the 1 Dec price switch at 8am Perth))
ENTRIES = [
    ("December 1, 2026", "Fairer grades, and re-scans that explain what changed", ["improve", "fix", "new"], [
        "<strong>Fairer grades.</strong> Verilay is better at telling a real problem from a normal design choice:",
        "<ul style=\"margin:.3rem 0 0 1.1rem;font-size:13px;color:#4a4846;line-height:1.55\">"
        "<li>Apps that keep their data on the phone are no longer marked down for choices that are normal for that kind of app.</li>"
        "<li>Example passwords in guides and notes are flagged once, as &ldquo;check whether this is real&rdquo;, instead of as leaks.</li>"
        "<li>A public comment wall or guestbook is no longer treated as a missing login.</li>"
        "<li>Apps built with Base44 and Firebase are graded on the access rules they actually set.</li>"
        "<li>One problem is counted once, even when it shows up in more than one area.</li></ul>",
        "<strong>Re-scans explain what changed.</strong> Scan the same app again and the report shows what&rsquo;s no longer "
        "raised, what&rsquo;s still there and what&rsquo;s new, plus a plain &ldquo;why the grade changed&rdquo;. Scanned it "
        "before on another device? Paste your earlier report link to compare.",
        "<strong>Clearer reports.</strong> Fix prompts now explain the problem first, then suggest the smallest safe change, "
        "most serious first. The report says when Verilay could only read part of your app, and when a re-scan read exactly "
        "the same code as last time. If nothing could be checked, the report says so instead of showing a grade.",
        "<strong>Fixed:</strong> the grade on screen now always matches the saved report.",
        "<strong>Privacy:</strong> email addresses that appear in reports are now partly hidden (a***@example.com).",
        "<strong>New prices from 1 December:</strong> scans and re-scans stay free. The Fix pack (A$2.99 per app) unlocks "
        "every fix prompt and unlimited Ask Verilay questions for 7 days.",
    ], "2026-12-01"),
]

_TAG = {"new": "New", "fix": "Fix", "improve": "Improve", "feature": "Feature"}
MARKER = "<!--RECENT_ENTRIES-->"


def _utc_today():
    return _dt.datetime.now(_dt.timezone.utc).date()


def entries_html(today=None):
    """The published entries as HTML, newest first; an entry dated in the future (UTC) is not shown yet."""
    today = today or _utc_today()
    out = []
    for when, title, tags, paras, publish_from in ENTRIES:
        if _dt.date.fromisoformat(publish_from) > today:
            continue
        tag_html = "".join(f'<span class="tag {t}">{_TAG.get(t, t.title())}</span>' for t in tags)
        body = "".join(p if p.startswith("<ul") else f'<p style="font-size:13px;color:#4a4846;margin-top:.5rem">{p}</p>' for p in paras)
        out.append(f'\n  <div class="entry">\n    <div style="font-size:12px;color:#6b6966;margin-bottom:.35rem">{when}</div>\n'
                   f'    <div style="font-weight:700;font-size:16px;margin-bottom:.5rem">{title}</div>\n'
                   f'    <div>{tag_html}</div>\n    {body}\n  </div>\n')
    return "".join(out)


def inject(page, today=None):
    """Put the newest entries where the page marks them (above the older ones)."""
    return page.replace(MARKER, entries_html(today), 1)
