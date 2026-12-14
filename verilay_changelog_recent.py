"""Newest changelog entries for /changelog (from December 2026). Kept out of app.py so monthly entries never make it
grow. Entries are plain, user-facing and short: what changed for the user, never how, and nothing about plans.
Each entry is published only with Moses's yes. Newest first.
"""
import datetime as _dt

# (date shown, title, tags, paragraphs as HTML, publish-from date (UTC, so it appears with the 1 Dec price switch at 8am Perth))
ENTRIES = [
    ("December 14, 2026", "Verilay MCP (beta): security checks inside your AI builder", ["new", "improve"], [
        "<strong>New: <a href=\"/mcp\" style=\"color:#534AB7\">Verilay MCP</a> (beta).</strong> Verilay now works inside AI "
        "builders that support custom MCP connectors, including Lovable, Bolt, Replit, v0, Base44, Cursor and Claude. Ask "
        "your builder &ldquo;Check my app with Verilay&rdquo;: Verilay checks your app and explains what it finds in plain "
        "English, most serious first. Your AI explains each problem, fixes one thing at a time with your OK, and checks "
        "again to confirm the fix worked.",
        "Every answer shows a simple traffic light (green: looking good, yellow: some things to fix, red: serious problems) "
        "and says exactly which version of your app was checked, so you know whether your latest changes were included.",
        "It&rsquo;s free during the beta: 5 checks a month, public GitHub repositories for now. Access is on request: "
        "<a href=\"/mcp\" style=\"color:#534AB7\">ask on the Verilay MCP page</a>.",
        "<strong>Sign in from your home screen.</strong> If you saved Verilay to your phone&rsquo;s home screen, you can now "
        "sign in with the code from the email.",
        "<strong>New: <a href=\"/faq\" style=\"color:#534AB7\">FAQ</a></strong>, answering common questions about your "
        "code, accuracy and pricing.",
    ], "2026-12-14"),
    ("December 7, 2026", "AI updates: what&rsquo;s changed in the tools you build with", ["new", "improve"], [
        "<strong>New: <a href=\"/ai-updates\" style=\"color:#534AB7\">AI updates</a>.</strong> A new page follows the AI "
        "builders and platforms people build with: Lovable, Bolt, Replit, Base44, v0, Supabase, Claude, Grok and more. "
        "Each entry quotes the company&rsquo;s own announcement, explains in plain English what it means for your app, "
        "lists what to do, and adds the engineering view: the principle behind the change, explained for people who "
        "aren&rsquo;t developers. Every entry links back to the original post.",
        "Only changes confirmed on the companies&rsquo; own pages are included, never rumours. Filter by the tool you use, "
        "or follow it with a feed reader (RSS).",
        "<strong>A cleaner menu.</strong> The top bar now shows only what you need most; everything else is in the menu.",
    ], "2026-12-07"),
    ("December 1, 2026", "Fairer grades, and re-scans that explain what changed", ["improve", "fix", "new"], [
        "<strong>Fairer grades.</strong> Verilay is better at telling a real problem from a normal design choice:",
        "&bull; Apps that keep their data on the phone are no longer marked down for choices that are normal for that kind of app.",
        "&bull; Example passwords in guides and notes are flagged once, as &ldquo;check whether this is real&rdquo;, instead of as leaks.",
        "&bull; A public comment wall or guestbook is no longer treated as a missing login.",
        "&bull; Apps built with Base44 and Firebase are graded on the access rules they actually set.",
        "&bull; One problem is counted once, even when it shows up in more than one area.",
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
