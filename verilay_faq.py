"""/faq: the questions reviewers and new visitors ask, answered in one place (10 Dec 2026, Moses: before inviting reviewers).

Written for people first, and for Google and AI search too: each question is a real question, answered plainly in the first
sentence, and the page carries schema.org FAQPage data. Prices are not repeated here (they live on /pricing), so this page
can't go out of date when they change. Facts match /privacy, /pricing and /how-we-test as of 10 Dec 2026.
"""
import html as _html
import json

from flask import Blueprint

bp = Blueprint("faq", __name__)
_deps = {"page": None}
_e = _html.escape
URL = "https://verilay.dev/faq"
TITLE = "AI Code Review FAQ: Privacy, Accuracy and Pricing"
DESCRIPTION = ("Free AI code review for vibe-coded and AI-built apps: what happens to your code, how accurate it is, "
               "what's free, and how it differs from builders' own checks.")

# (question, answer as HTML). The first sentence of each answer is the plain answer.
FAQ = [
    ("What does Verilay do?",
     "Verilay reads the code of an app built with AI tools (Lovable, Bolt, Replit, Base44, v0, Cursor, Claude Code and others) "
     "and explains in plain English whether it's safe to launch: who can see your data, whether keys are exposed, which "
     "packages have known problems, and what to fix first. Paste a GitHub link or upload a ZIP; there's no sign-up."),
    ("What happens to my code? Is it used to train AI?",
     "Your code is read to run the check and is not kept, and it is not used to train AI. Verilay sends parts of it to "
     "Claude, an AI service made by Anthropic, whose business terms say that content is not used to train its models. "
     "Your report is stored in the EU behind a private link only you get; a free report's link stops working after 90 "
     "days. The details are on the <a href=\"/privacy\">privacy page</a>."),
    ("How accurate is Verilay?",
     "Verilay is tested on practice apps with planted mistakes, and on \"done right\" twins that should get no alarm, "
     "before every change to how it finds problems. It counts both missed problems and false alarms, and publishes the "
     "latest numbers on <a href=\"/how-we-test\" target=\"_blank\" rel=\"noopener\">How we test Verilay</a>. Like any "
     "check that reads code, it says a problem is likely, so serious findings come with safe \"Check it yourself\" steps."),
    ("My AI builder already has a security check. Why use Verilay too?",
     "Verilay is an independent second check: a builder checking its own work is marking its own homework. Builders' "
     "checks are welcome and getting better. Verilay adds four things: it works the same whichever tool you built with, "
     "it checks the copy of your code on GitHub, it publishes its own accuracy, and it explains every finding in plain "
     "English with a way to check it yourself."),
    ("What does the free scan include, and what costs money?",
     "The free scan checks every area of your app and explains what it finds, with \"Check it yourself\" steps and free "
     "re-scans. It reads up to 25 files. Ready-to-paste fix prompts (the Fix pack), a bigger scan for larger apps, and "
     "the deep scan are paid options; prices are on the <a href=\"/pricing\">pricing page</a>, with why it isn't all free."),
    ("Can Verilay check a private repository?",
     "Yes, in two ways: upload your code as a ZIP file, or connect GitHub through the private-repository beta when it's "
     "open (you'll see \"Private repo? Try the beta\" under the scan box). The deep scan works with public repositories "
     "for now."),
    ("Does Verilay change my code or test my live app?",
     "No: Verilay only reads your code, and never changes it or attacks your app. It isn't a penetration test or a "
     "professional security audit. For apps handling health, payment or other sensitive data, a professional review is "
     "still worth it."),
    ("How many scans can I run?",
     "You can run a few free scans a day, and re-scans are free (they count toward the same daily limit), so you can "
     "check again after each fix. If you reach the limit, the page says when you can scan again."),
    ("Which languages and builders does Verilay understand?",
     "Verilay reads apps in JavaScript and TypeScript (React, Next.js, Node), Python, PHP and C#, and knows how the main "
     "AI builders set things up, such as Supabase, Firebase and Base44 access rules. Package checks cover npm, Python, "
     "PHP (composer.lock) and C# projects."),
    ("How do I contact you?",
     "Email Moses, who builds Verilay, at <a href=\"mailto:moses@verilay.dev\">moses@verilay.dev</a>. Security problems "
     "with Verilay itself can be reported the same way (see <a href=\"/.well-known/security.txt\">security.txt</a>)."),
]


def _plain(answer_html):
    import re
    return re.sub(r"<[^>]+>", "", answer_html).replace("&ldquo;", '"').replace("&rdquo;", '"')


def head_html():
    data = {"@context": "https://schema.org", "@type": "FAQPage", "url": URL,
            "mainEntity": [{"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": _plain(a)}}
                           for q, a in FAQ]}
    d = _e(DESCRIPTION)
    return (f'\n<meta name="description" content="{d}">\n<link rel="canonical" href="{URL}">'
            f'\n<meta property="og:type" content="website"><meta property="og:site_name" content="Verilay">'
            f'\n<meta property="og:title" content="{_e(TITLE)}"><meta property="og:description" content="{d}">'
            f'\n<meta property="og:url" content="{URL}"><meta name="twitter:card" content="summary">'
            '\n<script type="application/ld+json">' + json.dumps(data, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e")
            + "</script>")


def body_html():
    items = "".join(
        f'<div class="card" style="margin-bottom:.7rem"><h2 style="margin:0 0 .35rem;font-size:16px">{_e(q)}</h2>'
        f'<p style="margin:0">{a}</p></div>' for q, a in FAQ)
    return ('<div class="eyebrow">FAQ</div>'
            f'<h1>{_e(TITLE)}</h1>'
            '<p>Plain answers to the questions people ask before trusting a security check with their app.</p>'
            + items +
            '<p class="note" style="margin-top:1rem">Something not answered here? '
            '<a href="mailto:moses@verilay.dev">Ask Moses</a>. Or <a href="/">run a free scan</a> and see for yourself.</p>')


@bp.route("/faq")
def faq_page():
    if _deps["page"]:
        try:
            return _deps["page"](_e(TITLE), body_html(), head=head_html())
        except TypeError:
            return _deps["page"](_e(TITLE), body_html())
    return f"<!doctype html><title>{_e(TITLE)}</title>{head_html()}{body_html()}"


def init(app, page=None):
    _deps["page"] = page
    app.register_blueprint(bp)
    return bp
