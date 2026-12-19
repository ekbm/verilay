"""verilay_blog_author.py - who wrote each blog post (19 Dec 2026, blog review).

Google's helpful-content guidance asks "is it clear who wrote this?". Moses decided (19 Dec 2026):
  * the two series (Building AI Apps Like an Engineer, Fix It With AI): "By Moses Ekbote", nothing more;
  * product and news posts (TEAM_SLUGS): "By the Verilay team" (their text says "we");
  * personal story posts: no byline.
Search engines get the same answer as structured data (schema.org BlogPosting): a Person for the series, Verilay otherwise.
"""
import html
import json
from datetime import datetime

import verilay_blog_series as _series

AUTHOR = "Moses Ekbote"
ABOUT_URL = "https://verilay.dev/about"
TEAM_SLUGS = {
    "free-security-check-as-you-build",            # Verilay MCP (beta)
    "560000-new-apps-how-yours-gets-noticed",      # Checked apps directory
    "free-first-check-for-employee-built-ai-apps", # approval checklist
    "10-point-security-checklist-ai-built-app",    # security checklist
}


def kind(post):
    """'moses' (a series post), 'team' (a product post) or '' (a personal story: no byline)."""
    slug = (post or {}).get("slug", "")
    if _series.series_for(slug)[0] is not None:
        return "moses"
    return "team" if slug in TEAM_SLUGS else ""


def byline_html(post):
    k = kind(post)
    if not k:
        return ""
    text = "By " + AUTHOR if k == "moses" else "By the Verilay team"
    return '<p class="byline" style="font-size:13px;color:#6b6966;margin:-.35rem 0 .9rem">' + html.escape(text) + '</p>'


def _iso(date_text):
    for fmt in ("%B %d, %Y", "%d %B %Y"):
        try:
            return datetime.strptime(str(date_text or "").strip(), fmt).date().isoformat()
        except ValueError:
            continue
    return None


def article_jsonld(post):
    """schema.org BlogPosting for one post. Never raises; returns '' if the post can't be described."""
    try:
        verilay = {"@type": "Organization", "name": "Verilay", "url": "https://verilay.dev"}
        author = {"@type": "Person", "name": AUTHOR, "url": ABOUT_URL} if kind(post) == "moses" else verilay
        data = {
            "@context": "https://schema.org",
            "@type": "BlogPosting",
            "headline": html.unescape(post.get("seo_title") or post["title"]),
            "description": html.unescape(post.get("excerpt", "")),
            "url": "https://verilay.dev/blog/" + post["slug"],
            "author": author,
            "publisher": verilay,
        }
        published = _iso(post.get("date"))
        if published:
            data["datePublished"] = published
        text = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
        return '<script type="application/ld+json">' + text + '</script>'
    except Exception:
        return ""
