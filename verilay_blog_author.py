"""verilay_blog_author.py - who wrote each blog post (19 Dec 2026, blog review).

Google's helpful-content guidance asks "is it clear who wrote this?". Every self-hosted post now shows one short byline
under its title, and tells search engines the same thing as structured data (schema.org BlogPosting with an author).
Wording chosen by Moses: honest that he is not a developer, because the blog is one person learning in public.
"""
import html
import json
from datetime import datetime

AUTHOR = "Moses Ekbote"
BYLINE = "By Moses Ekbote, founder of Verilay. Not a developer, learning in public."
ABOUT_URL = "https://verilay.dev/about"


def byline_html():
    return ('<p class="byline" style="font-size:13px;color:#6b6966;margin:-.35rem 0 .9rem">'
            + html.escape(BYLINE) + '</p>')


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
        data = {
            "@context": "https://schema.org",
            "@type": "BlogPosting",
            "headline": html.unescape(post.get("seo_title") or post["title"]),
            "description": html.unescape(post.get("excerpt", "")),
            "url": "https://verilay.dev/blog/" + post["slug"],
            "author": {"@type": "Person", "name": AUTHOR, "url": ABOUT_URL},
            "publisher": {"@type": "Organization", "name": "Verilay", "url": "https://verilay.dev"},
        }
        published = _iso(post.get("date"))
        if published:
            data["datePublished"] = published
        text = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
        return '<script type="application/ld+json">' + text + '</script>'
    except Exception:
        return ""
