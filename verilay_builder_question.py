"""'Which tool did you build this with?' (7 Dec 2026, Moses: "why dont we add the question so we fill the gap").

When a scan can't tell which AI builder made an app, the person who ran it is asked once, with one tap. The answer fills the
report's built_with (marked as what the person told us, built_with_source = "user"), so the admin list and the Coverage map
"By AI builder" view count it. It never changes findings or the grade.

Only the report's owner can answer (its manage token or the signed-in owner), only once, and only while Verilay itself
couldn't tell (a builder Verilay found is never overwritten).
"""
import re

from flask import Blueprint, jsonify, request

bp = Blueprint("builder_question", __name__)
_deps = {"can_write": None, "auth_info": None, "store": None}

# What each button saves as built_with. The words match the Coverage map's builder words (coverage_facts.PLATFORMS).
CHOICES = {
    "lovable": "Lovable", "bolt": "Bolt", "replit": "Replit", "base44": "Base44", "v0": "v0",
    "cursor": "Cursor", "claude_code": "Claude Code", "copilot": "GitHub Copilot", "chatgpt": "ChatGPT",
    "other": "Another AI tool", "none": "",
}
USER_SUFFIX = " (you told us)"

# Same idea as builderFromBuiltWith in app.js: no builder named, or only a guess.
_UNKNOWN = re.compile(r"\b(unknown|unclear|not|no|none|human|hand|custom|likely|probably|possibly|perhaps|maybe|may|might|"
                      r"suggests?|appears?|similar|guess)\b")
_KNOWN = re.compile(r"\b(lovable|replit|bolt|v0|cursor|ai studio|base44|flutterflow|firebase studio|rork)\b")


def builder_unknown(built_with):
    """True when Verilay couldn't name the builder from the code."""
    lead = re.split(r"\s[—–-]\s|[(:;,]|\.(?=\s|$)", str(built_with or "").lower())[0]
    if not lead.strip():
        return True
    if _UNKNOWN.search(lead):
        return True
    return not _KNOWN.search(lead)


def can_ask(data):
    d = data or {}
    if d.get("built_with_source") == "user" or d.get("built_with_answer"):
        return False
    if d.get("preview_only") or d.get("eval"):
        return False
    return builder_unknown(d.get("built_with"))


def apply_answer(data, choice):
    """Put the answer on the report data. Returns False when nothing should change."""
    if choice not in CHOICES or not can_ask(data):
        return False
    data["built_with_answer"] = choice
    name = CHOICES[choice]
    if name:
        data["built_with_detected"] = str(data.get("built_with") or "")[:300]
        data["built_with"] = name + USER_SUFFIX
        data["built_with_source"] = "user"
    return True


@bp.route("/report/<rid>/built-with", methods=["POST"])
def built_with_route(rid):
    rid = str(rid or "")[:40]
    if not _deps["can_write"] or not _deps["can_write"](rid):
        return jsonify({"ok": False}), 403
    data, _owner = _deps["auth_info"](rid)
    choice = str((request.get_json(silent=True) or {}).get("choice") or "")[:20]
    if choice not in CHOICES:
        return jsonify({"ok": False, "error": "Unknown choice."}), 400
    if not data or not apply_answer(data, choice):
        return jsonify({"ok": True, "saved": False})
    try:
        _deps["store"](rid, data)
    except Exception as e:
        print(f"[built-with] not stored: {type(e).__name__}", flush=True)
        return jsonify({"ok": False}), 500
    return jsonify({"ok": True, "saved": True, "built_with": data.get("built_with", "")})


def init(app, can_write, auth_info, store):
    """Wire the route into the app. Call once, from app.py."""
    _deps.update(can_write=can_write, auth_info=auth_info, store=store)
    app.register_blueprint(bp)
    return bp
