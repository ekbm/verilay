"""Builder-specific notes in reports (items 111 and 112, 9 Dec 2026; both found by the market watch, 7 Dec).

Notes only (severity "info"): they never change a grade or a finding. Each is added once, whichever step calls it.

- Lovable apps (item 111): since 2 Dec 2026 Lovable's Security view has its own Dependencies page. Its list and Verilay's
  can differ, so the Libraries area says why, and what to do first.
- Base44 apps (item 112): connectors set to Read & write, or tools set to Allow, act without asking each time. The API
  area says how to check. Worded as "check whether", never as a problem found: Verilay can't see these settings.
"""
import re

LOVABLE_TITLE = "Lovable has its own list of risky packages: it may not match this one"
LOVABLE_DETAIL = (
    "Since 2 December 2026, Lovable's Security view has a Dependencies page that lists your project's packages with known "
    "security problems. Its numbers and Verilay's can differ: Verilay checks the copy of your code on GitHub, which can be "
    "older or newer than the copy inside Lovable, and the two tools may treat packages used only while building differently. "
    "A different count usually means a different copy, not a wrong answer. To fix packages, start in Lovable: open More, "
    "then Security, then Dependencies, and work through “To review” one package at a time, checking the app still "
    "works after each. Then sync to GitHub and scan again here.")
LOVABLE_WHY = "Two lists that disagree are confusing; knowing why helps you fix the right copy."

BASE44_TITLE = "Check which Base44 connectors can act without asking"
BASE44_DETAIL = (
    "If your app or its Superagent uses connectors (for example email, a CRM or ad accounts), each one has a permission: "
    "Read-only, Read & write, or Custom, where each tool can be set to Allow, Ask or Off. Tools set to Allow run without "
    "asking you first, and Read & write lets the agent send, change or delete things in that service. Verilay can't see "
    "these settings in your code, so check them yourself: open each connector's Tools settings, use Read-only wherever the "
    "app only needs to look things up, and set tools that send, change or delete to Ask. (Base44 docs: Connectors, checked "
    "December 2026.)")
BASE44_WHY = ("An agent that can write acts with whatever access you gave it, including when someone hides instructions "
              "in an email or message it reads.")

_LOVABLE = re.compile(r"\blovable\b", re.I)
_BASE44 = re.compile(r"\bbase44\b", re.I)
_GUESS = re.compile(r"\b(unknown|not sure|likely|probably|possibly|maybe|might|appears?|suggests?)\b", re.I)


def _builder_text(step1):
    s = step1 or {}
    lead = re.split(r"\s[—–-]\s|[(:;,]|\.(?=\s|$)", str(s.get("built_with") or ""))[0]
    return "" if _GUESS.search(lead) else lead


def _layer(layers, *names):
    for layer in layers or []:
        if isinstance(layer, dict) and str(layer.get("name") or "").strip().lower() in names:
            return layer
    return None


def _add_once(layer, title, detail, why):
    if layer is None:
        return False
    expert = layer.setdefault("expert", {}) if isinstance(layer.get("expert"), dict) or "expert" not in layer else None
    if expert is None:
        return False
    fs = expert.setdefault("findings", [])
    if any(isinstance(f, dict) and f.get("title") == title for f in fs):
        return False
    fs.append({"severity": "info", "title": title, "detail": detail, "why_it_matters": why, "file": ""})
    return True


def add(layers, step1=None):
    """Adds the notes that apply to this app's builder. Returns the layers (changed in place)."""
    builder = _builder_text(step1)
    if _LOVABLE.search(builder):
        _add_once(_layer(layers, "libraries", "packages", "dependencies"), LOVABLE_TITLE, LOVABLE_DETAIL, LOVABLE_WHY)
    if _BASE44.search(builder):
        _add_once(_layer(layers, "api", "backend", "integrations"), BASE44_TITLE, BASE44_DETAIL, BASE44_WHY)
    return layers
