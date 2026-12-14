"""/how-we-test: how Verilay is tested before every update (5 Dec 2026, Moses: "add it if it builds trust").

High level only. The page says THAT Verilay is tested against practice apps, how the apps are made in general, how false alarms
are kept down, and the latest score. It never says which apps exist, what is planted in them, how scans are marked, or where
Verilay is weakest (that stays private). The latest score comes from the private package (verilay_pro.coverage_facts.LATEST_CHECK),
so it changes with each accuracy check without editing this file; without the private package the page shows no numbers.
"""
import html as _html

from flask import Blueprint

bp = Blueprint("how_we_test", __name__)
_deps = {"page": None}
_e = _html.escape

# Builders the practice set is actually built around (checked against the practice set, 5 Dec 2026). Only add a builder once
# it has practice apps of its own. Replit is NOT covered yet.
BUILDERS = [
    ("Lovable", "Apps on Supabase: sign-in, database rules and server functions."),
    ("Bolt", "Apps on Supabase, with the same database and sign-in patterns."),
    ("Base44", "Apps with Base44's own data access rules."),
    ("FlutterFlow", "Apps that call Supabase server functions."),
    ("v0", "Next.js apps with server actions."),
    ("Firebase", "Apps using Firebase sign-in and its website key, which is meant to be public."),
]
HISTORY = "16 practice apps in November 2026, 32 now"


def _latest():
    try:
        from verilay_pro.coverage_facts import LATEST_CHECK
        return dict(LATEST_CHECK)
    except Exception:
        return None


def _result_html():
    c = _latest()
    if not c:
        return ('<p class="note">Every update has to match or beat the score of the version before it.</p>')
    card = ('<div class="hw-m"><p class="hw-ml">{}</p><p class="hw-mv">{}</p>{}</div>')
    cards = [card.format("Planted problems found", _e(str(c.get("found", ""))), "")]
    if c.get("fair"):
        cards.append(card.format("Fair grades", _e(str(c["fair"])), ""))
    cards.append(card.format("Scans fully right", _e(str(c.get("fully_right", ""))), ""))
    cards.append(card.format("False alarms", _e(str(c.get("false_alarms", ""))), '<p class="hw-ms">things that were fine</p>'))
    return (f'<h2>The latest result</h2><p class="note">{_e(str(c.get("date", "")))} &middot; {_e(str(c.get("apps", "")))} '
            f'practice apps, each scanned twice &middot; {_e(HISTORY)}</p><div class="hw-grid">' + "".join(cards) + "</div>")


_STYLE = """<style>
.hw-steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin:.6rem 0 .5rem}
.hw-step{border:.5px solid #d3d1c7;border-radius:10px;padding:10px 12px;background:#fff;text-align:left;cursor:pointer;font:inherit;color:inherit}
.hw-step.on{border:1.5px solid #534AB7;background:#EEEDFE}
.hw-step b{font-size:14px;font-weight:600}
.hw-detail{border:.5px solid #e5e3dc;border-radius:10px;padding:12px 14px;margin:0 0 1.4rem;font-size:14px;line-height:1.6;color:#444}
.hw-chips{display:flex;flex-wrap:wrap;gap:6px;margin:.5rem 0}
.hw-chip{border:.5px solid #b4b2a9;border-radius:999px;padding:5px 12px;font-size:13px;background:#fff;cursor:pointer;color:inherit;font-family:inherit}
.hw-chip.on{background:#EEEDFE;color:#3C3489;border-color:#534AB7}
.hw-seg{display:inline-flex;border:.5px solid #b4b2a9;border-radius:10px;overflow:hidden;margin:.3rem 0 .6rem}
.hw-seg button{border:0;padding:7px 14px;font-size:13px;background:#fff;cursor:pointer;font-family:inherit;color:inherit}
.hw-seg button.on{background:#F1EFE8;font-weight:600}
.hw-pair{border-radius:10px;padding:12px 14px;margin:0 0 1.4rem;font-size:14px;line-height:1.6}
.hw-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:.6rem 0 1.4rem}
.hw-m{background:#F1EFE8;border-radius:10px;padding:14px}
.hw-ml{font-size:13px;color:#5F5E5A;margin:0 0 4px}.hw-mv{font-size:22px;font-weight:600;margin:0;color:#2C2C2A}.hw-ms{font-size:12px;color:#888780;margin:2px 0 0}
.hw-two{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin:.6rem 0 1.4rem}
.hw-two div{border:.5px solid #e5e3dc;border-radius:10px;padding:12px 14px;font-size:14px;line-height:1.6}
</style>"""

_STEPS = [
    ("1. A change is made", "Any update to how Verilay finds, judges or grades problems starts the test. Wording-only changes don't need it."),
    ("2. Scan the practice apps", "Every practice app is scanned twice on the live site, exactly as a visitor would scan it."),
    ("3. Compare the score", "Each report is marked automatically: was the planted problem found, was anything fine wrongly flagged, is the grade fair? "
                             "The score is compared with the version before."),
    ("4. Ship or stop", "As good or better: the update goes live. Worse: it doesn't ship until it's fixed."),
]
_PAIR = {
    "bad": "<b>The app:</b> the powerful Supabase master key is in the website code.<br><b>Verilay must say:</b> critical. Anyone could read or change every row.",
    "good": "<b>The app:</b> only the public key is in the website, and the database rules are on.<br><b>Verilay must say:</b> fine by design. A note, not a problem.",
}


def page_html():
    steps = "".join(f'<button type="button" class="hw-step{" on" if i == 0 else ""}" data-i="{i}"><b>{_e(t)}</b></button>'
                    for i, (t, _d) in enumerate(_STEPS))
    chips = "".join(f'<button type="button" class="hw-chip{" on" if i == 0 else ""}" data-i="{i}">{_e(n)}</button>'
                    for i, (n, _d) in enumerate(BUILDERS))
    import json as _json
    data = _json.dumps({"steps": [d for _t, d in _STEPS], "builders": [d for _n, d in BUILDERS], "pair": _PAIR})
    return f"""{_STYLE}
  <div class="eyebrow">Trust</div>
  <h1>How we test Verilay</h1>
  <p style="font-size:15px">A security check is only useful if you can trust it. So before any update goes live, Verilay has to pass a test of its own.</p>

  <h2>The process</h2>
  <div class="hw-steps" id="hw-steps">{steps}</div>
  <div class="hw-detail" id="hw-step-d">{_e(_STEPS[0][1])}</div>

  <h2>How the practice apps are made</h2>
  <p>Each practice app is small, but built the way real AI-built apps are: the same kinds of frameworks, databases and sign-in setups
  that popular AI builders produce. Pick a builder:</p>
  <div class="hw-chips" id="hw-chips">{chips}</div>
  <p class="note" id="hw-chip-d" style="margin:.2rem 0 1rem">{_e(BUILDERS[0][1])}</p>
  <p>New practice apps are added when a new kind of problem shows up: in security research, in changes to the AI builders, or in
  Verilay's own reports. We don't keep anyone's code, so practice apps are always written from scratch. As AI builders change, the
  practice set changes with them.</p>

  <h2>Broken and correct, side by side</h2>
  <p>Some practice apps have a real problem planted in them. Others do the same thing correctly, to make sure Verilay doesn't cry wolf.</p>
  <div class="hw-seg"><button type="button" class="on" id="hw-bad">The broken version</button><button type="button" id="hw-good">The correct version</button></div>
  <div class="hw-pair" id="hw-pair" style="background:#FCEBEB;color:#791F1F">{_PAIR["bad"]}</div>

  {_result_html()}

  <h2>How we keep false alarms down</h2>
  <ul>
    <li>More than a third of the practice apps do things right, and Verilay must not call them critical. An update that adds false alarms doesn't ship.</li>
    <li>Things that are fine by design, like a Supabase public key in your website, are explained as notes, not flagged as problems.</li>
    <li>Every finding comes with a way to check it yourself.</li>
    <li>When someone reports a wrong call, it becomes a test so it can't come back.</li>
  </ul>

  <h2>Every part of a scan is tested, in two ways</h2>
  <div class="hw-two">
    <div><b>The fixed checks</b><br>Exposed keys, risky packages, weak password hashing and other cryptography, and database access rules.
    These work the same way every time, and each has its own automated tests: over 180 in all, and every one must pass before an update goes live.</div>
    <div><b>The whole scan, end to end</b><br>Including the AI's review, on every practice app, twice, because the AI's wording varies
    from run to run. The score has to hold both times.</div>
  </div>

  <h2>What that doesn't mean</h2>
  <p>Practice apps aren't your app. A good score means Verilay is reliable on the kinds of problems it checks for. It isn't a guarantee
  that it finds everything, and it isn't a full security audit. That's why every finding comes with a way to check it yourself.</p>
  <p><a class="btn" href="/">Run a free check</a></p>
  <script>
  (function(){{
    var D={data};
    function pick(sel, i){{document.querySelectorAll(sel).forEach(function(x){{x.classList.toggle('on', +x.getAttribute('data-i')===i);}});}}
    document.querySelectorAll('.hw-step').forEach(function(b){{b.addEventListener('click',function(){{var i=+b.getAttribute('data-i');pick('.hw-step',i);document.getElementById('hw-step-d').textContent=D.steps[i];}});}});
    document.querySelectorAll('.hw-chip').forEach(function(b){{b.addEventListener('click',function(){{var i=+b.getAttribute('data-i');pick('.hw-chip',i);document.getElementById('hw-chip-d').textContent=D.builders[i];}});}});
    var p=document.getElementById('hw-pair'),bb=document.getElementById('hw-bad'),bg=document.getElementById('hw-good');
    function show(bad){{bb.classList.toggle('on',bad);bg.classList.toggle('on',!bad);p.innerHTML=bad?D.pair.bad:D.pair.good;
      p.style.background=bad?'#FCEBEB':'#E1F5EE';p.style.color=bad?'#791F1F':'#085041';}}
    bb.addEventListener('click',function(){{show(true);}});bg.addEventListener('click',function(){{show(false);}});
  }})();
  </script>"""


@bp.route("/how-we-test")
def how_we_test():
    body = page_html()
    page = _deps.get("page")
    if page:
        return page("How we test Verilay", '<div class="page-wide"></div>' + body)
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>How we test Verilay</title></head><body style='font-family:sans-serif;max-width:760px;margin:0 auto;padding:1rem'>"
            + body + "</body></html>")


def init(app, page=None):
    """Wire the page into the app. Call once, from app.py."""
    _deps["page"] = page
    app.register_blueprint(bp)
    return bp
