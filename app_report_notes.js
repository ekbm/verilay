// The deep scan in this app's own numbers (item 89, same words as verilay_report_notes.deep_offer_html): big apps only.
function deepOfferHTML(data) {
  data = data || {};
  var m = data.input_method;
  if (data.is_deep_scan || data.analysis_incomplete || (m !== 'github' && m !== 'zip')) return '';
  var read = data.files_read || 0, total = data.files_total || 0, code = data.code_files_total || 0;
  var size = (code > 0 && code <= total) ? code : total;
  if (!read || size <= 50 || size <= read) return '';
  var az = (data.authz_scan || {}).critical || 0, pct = Math.max(1, Math.round(100 * read / size));
  var gets = az > 1 ? 'lists <strong>all ' + az + ' access problems</strong> and every other problem it finds, each with a ready-to-paste fix'
                    : 'gives a ready-to-paste fix for every problem it finds';
  var action = m === 'zip'
    ? '<div style="margin-top:.5rem">The deep scan needs your code in a <strong>public GitHub repository</strong> for now. If you can put a copy there, <a href="/deep-scan" style="color:var(--put);font-weight:600">run the deep scan &rarr;</a> Or the bigger scan below works with this ZIP: up to 50 files, A$4.99. Want the deep scan for a ZIP or private code? <a href="/private-repos" style="color:var(--put)">Tell us</a>.</div>'
    : '<div style="margin-top:.6rem"><a href="/deep-scan" style="display:inline-block;background:var(--pu);color:#fff;border-radius:10px;padding:9px 16px;font-weight:600;text-decoration:none">Run the deep scan, A$19 &rarr;</a></div>';
  return '<div id="deep-offer" style="border:1.5px solid var(--pu);background:var(--pul);color:var(--put);border-radius:14px;padding:.85rem 1rem;margin:0 0 10px;font-size:14px;line-height:1.55">' +
    '<div style="font-size:15.5px;font-weight:700">This scan read ' + read + ' of your ' + size + ((code > 0 && code <= total) ? ' code files' : ' files') + ' (' + pct + '%).</div><div>' +
    (az > 1 ? 'It found <strong>' + az + ' serious access problems</strong> but can show you only one. ' : '') +
    'The deep scan ' + (size <= 150 ? 'reads your whole app' : 'reads the 150 most important files') + ' and ' + gets +
    ', plus every risky package by name with the version that fixes it. A$19, one-off.</div>' + action + '</div>';
}

// Served together with app.js (see serve_js in app.py), kept apart so app.js doesn't grow (the no-bloat rule).
// "Where the critical problems come from" on the live scan page, the same words as verilay_report_notes.py on the
// saved report (2 Dec 2026): when the grade counts more critical problems than the area cards show.
function criticalSourcesHTML(data, h) {
  data = data || {}; h = h || {};
  if (data.analysis_incomplete || data.input_method === 'url') return '';
  var inAreas = 0;
  Object.keys(currentLayers || {}).forEach(function(k) {
    (((currentLayers[k] || {}).expert || {}).findings || []).forEach(function(f) {
      if (f && !f.repeat_of && f.severity === 'critical') inAreas++;
    });
  });
  var total = h.critical || 0;
  if (total <= inAreas) return '';
  var n = function(o) { return (o && o.critical) || 0; };
  var az = n(data.authz_scan), sec = n(data.secret_scan), osv = n(data.osv_scan), li = [];
  if (az) li.push(az + ' serious access problem' + (az === 1 ? '' : 's') + ' in your database: see &ldquo;Who can do what&rdquo; below' + (az > 5 ? ' (the grade counts at most 5)' : ''));
  if (sec) li.push(sec + (sec === 1 ? ' exposed key or password' : ' exposed keys or passwords'));
  if (osv) li.push(osv + ' package' + (osv === 1 ? '' : 's') + ' with a serious known security problem');
  if (inAreas) li.push(inAreas + ' in the areas below');
  return '<div id="critical-sources" style="background:#FCEBEB;border:0.5px solid #F7C1C1;color:#501313;border-radius:var(--r);padding:.7rem 1rem;margin:8px 0 10px;font-size:13px;line-height:1.55">' +
    '<strong>Where the ' + total + ' critical problem' + (total === 1 ? '' : 's') + ' come from:</strong><ul style="margin:.3rem 0;padding-left:1.1rem"><li>' +
    li.join('</li><li>') + '</li></ul>Each check finds problems its own way, and some overlap, so the grade uses the largest count instead of adding them up.' +
    (az > 1 ? ' The free report shows one example of the access problems; the <a href="/deep-scan" style="color:var(--pu)">deep scan</a> lists every one.' : '') + '</div>';
}

// "Which tool did you build this with?" (7 Dec 2026): asked once, only on the live scan page of the person who ran it,
// only when Verilay couldn't name the builder. One tap saves it (verilay_builder_question.py); it never changes the grade.
var BUILDER_CHOICES = [['lovable', 'Lovable'], ['bolt', 'Bolt'], ['replit', 'Replit'], ['base44', 'Base44'], ['v0', 'v0'],
  ['cursor', 'Cursor'], ['claude_code', 'Claude Code'], ['copilot', 'GitHub Copilot'], ['chatgpt', 'ChatGPT'],
  ['other', 'Other'], ['none', 'No AI / not sure']];
function builderQuestionWanted(rep) {
  rep = rep || {};
  if (rep.built_with_source === 'user' || rep.built_with_answer || rep.preview_only || rep.eval) return false;
  var lead = String(rep.built_with || '').toLowerCase().split(/\s[—–-]\s|[(:;,]|\.(?=\s|$)/)[0];
  if (/\b(flutterflow|firebase studio|rork)\b/.test(lead) && !/\b(unknown|unclear|not|no|none|likely|probably|possibly|maybe|might)\b/.test(lead)) return false;
  return !builderFromBuiltWith(rep.built_with);
}
function showBuilderQuestion() {
  var rep = currentReport || {}, anchor = document.getElementById('verdict-banner');
  if (!savedReportId || !anchor || !anchor.parentNode || document.getElementById('builder-card') || !builderQuestionWanted(rep)) return;
  try { if (localStorage.getItem('vl_builder_q_' + savedReportId)) return; } catch (e) {}
  var card = document.createElement('div');
  card.id = 'builder-card';
  card.style.cssText = 'position:relative;font-size:13.5px;color:var(--tx,#222);background:var(--bg2,#F6F6F4);border:0.5px solid var(--bd,#ddd);' +
    'border-radius:8px;padding:.6rem 2rem .7rem .85rem;margin-bottom:10px;line-height:1.55';
  card.innerHTML = '<strong>Which tool did you build this with?</strong> <span style="color:var(--mut,#666)">(helps us check apps like yours better)</span>' +
    '<button type="button" id="builder-x" aria-label="Skip this question" style="position:absolute;top:4px;right:6px;background:none;border:none;' +
    'font-size:18px;line-height:1;color:var(--mut,#666);cursor:pointer">&times;</button>' +
    '<div id="builder-opts" style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">' +
    BUILDER_CHOICES.map(function(c) {
      return '<button type="button" data-c="' + c[0] + '" style="background:var(--bg,#fff);border:0.5px solid var(--bd,#ccc);border-radius:14px;' +
        'padding:3px 11px;font-size:13px;cursor:pointer;font-family:inherit;color:inherit">' + c[1] + '</button>';
    }).join('') + '</div>';
  anchor.parentNode.insertBefore(card, anchor.nextSibling);
  function done(note) {
    try { localStorage.setItem('vl_builder_q_' + savedReportId, '1'); } catch (e) {}
    if (note) { card.innerHTML = note; card.style.paddingRight = '.85rem'; setTimeout(function() { card.remove(); }, 2500); }
    else card.remove();
  }
  document.getElementById('builder-x').onclick = function() { done(''); };
  Array.prototype.forEach.call(card.querySelectorAll('#builder-opts button'), function(b) {
    b.onclick = function() {
      var choice = b.getAttribute('data-c');
      fetch('/report/' + encodeURIComponent(savedReportId) + '/built-with', {method: 'POST',
        headers: reportHeaders(savedReportId, {'Content-Type': 'application/json'}), body: JSON.stringify({choice: choice})})
        .catch(function() {});
      if (currentReport) {   // the same as the server saves, so a later save of this page keeps it
        currentReport.built_with_answer = choice;
        if (choice !== 'none') {
          currentReport.built_with_detected = String(currentReport.built_with || '').slice(0, 300);
          currentReport.built_with = (choice === 'other' ? 'Another AI tool' : b.textContent) + ' (you told us)';
          currentReport.built_with_source = 'user';
        }
      }
      try { if (typeof plausible === 'function') plausible('Builder Answered', {props: {builder: choice}}); } catch (e) {}
      done('<strong>Thanks!</strong> That helps us check apps like yours.');
    };
  });
}
