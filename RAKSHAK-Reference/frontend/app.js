// app.js - tab switching, sending checks to the local server, and showing results.
// Text from apps, pages and screenshots is untrusted, so it is ONLY shown with textContent (never innerHTML).

let lastApkUrls = [];  // URLs found in the last checked APK; kept in this page only, sent with link checks
let lastApkLevel = '';  // that app's risk level: a link match only counts as a warning if the app looked risky

// small helper to build an element with text
function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

// --- tabs ---
document.querySelectorAll('[role="tab"]').forEach(btn => btn.addEventListener('click', () => {
  document.querySelectorAll('[role="tab"]').forEach(b => b.setAttribute('aria-selected', b === btn));
  document.querySelectorAll('.panel').forEach(p => { p.hidden = p.id !== 'tab-' + btn.dataset.tab; });
  document.getElementById('results').replaceChildren();
}));

// --- installed tools banner ---
fetch('/api/status').then(r => r.json()).then(s => {
  const yes = v => (v === true || v === 'ready') ? 'ready' : 'not installed - "not checked"';
  document.getElementById('tool-status').textContent =
    `jadx: ${yes(s.jadx)} · apktool: ${yes(s.apktool)} · OCR: ${yes(s.tesseract)}` +
    `${s.tesseract && !s.tesseract_telugu ? ' (no Telugu pack)' : ''} · AI explainer (${s.ollama_model}): ` +
    (s.ollama === 'ready' ? 'ready' : s.ollama + ' - template used');
}).catch(() => { document.getElementById('tool-status').textContent = 'Server not reachable.'; });

// --- sending a check ---
async function send(url, options) {
  const out = document.getElementById('results');
  out.replaceChildren(el('p', 'Checking… (an APK can take a few minutes)', 'busy'));
  try {
    const r = await fetch(url, options);
    const data = await r.json();
    if (!r.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Please check your input.');
    show(data);
    return data;
  } catch (e) {
    out.replaceChildren(el('p', 'Could not check: ' + e.message, 'error'));
  }
}

document.getElementById('form-app').addEventListener('submit', async ev => {
  ev.preventDefault();
  const f = ev.target, fd = new FormData();
  fd.append('consent', f.consent.checked ? 'yes' : 'no');
  fd.append('promo', f.promo.value);
  if (f.apk_file.files[0]) fd.append('apk_file', f.apk_file.files[0]);
  for (const s of f.screenshots.files) fd.append('screenshots', s);
  const data = await send('/api/check-app', { method: 'POST', body: fd });
  if (data && data.apk) { lastApkUrls = data.apk.urls || []; lastApkLevel = data.result.level; }
  document.getElementById('apk-url-hint').textContent = lastApkUrls.length
    ? `Will compare with ${lastApkUrls.length} URL(s) found in the last APK.`
    : 'Tip: check an app first and Rakshak will also compare this link with URLs found inside that APK.';
});

document.getElementById('form-link').addEventListener('submit', ev => {
  ev.preventDefault();
  send('/api/check-link', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: ev.target.url.value, apk_urls: lastApkUrls, apk_level: lastApkLevel }) });
});

document.getElementById('form-upi').addEventListener('submit', ev => {
  ev.preventDefault();
  send('/api/check-upi', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ upi_id: ev.target.upi_id.value }) });
});

// --- showing results ---
const STATUS_TEXT = { flagged: 'Warning sign', passed: 'Not seen', not_checked: 'Not checked' };

function show(data) {
  const res = data.result, out = document.getElementById('results');
  const box = el('div', undefined, 'result level-' + res.level.split(' ')[0].toLowerCase());
  const showScore = res.score !== null && res.level !== 'Not enough information';
  box.append(el('h2', `Risk: ${res.level}` + (showScore ? ` (${res.score}/100)` : '')));
  if (res.note) box.append(el('p', res.note, 'note'));
  box.append(el('p', `Coverage: ${res.coverage.checked} of ${res.coverage.total} signs checked (${res.coverage.percent}%). ` +
    'The score counts checked signs only.', 'coverage'));

  if (res.level === 'High') {
    const hr = document.getElementById('high-risk-template').content.cloneNode(true);
    hr.querySelector('.copy').addEventListener('click', e => copySummary(res, e.target));
    box.append(hr);
  }

  const list = el('ul', undefined, 'signs');
  for (const s of res.signs) {
    const li = el('li', undefined, s.status);
    li.append(el('strong', `${STATUS_TEXT[s.status]}: `), el('span', s.title));
    const ev = el('ul');
    s.evidence.forEach(x => ev.append(el('li', x)));
    li.append(ev);
    list.append(li);
  }
  box.append(list);

  if (res.found && res.found.i4c_url) {
    const p = el('p', 'Also search this ID on the official ');
    const a = el('a', 'I4C Suspect Repository (cybercrime.gov.in)');
    a.href = res.found.i4c_url; a.target = '_blank'; a.rel = 'noopener noreferrer';
    p.append(a);
    box.append(p);
  }

  if (data.apk) {
    const d = el('details');
    d.append(el('summary', 'What was found inside the APK'));
    const a = data.apk;
    [['Package', a.package || 'not checked'],
     ['Risky permissions', a.risky_permissions.join(', ') || 'none found'],
     ['URLs in code', a.urls.slice(0, 20).join('  ') || 'none found'],
     ['Payment-related code', a.payment_code.map(p => `${p.pattern} (${p.files.join(', ')})`).join('; ') || 'none found'],
     ['Notes', a.notes.join(' ') || '-']].forEach(([k, v]) => d.append(el('p', `${k}: ${v}`)));
    box.append(d);
  }
  if (data.screenshots) box.append(el('p', data.screenshots, 'hint'));

  if (data.ai) {
    const ai = el('div', undefined, 'ai');
    ai.append(el('h3', data.ai.source === 'ollama' ? 'Explanation (English written by the local AI; it does not change the score)' : 'Explanation'));
    ai.append(el('p', data.ai.explanation_en), el('p', data.ai.explanation_te));
    if (data.ai.extra_evidence.length) {  // only for Medium/High, and only observations backed by a found quote
      ai.append(el('p', 'Extra observations from the local AI, each backed by text found in the data (not scored):', 'hint'));
      const ul = el('ul');
      data.ai.extra_evidence.forEach(x => ul.append(el('li', x)));
      ai.append(ul);
    }
    box.append(ai);
  }
  out.replaceChildren(box);
}

function copySummary(res, button) {
  const flagged = res.signs.filter(s => s.status === 'flagged').map(s => '- ' + s.title);
  const text = [`Rakshak check: ${res.level} risk (${res.score}/100, ${res.coverage.checked} of ${res.coverage.total} signs checked).`,
    'Warning signs found:', ...flagged,
    'These are risk signs, not a final verdict. Do not send money or share your UPI PIN/OTP.',
    'Help: call 1930 or report at cybercrime.gov.in'].join('\n');
  navigator.clipboard.writeText(text).then(() => { button.textContent = 'Copied!'; },
    () => { button.textContent = 'Copy failed - select and copy manually'; });
}
