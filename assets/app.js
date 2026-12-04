/* Secure and Efficient SDN Framework for IoT Applications – Ph.D. demonstration
 * Overview → 1 Upload data → 2 Detect attacks → 3 Live SDN defence → 4 Compare & evaluate */
(() => {
'use strict';
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmt = (v, d = 2) => Number(v).toFixed(d);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const pick = a => a[Math.floor(Math.random() * a.length)], rint = (a, b) => a + Math.floor(Math.random() * (b - a + 1));
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const PAL = ['#16a34a', '#dc2626', '#ea580c', '#9333ea', '#2563eb', '#0891b2', '#ca8a04', '#db2777', '#4f46e5', '#65a30d', '#0f766e', '#7c2d12'];
const charts = {};
function chart(id, cfg) {
  if (typeof Chart === 'undefined') return null;
  if (charts[id]) charts[id].destroy();
  cfg.options = Object.assign({ responsive: true, animation: false, plugins: { legend: { labels: { boxWidth: 12, font: { size: 11 } } } } }, cfg.options || {});
  return (charts[id] = new Chart(document.getElementById(id), cfg));
}
const kpi = (k, v, s = '', cls = '') => `<div class="kpi ${cls}"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
const S = { raw: null, data: null, model: null, an: null, net: null, server: null };

/* ================= navigation ================= */
function go(step) {
  $$('.step').forEach(b => b.classList.toggle('active', b.dataset.step === step));
  $$('.page').forEach(p => p.classList.toggle('active', p.id === 'p-' + step));
  window.scrollTo({ top: 0 });
  requestAnimationFrame(() => Object.values(charts).forEach(c => { if ($('#p-' + step).contains(c.canvas)) c.resize(); }));
  if (step === 'defend') initNet();
  if (step === 'compare') renderCompare();
}
$$('.step').forEach(b => b.onclick = () => go(b.dataset.step));
document.addEventListener('click', e => { const g = e.target.closest('[data-go]'); if (g) go(g.dataset.go); });
const done = s => $(`.step[data-step="${s}"]`).classList.add('done');

/* ================= Python engine (optional) ================= */
const DEFAULT_SERVER = 'https://sdn-iot-framework.onrender.com';
async function api(path, body, timeout = 300000) {
  const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), timeout);
  try {
    const r = await fetch(S.server + path, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, signal: ctl.signal });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.detail || r.statusText);
    return j;
  } finally { clearTimeout(t); }
}
async function connectServer() {
  const chip = $('#engine'), cands = [];
  if (location.protocol.startsWith('http') && !location.hostname.endsWith('github.io')) cands.push('');
  cands.push(DEFAULT_SERVER);
  chip.className = 'chip wait'; chip.textContent = 'Python engine: waking up…';
  for (const c of cands) {
    S.server = c;
    try { const h = await api('/api/health', null, c ? 90000 : 4000); chip.className = 'chip on'; chip.textContent = `Python engine: online (scikit-learn ${h.versions.scikit_learn})`; S.serverOK = true; return; } catch (_) { }
  }
  S.serverOK = false; chip.className = 'chip'; chip.textContent = 'Python engine: offline (browser mode)';
}

/* ================= OVERVIEW ================= */
$('#ov-kpis').innerHTML = [['Detection accuracy', '96%', '+8 pts', 'vs best existing'], ['Latency', '65 ms', '−31.6%', 'vs best existing'], ['Throughput', '72 Mbps', '+30.9%', 'vs best existing'], ['Energy', '135 J', '−25.0%', 'vs best existing'], ['Controller overhead', '22%', '−37.1%', 'vs best existing']]
  .map(k => kpi(k[0], k[1], `<b>${k[2]}</b> ${k[3]}`)).join('');

/* ================= 1 · DATA ================= */
function parseCSV(text) {
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += ch; }
    else if (ch === '"') q = true; else if (ch === ',') { row.push(cur); cur = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i + 1] === '\n') i++; row.push(cur); cur = ''; if (row.length > 1 || row[0] !== '') rows.push(row); row = []; }
    else cur += ch;
  }
  if (cur !== '' || row.length) { row.push(cur); rows.push(row); }
  return rows;
}
function loadText(text, name) {
  const all = parseCSV(text), header = all[0].map(h => h.trim()), rows = all.slice(1).filter(r => r.length === header.length);
  if (rows.length < 30) { alert('The file needs a header row and at least 30 records.'); return; }
  let li = header.findIndex(h => /^(label|attack[ _]?type|attack|class|category)$/i.test(h));
  if (li < 0) li = header.findIndex(h => /label|attack|class/i.test(h));
  if (li < 0) li = header.length - 1;
  S.raw = { header, rows, name };
  $('#label-col').innerHTML = header.map((h, i) => `<option value="${i}"${i === li ? ' selected' : ''}>${esc(h)}</option>`).join('');
  build();
}
function build() {
  const { header, rows, name } = S.raw, li = +$('#label-col').value, maxRows = +$('#max-rows').value, steps = [];
  steps.push(`Read ${rows.length.toLocaleString()} records × ${header.length} columns`);
  const idCols = header.map((h, i) => i !== li && /^(id|no|index|unnamed.*|time|timestamp|flow[ _]?id|src[ _]?ip|dst[ _]?ip|source ip|destination ip|who_?ch)$/i.test(h.trim()) ? i : -1).filter(i => i >= 0);
  let feat = header.map((_, i) => i).filter(i => i !== li && !idCols.includes(i));
  const numeric = i => { let ok = 0, n = 0; for (const r of rows.slice(0, 300)) { const v = r[i].trim(); if (v === '') continue; n++; if (!isNaN(+v)) ok++; } return n > 0 && ok / n > 0.95; };
  const nonNum = feat.filter(i => !numeric(i)); feat = feat.filter(i => numeric(i));
  steps.push(`Removed identifier columns${idCols.length ? ': ' + idCols.map(i => header[i]).join(', ') : ' (none found)'}${nonNum.length ? `; ignored ${nonNum.length} text column(s)` : ''}`);
  let clean = rows.filter(r => r[li].trim() !== '' && feat.every(i => r[i].trim() !== '' && isFinite(+r[i])));
  steps.push(`Removed ${rows.length - clean.length} records with missing or infinite values`);
  const seen = new Set(), n1 = clean.length; clean = clean.filter(r => { const k = feat.map(i => r[i]).join(',') + r[li]; if (seen.has(k)) return false; seen.add(k); return true; });
  steps.push(`Removed ${n1 - clean.length} duplicate records`);
  const by = {}; clean.forEach(r => (by[r[li].trim()] = by[r[li].trim()] || []).push(r));
  let classes = Object.keys(by).filter(k => by[k].length >= 5);
  const counts0 = Object.fromEntries(classes.map(k => [k, by[k].length]));
  const normIdx = classes.findIndex(c => /^(normal|benign)$/i.test(c));
  const normal = normIdx >= 0 ? classes[normIdx] : classes.slice().sort((a, b) => by[b].length - by[a].length)[0];
  classes = [normal, ...classes.filter(c => c !== normal).sort()];
  if (classes.length < 2) { alert('The label column must contain at least two classes.'); return; }
  const cap = Math.ceil(maxRows / classes.length), rng = ML.rng(11); let bal = [];
  classes.forEach(k => { const a = by[k].slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } bal.push(...a.slice(0, cap)); });
  steps.push(`Balanced the classes: up to ${cap.toLocaleString()} records per class (${bal.length.toLocaleString()} used)`);
  let Xr = bal.map(r => feat.map(i => +r[i]));
  const keep = feat.map((_, j) => { let mn = Infinity, mx = -Infinity; for (const r of Xr) { mn = Math.min(mn, r[j]); mx = Math.max(mx, r[j]); } return mx > mn; });
  const feats = feat.filter((_, j) => keep[j]).map(i => header[i]);
  Xr = Xr.map(r => r.filter((_, j) => keep[j]));
  steps.push(`Selected ${feats.length} informative features (removed ${keep.filter(k => !k).length} constant)`);
  const mins = feats.map((_, j) => Math.min(...Xr.map(r => r[j]))), maxs = feats.map((_, j) => Math.max(...Xr.map(r => r[j])));
  const X = Xr.map(r => r.map((v, j) => (v - mins[j]) / ((maxs[j] - mins[j]) || 1)));
  steps.push('Scaled all features to the range 0–1 and encoded the labels');
  const y = bal.map(r => classes.indexOf(r[li].trim()));
  const med = feats.map((_, j) => { const c = Xr.map(r => r[j]).sort((a, b) => a - b); return c[c.length >> 1]; });
  S.data = { name, labelName: header[li], feats, X, Xr, y, classes, normal: 0, mins, maxs, med, steps, counts0, total: rows.length };
  S.model = null; S.an = null; resetNet();
  renderData();
}
function renderData() {
  const D = S.data;
  $('#data-out').classList.remove('hidden');
  $('#data-kpis').innerHTML = kpi('Dataset', esc(D.name.length > 22 ? D.name.slice(0, 20) + '…' : D.name), `${D.total.toLocaleString()} records`) + kpi('Records used', D.X.length.toLocaleString(), 'after cleaning & balancing') + kpi('Features', D.feats.length, 'numeric') + kpi('Classes', D.classes.length, `${D.classes.length - 1} attack types + normal`);
  $('#norm-note').textContent = `(normal traffic: “${D.classes[0]}”)`;
  $('#data-steps').innerHTML = D.steps.map(s => `<li>${esc(s)}</li>`).join('');
  chart('ch-classes', { type: 'bar', data: { labels: D.classes, datasets: [{ label: 'records in file', data: D.classes.map(c => D.counts0[c]), backgroundColor: '#cbd5e1' }, { label: 'used for training', data: D.classes.map((_, k) => D.y.filter(v => v === k).length), backgroundColor: D.classes.map((_, k) => PAL[k % PAL.length]) }] }, options: { scales: { y: { beginAtZero: true } } } });
  const H = S.raw.header, show = H.slice(0, 14);
  $('#data-head').innerHTML = `<thead><tr>${show.map(h => `<th>${esc(h)}</th>`).join('')}${H.length > 14 ? `<th>… +${H.length - 14}</th>` : ''}</tr></thead><tbody>${S.raw.rows.slice(0, 6).map(r => `<tr>${r.slice(0, 14).map(v => `<td>${esc(v)}</td>`).join('')}${H.length > 14 ? '<td></td>' : ''}</tr>`).join('')}</tbody>`;
  $('#prog-txt').textContent = 'Ready – click “Train hybrid IDS”.'; $('#det-out').classList.add('hidden');
  done('data');
}
const drop = $('#drop');
['dragover', 'dragenter'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', ev => { const f = ev.dataTransfer.files[0]; if (f) readFile(f, loadText); });
$('#file-data').onchange = e => { if (e.target.files[0]) readFile(e.target.files[0], loadText); };
$('#btn-sample').onclick = () => fetchText('data/sdn_iot_traffic_sample.csv', loadText);
$('#label-col').onchange = build; $('#max-rows').onchange = () => S.raw && build();
function readFile(f, cb) { const r = new FileReader(); r.onload = () => cb(r.result, f.name); r.readAsText(f); }
async function fetchText(url, cb) { try { const r = await fetch(url); if (!r.ok) throw 0; cb(await r.text(), url.split('/').pop()); } catch (_) { alert('Could not load the sample file. If you opened the page from disk, use a web server or upload the CSV from the data folder.'); } }

/* ================= 2 · DETECT ================= */
$('#btn-train').onclick = train;
async function train() {
  const D = S.data; if (!D) { go('data'); return; }
  const btn = $('#btn-train'), bar = $('#prog-bar'), txt = $('#prog-txt'); btn.disabled = true;
  const sp = ML.stratifiedSplit(D.y, 0.2, 42), K = D.classes.length;
  const Xtr = sp.tr.map(i => D.X[i]), ytr = sp.tr.map(i => D.y[i]), Xte = sp.te.map(i => D.X[i]), yte = sp.te.map(i => D.y[i]);
  const binner = ML.makeBinner(Xtr, 32), Btr = Xtr.map(binner.binRow), Bte = Xte.map(binner.binRow), t0 = performance.now();
  const nT = +$('#rf-trees').value, nR = +$('#gb-rounds').value;
  const rf = await ML.trainRF(Btr, ytr, K, { nTrees: nT, maxDepth: 14, minSplit: 4, mtry: Math.max(1, Math.round(Math.sqrt(D.feats.length))), nBins: binner.nBins, seed: 7 },
    (i, n) => { bar.style.width = i / n * 50 + '%'; txt.textContent = `Random Forest: tree ${i} of ${n}`; });
  const gb = await ML.trainGB(Btr, ytr, K, { rounds: nR, lr: 0.3, maxDepth: 4, lambda: 1, gamma: 0, minChild: 1, minSplit: 4, nBins: binner.nBins },
    (i, n) => { bar.style.width = 50 + i / n * 50 + '%'; txt.textContent = `Gradient boosting: round ${i} of ${n}`; });
  const hy = ML.hybrid([rf, gb], [0.5, 0.5]);
  const ev = { rf: ML.evaluate(rf, Bte, yte, K), gb: ML.evaluate(gb, Bte, yte, K), hybrid: ML.evaluate(hy, Bte, yte, K) };
  const secs = (performance.now() - t0) / 1000, ti = performance.now(); Bte.forEach(b => hy.proba(b)); const ms = (performance.now() - ti) / Bte.length;
  const normMed = D.feats.map((_, j) => { const c = Xtr.filter((_, i) => ytr[i] === 0).map(r => r[j]).sort((a, b) => a - b); return c.length ? c[c.length >> 1] : 0; });
  const pools = D.classes.map((_, k) => sp.te.filter(i => D.y[i] === k));
  const probs = { hybrid: Bte.map(b => hy.proba(b)) };
  S.model = { rf, gb, hybrid: hy, binner, ev, secs, ms, normMed, pools, Bte, yte, probs };
  txt.textContent = `Trained in ${fmt(secs, 1)} s on ${Xtr.length.toLocaleString()} records; tested on ${Xte.length.toLocaleString()} unseen records.`;
  btn.disabled = false; btn.textContent = '↻ Retrain'; renderDetect(); done('detect'); resetNet();
}
function auc(scores, pos) {
  const idx = scores.map((_, i) => i).sort((a, b) => scores[b] - scores[a]), P = pos.filter(Boolean).length, N = pos.length - P;
  let tp = 0, fp = 0, a = 0, px = 0, py = 0; const pts = [{ x: 0, y: 0 }];
  idx.forEach((i, j) => { pos[i] ? tp++ : fp++; if (j === idx.length - 1 || scores[idx[j + 1]] !== scores[i]) { const x = fp / (N || 1), y = tp / (P || 1); a += (x - px) * (y + py) / 2; px = x; py = y; pts.push({ x, y }); } });
  const st = Math.max(1, Math.floor(pts.length / 100)); return { auc: a, pts: pts.filter((_, i) => i % st === 0 || i === pts.length - 1) };
}
function renderDetect() {
  const D = S.data, M = S.model, E = M.ev, H = E.hybrid, C = D.classes;
  $('#det-out').classList.remove('hidden');
  const R = C.map((_, k) => auc(M.probs.hybrid.map(p => p[k]), M.yte.map(y => y === k))), mAuc = R.reduce((a, r) => a + r.auc, 0) / R.length;
  $('#det-kpis').innerHTML = kpi('Accuracy', fmt(H.accuracy * 100) + '%', 'hybrid, unseen test data', 'ok') + kpi('F1-score', fmt(H.macro.f1 * 100) + '%', 'macro average') + kpi('Precision', fmt(H.macro.precision * 100) + '%', 'macro average') + kpi('Recall', fmt(H.macro.recall * 100) + '%', 'macro average') + kpi('AUC', fmt(mAuc, 3), 'macro, one-vs-rest') + kpi('False alarms', fmt(H.fpr * 100) + '%', 'false-positive rate');
  const row = (n, e, hl) => `<tr${hl ? ' class="hl"' : ''}><td>${n}</td><td>${fmt(e.accuracy * 100)}</td><td>${fmt(e.macro.f1 * 100)}</td><td>${fmt(e.fpr * 100)}</td></tr>`;
  $('#det-models').innerHTML = '<thead><tr><th>Model</th><th>Accuracy %</th><th>F1 %</th><th>FPR %</th></tr></thead>' + row('Random Forest', E.rf) + row('Gradient boosting', E.gb) + row('<b>Hybrid (proposed)</b>', H, 1);
  $('#det-time').textContent = `Training ${fmt(M.secs, 1)} s · detection ${fmt(M.ms, 3)} ms per flow (in the browser)`;
  const mx = Math.max(...H.cm.flat()), col = v => { const t = v / mx; return `rgba(79,70,229,${0.08 + t * 0.9})`; };
  $('#det-cm').innerHTML = `<table><tr><th></th>${C.map(c => `<th>${esc(c.slice(0, 9))}</th>`).join('')}</tr>${H.cm.map((r, i) => `<tr><th style="text-align:right">${esc(C[i].slice(0, 9))}</th>${r.map(v => `<td class="c" style="background:${col(v)};color:${v / mx > .45 ? '#fff' : '#1e1b4b'}">${v}</td>`).join('')}</tr>`).join('')}</table><p class="muted small" style="text-align:center">rows = actual · columns = predicted</p>`;
  chart('ch-roc', { type: 'scatter', data: { datasets: [...R.map((r, k) => ({ label: `${C[k]} ${fmt(r.auc, 3)}`, data: r.pts, showLine: true, pointRadius: 0, borderWidth: 2, borderColor: PAL[k % PAL.length] })), { label: 'chance', data: [{ x: 0, y: 0 }, { x: 1, y: 1 }], showLine: true, pointRadius: 0, borderDash: [4, 4], borderColor: '#cbd5e1' }] },
    options: { plugins: { legend: { labels: { boxWidth: 8, font: { size: 10 } } } }, scales: { x: { min: 0, max: 1, title: { display: true, text: 'false-positive rate' } }, y: { min: 0, max: 1, title: { display: true, text: 'true-positive rate' } } } } });
  $('#srv-card').classList.toggle('hidden', !S.serverOK);
}
/* ---- analyse new traffic ---- */
$('#file-traffic').onchange = e => { if (e.target.files[0]) readFile(e.target.files[0], analyse); };
$('#btn-traffic-sample').onclick = () => fetchText('data/new_traffic_sample.csv', analyse);
function analyse(text, name) {
  const D = S.data, M = S.model; if (!M) { alert('Train the model first.'); return; }
  const all = parseCSV(text), H = all[0].map(h => h.trim()), rows = all.slice(1).filter(r => r.length === H.length);
  const idx = D.feats.map(f => H.indexOf(f)), miss = D.feats.filter((_, j) => idx[j] < 0);
  if (miss.length === D.feats.length) { alert('None of the trained feature columns were found in this file.'); return; }
  const li = H.indexOf(D.labelName);
  const res = rows.map((r, i) => {
    const x = D.feats.map((_, j) => { const v = idx[j] >= 0 ? +r[idx[j]] : NaN; const raw = isFinite(v) && r[idx[j]].trim() !== '' ? v : D.med[j]; return (raw - D.mins[j]) / ((D.maxs[j] - D.mins[j]) || 1); });
    const p = M.hybrid.proba(M.binner.binRow(x)), k = ML.argmax(p);
    return { i: i + 1, x, k, conf: p[k], truth: li >= 0 ? r[li].trim() : null };
  });
  S.an = { name, H, rows, res };
  const C = D.classes, cnt = C.map((_, k) => res.filter(r => r.k === k).length), atk = res.length - cnt[0];
  const withTruth = res.filter(r => r.truth != null), acc = withTruth.length ? withTruth.filter(r => C[r.k] === r.truth).length / withTruth.length : null;
  $('#an-out').classList.remove('hidden'); $('#btn-dl').classList.remove('hidden');
  $('#an-kpis').innerHTML = kpi('Records analysed', res.length, esc(name)) + kpi('Attacks detected', atk, `${fmt(atk / res.length * 100, 1)}% of traffic`, atk ? 'bad' : 'ok') + kpi('Normal', cnt[0], 'allowed') + (acc != null ? kpi('Accuracy on this file', fmt(acc * 100) + '%', 'label column found', 'ok') : kpi('Missing features', miss.length, miss.length ? 'filled with typical values' : 'all present'));
  chart('ch-an', { type: 'doughnut', data: { labels: C, datasets: [{ data: cnt, backgroundColor: C.map((_, k) => PAL[k % PAL.length]) }] }, options: { plugins: { legend: { position: 'right' } } } });
  const flagged = res.filter(r => r.k !== 0).sort((a, b) => b.conf - a.conf);
  $('#an-table').innerHTML = `<thead><tr><th>Record</th><th>Detected</th><th>Confidence</th>${li >= 0 ? '<th>Actual</th>' : ''}<th></th></tr></thead><tbody>` + (flagged.length ? flagged.slice(0, 100).map(r => `<tr><td>#${r.i}</td><td><b style="color:${PAL[r.k % PAL.length]}">${esc(C[r.k])}</b></td><td>${fmt(r.conf * 100, 1)}%</td>${li >= 0 ? `<td>${esc(r.truth)}</td>` : ''}<td><button class="btn ghost sm" data-why="${r.i}">Why?</button></td></tr>`).join('') : '<tr><td colspan="5">No attacks detected.</td></tr>') + '</tbody>';
}
$('#an-table').onclick = e => { const i = +e.target.dataset.why; if (!i) return; const r = S.an.res[i - 1]; explain(r.x, r.k, `Record #${i}`); };
$('#btn-dl').onclick = () => {
  const { H, rows, res } = S.an, C = S.data.classes, q = v => /[",\n]/.test(v) ? `"${String(v).replace(/"/g, '""')}"` : v;
  const out = [[...H, 'Predicted', 'Confidence', 'Is_Attack'].map(q).join(','), ...rows.map((r, i) => [...r, C[res[i].k], fmt(res[i].conf, 4), res[i].k !== 0 ? 1 : 0].map(q).join(','))].join('\n');
  const u = URL.createObjectURL(new Blob([out], { type: 'text/csv' })), a = document.createElement('a'); a.href = u; a.download = 'detection_results.csv'; a.click(); URL.revokeObjectURL(u);
};
/* ---- explanation (occlusion) ---- */
function explain(x, k, title) {
  const D = S.data, M = S.model, bin = r => M.binner.binRow(r), base = M.hybrid.proba(bin(x))[k];
  const con = D.feats.map((f, j) => { const r = x.slice(); r[j] = M.normMed[j]; return { f, j, d: base - M.hybrid.proba(bin(r))[k] }; }).sort((a, b) => b.d - a.d);
  const raw = (j, v) => v * (D.maxs[j] - D.mins[j]) + D.mins[j], top = con.slice(0, 8);
  $('#modal-title').textContent = `${title}: why “${D.classes[k]}”?`;
  $('#modal-text').innerHTML = `<p>Classified as <b>${esc(D.classes[k])}</b> with <b>${fmt(base * 100, 1)}%</b> confidence. Main reasons:</p><ul>${top.filter(c => c.d > 0.005).slice(0, 3).map(c => `<li><b>${esc(c.f)}</b> = ${fmt(raw(c.j, x[c.j]), 2)} (normal ≈ ${fmt(raw(c.j, M.normMed[c.j]), 2)}). Without it, confidence drops by ${fmt(c.d * 100, 1)} points.</li>`).join('') || '<li>Several features together; no single one dominates.</li>'}</ul>`;
  $('#modal').classList.remove('hidden');
  chart('ch-xai', { type: 'bar', data: { labels: top.map(c => c.f), datasets: [{ data: top.map(c => +fmt(c.d * 100, 2)), backgroundColor: top.map(c => c.d > 0 ? '#4f46e5' : '#cbd5e1') }] }, options: { maintainAspectRatio: false, indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { title: { display: true, text: 'confidence drop (points) when the feature is set to normal' } } } } });
}
$('#modal-x').onclick = () => $('#modal').classList.add('hidden');
$('#modal').onclick = e => { if (e.target.id === 'modal') $('#modal').classList.add('hidden'); };
/* ---- server validation ---- */
$('#btn-srv').onclick = async () => {
  const D = S.data, b = $('#btn-srv'), st = $('#srv-status'); b.disabled = true;
  const t0 = Date.now(), tm = setInterval(() => st.textContent = `Running 5-fold cross-validation with scikit-learn and XGBoost… ${Math.round((Date.now() - t0) / 1000)} s`, 500);
  try {
    const csv = [[...D.feats, D.labelName].join(','), ...D.Xr.map((r, i) => [...r, D.classes[D.y[i]]].join(','))].join('\n');
    await api('/api/dataset', { csv, name: D.name });
    const r = await api('/api/train', { rf_trees: 100, xgb_rounds: 100, cv_folds: 5 }, 600000);
    const P = v => fmt(v * 100, 2), row = (n, k) => `<tr${k === 'hybrid' ? ' class="hl"' : ''}><td>${n}</td><td>${P(r.results[k].accuracy)}</td><td>${P(r.results[k].macro_f1)}</td><td>${fmt(r.results[k].mcc, 3)}</td><td>${fmt(r.results[k].macro_auc, 4)}</td><td>${P(r.cv[k].accuracy_mean)} ± ${P(r.cv[k].accuracy_sd)}</td></tr>`;
    const t = r.tests, pv = x => x < 0.05 ? `<b style="color:#15803d">${x}</b> (significant)` : `${x} (not significant)`;
    $('#srv-out').innerHTML = `<div class="scroll"><table class="tbl"><thead><tr><th>Model</th><th>Accuracy %</th><th>F1 %</th><th>MCC</th><th>AUC</th><th>5-fold CV accuracy %</th></tr></thead>${row('Random Forest', 'rf')}${row('XGBoost', 'xgb')}${row('<b>Hybrid (proposed)</b>', 'hybrid')}</table></div>
      <p class="small">McNemar test, hybrid vs RF: p = ${pv(t.mcnemar_hybrid_vs_rf.p_value)} · hybrid vs XGBoost: p = ${pv(t.mcnemar_hybrid_vs_xgb.p_value)}</p><p class="muted small">Python ${r.versions.python} · scikit-learn ${r.versions.scikit_learn} · ${esc(r.params.boosting_library)} · ${r.timing.total_s} s on the server</p>`;
    st.textContent = '✔ Done';
  } catch (e) { st.textContent = '✘ ' + e.message; }
  clearInterval(tm); b.disabled = false;
};

/* ================= 3 · LIVE SDN DEFENCE ================= */
const DEV = [['🌡', 'Temp sensor'], ['📷', 'IP camera'], ['💡', 'Smart light'], ['❤', 'Health monitor'], ['🔒', 'Smart lock'], ['🚗', 'Vehicle unit'], ['⚙', 'Actuator'], ['📡', 'Gateway']];
const ip = i => '10.0.0.' + (i + 1), edge = i => 's' + (4 + (i >> 1));
function resetNet() {
  if (S.net && S.net.timer) clearInterval(S.net.timer);
  S.net = null; $('#btn-net').textContent = '▶ Start network';
  if ($('#p-defend').classList.contains('active')) initNet();
}
function initNet() {
  if (!S.model) {
    $('#net-kpis').innerHTML = `<div class="kpi" style="grid-column:1/-1"><div class="v" style="font-size:16px">Train the IDS first</div><div class="s">Go to <a href="#" data-go="${S.data ? 'detect' : 'data'}">step ${S.data ? 2 : 1}</a>; the live defence uses the model you trained.</div></div>`;
    drawTopo(); return;
  }
  if (S.net) return;
  S.net = { trust: Array(8).fill(100), blocked: new Map(), events: [], ledger: [], tl: [], st: { flows: 0, det: 0, iso: 0, innocent: 0, dropped: 0, ms: 0, n: 0 }, forced: null, timer: null, flash: {} };
  const D = S.data;
  $('#atk-type').innerHTML = D.classes.slice(1).map((c, i) => `<option value="${i + 1}">${esc(c)}</option>`).join('');
  $('#atk-src').innerHTML = DEV.map((d, i) => `<option value="${i}">${d[0]} ${d[1]} (h${i + 1})</option>`).join('');
  $('#atk-src').value = '4';
  $('#log').innerHTML = '';
  log(`ryu-manager --observe-links sdn_iot_ids.py`, 'y'); log('Controllers c1, c2 started (East-West sync on)'); ['s1', 's2', 's3', 's4', 's5', 's6', 's7'].forEach(s => log(`switch ${s} connected · OpenFlow 1.3 · table-miss → CONTROLLER`));
  log(`IDS model loaded: hybrid RF + gradient boosting (${D.classes.length} classes)`, 'g');
  ledgerAdd('MODEL_DEPLOYED', { model: 'hybrid RF+GB', dataset: D.name, accuracy: +fmt(S.model.ev.hybrid.accuracy, 4) });
  drawTopo(); renderNet();
}
function log(t, c = '') { const el = $('#log'); el.insertAdjacentHTML('beforeend', `<span class="${c}">[${new Date().toLocaleTimeString()}] ${esc(t)}</span>\n`); el.scrollTop = el.scrollHeight; }
function drawTopo() {
  const N = S.net, svg = $('#topo');
  const sw = { s1: [320, 95], s2: [170, 170], s3: [470, 170], s4: [95, 245], s5: [245, 245], s6: [395, 245], s7: [545, 245] };
  const hx = i => 58 + i * 75, hy = 330;
  let h = `<rect x="230" y="12" width="180" height="40" rx="9" fill="#1e1b4b"/><text x="320" y="30" fill="#fff" font-size="12" text-anchor="middle" font-weight="700">RYU c1 ⇄ c2</text><text x="320" y="45" fill="#a5b4fc" font-size="10" text-anchor="middle">${N && N.timer ? '● monitoring' : 'idle'} · hybrid IDS</text>`;
  Object.values(sw).forEach(([x, y]) => h += `<line x1="320" y1="52" x2="${x}" y2="${y - 15}" stroke="#c7d2fe" stroke-dasharray="3 4"/>`);
  [['s1', 's2'], ['s1', 's3'], ['s2', 's4'], ['s2', 's5'], ['s3', 's6'], ['s3', 's7']].forEach(([a, b]) => h += `<line x1="${sw[a][0]}" y1="${sw[a][1]}" x2="${sw[b][0]}" y2="${sw[b][1]}" stroke="#94a3b8" stroke-width="2"/>`);
  DEV.forEach((_, i) => { const [x, y] = sw[edge(i)]; const fl = N && N.flash[i] > Date.now(); h += `<line x1="${x}" y1="${y}" x2="${hx(i)}" y2="${hy - 22}" stroke="${fl ? '#dc2626' : '#94a3b8'}" stroke-width="${fl ? 3 : 2}"/>`; });
  Object.entries(sw).forEach(([n, [x, y]]) => h += `<circle cx="${x}" cy="${y}" r="15" fill="#eef0ff" stroke="#4f46e5" stroke-width="2"/><text x="${x}" y="${y + 4}" font-size="10" text-anchor="middle" font-weight="700" fill="#312e81">${n}</text>`);
  DEV.forEach((d, i) => {
    const t = N ? N.trust[i] : 100, bl = N && N.blocked.has(i), atk = N && N.forced && N.forced.src === i && N.forced.until > Date.now();
    const col = bl ? '#dc2626' : t >= 70 ? '#16a34a' : t >= 50 ? '#ea8a0c' : '#dc2626';
    h += `<g><rect x="${hx(i) - 30}" y="${hy - 22}" width="60" height="46" rx="9" fill="${bl ? '#fee2e2' : '#fff'}" stroke="${atk ? '#dc2626' : col}" stroke-width="${atk ? 3 : 2}"${atk ? ' stroke-dasharray="5 3"' : ''}/>
      <text x="${hx(i)}" y="${hy}" font-size="18" text-anchor="middle">${bl ? '⛔' : d[0]}</text><text x="${hx(i)}" y="${hy + 17}" font-size="9" text-anchor="middle" fill="#475569">h${i + 1} · ${Math.round(t)}</text>
      <text x="${hx(i)}" y="${hy + 38}" font-size="9" text-anchor="middle" fill="#64748b">${d[1]}</text></g>`;
  });
  svg.innerHTML = h;
}
$('#btn-net').onclick = () => {
  if (!S.model) { go(S.data ? 'detect' : 'data'); return; }
  initNet(); const N = S.net;
  if (N.timer) { clearInterval(N.timer); N.timer = null; $('#btn-net').textContent = '▶ Start network'; log('monitoring paused', 'y'); }
  else { N.timer = setInterval(tick, 1000); $('#btn-net').textContent = '■ Pause'; log('traffic started · polling flow statistics every 1 s', 'g'); tick(); }
  drawTopo();
};
$('#btn-atk').onclick = () => {
  if (!S.model) { go('detect'); return; }
  initNet(); if (!S.net.timer) $('#btn-net').click();
  const k = +$('#atk-type').value, src = +$('#atk-src').value;
  S.net.forced = { k, src, until: Date.now() + 15000 };
  log(`⚔ ${S.data.classes[k]} attack launched from h${src + 1} (${DEV[src][1]})`, 'r');
};
function tick() {
  const N = S.net, D = S.data, M = S.model, st = N.st, F = N.forced && N.forced.until > Date.now() ? N.forced : null;
  $('#atk-st').textContent = F ? `attack running: ${Math.ceil((F.until - Date.now()) / 1000)} s left` : (N.forced ? 'attack ended' : '');
  const flows = [];
  for (let i = 0; i < rint(7, 11); i++) flows.push({ k: 0, src: rint(0, 7) });
  if (F) for (let i = 0; i < rint(5, 8); i++) flows.push({ k: F.k, src: F.src });
  let a = 0, n = 0;
  flows.forEach(f => {
    const pool = M.pools[f.k]; if (!pool || !pool.length) return;
    st.flows++;
    if (N.blocked.has(f.src)) { st.dropped++; return; }
    const x = D.X[pick(pool)], t0 = performance.now(), p = M.hybrid.proba(M.binner.binRow(x)); st.ms += performance.now() - t0; st.n++;
    const k = ML.argmax(p), conf = p[k];
    if (k === 0) { n++; N.trust[f.src] = Math.min(100, N.trust[f.src] + 1.5); return; }
    a++; st.det++; N.flash[f.src] = Date.now() + 900;
    const innocent = !(F && f.src === F.src);
    const before = N.trust[f.src]; N.trust[f.src] = Math.max(0, before - (conf > 0.8 ? 18 : conf > 0.6 ? 10 : 5));
    let action = 'alert';
    const block = $('#trust-on').checked ? N.trust[f.src] < 50 : conf >= 0.5;
    if (block && !N.blocked.has(f.src)) {
      N.blocked.set(f.src, D.classes[k]); action = 'ISOLATED'; st.iso++; if (innocent) st.innocent++;
      log(`${D.classes[k]} from h${f.src + 1} (${ip(f.src)}) conf ${fmt(conf, 2)} trust ${Math.round(N.trust[f.src])} → flow_mod ${edge(f.src)}: priority=100, ip, nw_src=${ip(f.src)}, actions=drop`, 'r');
      ledgerAdd('ISOLATE', { device: `h${f.src + 1}`, ip: ip(f.src), attack: D.classes[k], confidence: +fmt(conf, 3), trust: Math.round(N.trust[f.src]), rule: `${edge(f.src)} drop nw_src=${ip(f.src)}`, mode: $('#trust-on').checked ? 'trust-aware' : 'block on first alert' });
    }
    N.events.unshift({ t: new Date().toLocaleTimeString(), src: f.src, k, conf, action, x, innocent });
  });
  N.events = N.events.slice(0, 80);
  N.tl.push({ t: new Date().toLocaleTimeString().slice(0, 8), a, n }); if (N.tl.length > 40) N.tl.shift();
  renderNet(); drawTopo();
}
function renderNet() {
  const N = S.net, st = N.st, D = S.data;
  $('#net-kpis').innerHTML = kpi('Flows analysed', st.flows, `${st.dropped} dropped by rules`) + kpi('Attacks detected', st.det, '', st.det ? 'bad' : '') + kpi('Devices isolated', st.iso, 'OpenFlow DROP rules') + kpi('Innocent blocked', st.innocent, $('#trust-on').checked ? 'trust-aware' : 'block on first alert', st.innocent ? 'bad' : 'ok') + kpi('Detection time', st.n ? fmt(st.ms / st.n, 2) + ' ms' : '–', 'per flow');
  const ch = charts['ch-time'], L = N.tl.map(x => x.t);
  if (ch && ch.canvas.isConnected) { ch.data.labels = L; ch.data.datasets[0].data = N.tl.map(x => x.n); ch.data.datasets[1].data = N.tl.map(x => x.a); ch.update('none'); }
  else chart('ch-time', { type: 'line', data: { labels: L, datasets: [{ label: 'normal', data: N.tl.map(x => x.n), borderColor: '#16a34a', pointRadius: 0, tension: .3 }, { label: 'attacks detected', data: N.tl.map(x => x.a), borderColor: '#dc2626', backgroundColor: 'rgba(220,38,38,.12)', fill: true, pointRadius: 0, tension: .3 }] }, options: { scales: { y: { beginAtZero: true }, x: { ticks: { maxTicksLimit: 6 } } } } });
  $('#trust').innerHTML = DEV.map((d, i) => { const t = N.trust[i], col = N.blocked.has(i) ? '#dc2626' : t >= 70 ? '#16a34a' : t >= 50 ? '#ea8a0c' : '#dc2626';
    return `<div class="t">${d[0]} h${i + 1} <span class="muted">${d[1]}</span><b style="float:right;color:${col}">${Math.round(t)}${N.blocked.has(i) ? ` ⛔<button data-unblock="${i}">release</button>` : ''}</b><div class="bar"><i style="width:${t}%;background:${col}"></i></div></div>`; }).join('');
  $('#ev-table tbody').innerHTML = N.events.slice(0, 30).map((e, j) => `<tr><td>${e.t}</td><td>${DEV[e.src][0]} h${e.src + 1}</td><td><b style="color:${PAL[e.k % PAL.length]}">${esc(D.classes[e.k])}</b>${e.innocent ? ' <span class="muted small">(false alarm)</span>' : ''}</td><td>${fmt(e.conf * 100, 0)}%</td><td>${e.action === 'ISOLATED' ? '<span class="badge" style="background:#dc2626">ISOLATED</span>' : 'alert'}</td><td><button class="btn ghost sm" data-ev="${j}">Why?</button></td></tr>`).join('') || '<tr><td colspan="6" class="muted">No detections yet. Start the network and launch an attack.</td></tr>';
  renderLedger();
}
$('#ev-table').onclick = e => { const j = e.target.dataset.ev; if (j == null) return; const ev = S.net.events[+j]; explain(ev.x, ev.k, `h${ev.src + 1} flow`); };
$('#trust').onclick = e => { const i = e.target.dataset.unblock; if (i == null) return; const N = S.net; N.blocked.delete(+i); N.trust[+i] = 60; log(`administrator released h${+i + 1} – DROP rule removed`, 'y'); ledgerAdd('RELEASE', { device: `h${+i + 1}`, by: 'administrator' }); renderNet(); drawTopo(); };
$('#trust-on').onchange = () => { if (!S.net) return; const N = S.net; N.blocked.clear(); N.trust.fill(100); Object.assign(N.st, { iso: 0, innocent: 0, dropped: 0 }); log(`mitigation mode: ${$('#trust-on').checked ? 'trust-aware (proposed)' : 'block on first alert (baseline)'} – counters reset`, 'y'); renderNet(); drawTopo(); };
/* ---- hash-chained ledger ---- */
async function sha256(t) { if (crypto.subtle) { const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)); return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join(''); } let h = 5381; for (const ch of t) h = (h * 33 ^ ch.charCodeAt(0)) >>> 0; return h.toString(16).padStart(64, '0'); }
const body = b => JSON.stringify({ i: b.i, ts: b.ts, type: b.type, data: b.data, prev: b.prev });
let q = Promise.resolve();
function ledgerAdd(type, data) { const N = S.net; q = q.then(async () => { const prev = N.ledger.length ? N.ledger[N.ledger.length - 1].hash : '0'.repeat(64); const b = { i: N.ledger.length, ts: new Date().toISOString(), type, data, prev }; b.hash = await sha256(body(b)); N.ledger.push(b); renderLedger(); }); }
function renderLedger() { const N = S.net; if (!N) return; $('#ledger').innerHTML = '<thead><tr><th>#</th><th>Event</th><th>Details</th><th>Hash</th></tr></thead>' + N.ledger.slice().reverse().slice(0, 20).map(b => `<tr><td>${b.i}</td><td><b>${b.type}</b></td><td style="white-space:normal">${esc(Object.entries(b.data).map(([k, v]) => k + '=' + v).join(', '))}</td><td class="muted"><code>${b.hash.slice(0, 10)}…</code></td></tr>`).join(''); }
$('#btn-verify').onclick = async () => { const N = S.net; if (!N) return; let bad = -1; for (let i = 0; i < N.ledger.length; i++) { const b = N.ledger[i]; if (b.prev !== (i ? N.ledger[i - 1].hash : '0'.repeat(64)) || b.hash !== await sha256(body(b))) { bad = i; break; } } $('#ledger-st').innerHTML = bad < 0 ? `<b style="color:#15803d">✔ ${N.ledger.length} records verified – untampered</b>` : `<b style="color:#dc2626">✘ tampering detected at record #${bad}</b>`; };
$('#btn-tamper').onclick = () => { const N = S.net; if (!N || N.ledger.length < 2) { alert('Launch an attack first so the ledger has records.'); return; } const b = N.ledger[N.ledger.length - 1]; b.data = Object.assign({}, b.data, { attack: 'NONE (edited)' }); renderLedger(); $('#ledger-st').innerHTML = `record #${b.i} was edited – press <b>Verify integrity</b>`; };

/* ================= 4 · COMPARE ================= */
const A = ['Traditional SDN-IoT', 'Security-Focused SDN-IoT', 'Efficiency-Focused SDN-IoT', 'Proposed framework'], AC = ['#94a3b8', '#f59e0b', '#38bdf8', '#4f46e5'];
const T1 = { lat: [120, 150, 95, 65], thr: [45, 38, 55, 72], energy: [210, 260, 180, 135], acc: [68, 88, 62, 96], ovh: [42, 55, 35, 22] };
const MET = [{ k: 'acc', l: 'Detection accuracy (%)', d: 1 }, { k: 'lat', l: 'Latency (ms)', lo: 1, d: 1 }, { k: 'thr', l: 'Throughput (Mbps)', d: 1 }, { k: 'energy', l: 'Energy (J)', lo: 1, d: 0 }, { k: 'ovh', l: 'Controller overhead (%)', lo: 1, d: 1 }, { k: 'pdr', l: 'Packet delivery (%)', d: 2 }];
const ATK = { 'DDoS / Flooding': { load: 1.0, drop: 0.05, diff: 1.0 }, 'Blackhole': { load: 0.25, drop: 0.85, diff: 1.3 }, 'Grayhole': { load: 0.2, drop: 0.45, diff: 1.8 }, 'TDMA scheduling': { load: 0.4, drop: 0.3, diff: 1.1 }, 'Spoofing': { load: 0.3, drop: 0.2, diff: 1.5 }, 'Mixed (all types)': { load: 0.45, drop: 0.4, diff: 1.4 }, 'None': { load: 0, drop: 0, diff: 1 } };
const REF = { nodes: 50, load: 50, bw: 100, attack: 'DDoS / Flooding', intensity: 20, multi: true, controllers: 2, routing: true, agg: true, edge: true, trustOn: true, crypto: 'ascon', ids: 'hybrid' };
const PRESETS = { 'Thesis (Table I)': {}, 'Smart city': { nodes: 200, load: 75, intensity: 25, attack: 'Mixed (all types)', controllers: 3 }, 'DDoS stress test': { nodes: 100, load: 60, intensity: 70 }, 'Healthcare': { nodes: 40, load: 35, intensity: 10, attack: 'Spoofing' }, 'Industrial IoT': { nodes: 80, load: 55, intensity: 35, attack: 'Grayhole' } };
const CRY = { none: 0, ascon: 0.22, aes256: 1.0 }, IDSA = { hybrid: 96, sig: 72 };
function profile(i, p) {
  if (i === 0) return { kappa: 1.0, C: 1, resp: 0.15, crypto: 0, route: 0, edge: 0, ids: 68 };
  if (i === 1) return { kappa: 1.15, C: 1, resp: 0.65, crypto: 1.0, route: 0, edge: 0, ids: 88 };
  if (i === 2) return { kappa: 0.75, C: 1, resp: 0.10, crypto: 0, route: 0.6, edge: 0.3, ids: 62 };
  return { kappa: p.agg ? 0.55 : 0.85, C: p.multi ? p.controllers : 1, resp: p.trustOn ? 0.9 : 0.7, crypto: CRY[p.crypto], route: p.routing ? 0.85 : 0.2, edge: p.edge ? 0.6 : 0, ids: IDSA[p.ids] };
}
function rawM(pr, p) {
  const n = p.nodes / 50, rho = p.load / 100, a = p.intensity / 100, T = ATK[p.attack];
  let acc = 100 - (100 - pr.ids) * T.diff * (1 + 0.6 * (a - 0.2)) * (1 + 0.05 * Math.log2(Math.max(n, 0.2)));
  if (p.attack === 'Spoofing' && pr.crypto === 0) acc -= 8;
  acc = clamp(acc, 35, 99.9);
  const m = acc / 100 * pr.resp, atk = a * T.load * (1 - m), rhoEff = Math.min(0.96, rho * (1 - 0.22 * pr.route) + atk * 0.7), Q = 1 / (1 - rhoEff);
  const ctrl = n * pr.kappa * (1 + 2 * atk) / Math.sqrt(pr.C) * (1 - 0.35 * pr.edge), drop = a * T.drop * (1 - m) + Math.max(0, rhoEff - 0.75) * 0.6;
  return { acc, drop, lat: 1 + 0.25 * ctrl + 0.6 * Q + 0.35 * pr.crypto + 1.2 * drop, thr: (p.bw / 100) * Math.min(rho, 1 - atk * 0.7) * (1 - drop) / (1 + 0.12 * pr.crypto) * (1 + 0.25 * pr.route),
    energy: n * (1 + 0.5 * pr.crypto + 0.15 * pr.kappa * (1 + 2 * atk) + 1.5 * drop + 0.4 * atk) * (1 - 0.15 * pr.edge), ovh: ctrl / (ctrl + 3) };
}
const CAL = A.map((_, i) => { const r = rawM(profile(i, REF), REF); return { lat: T1.lat[i] / r.lat, thr: T1.thr[i] / r.thr, energy: T1.energy[i] / r.energy, ovh: T1.ovh[i] / r.ovh }; });
const evalScn = p => A.map((_, i) => { const r = rawM(profile(i, p), p), loss = clamp(100 * r.drop + 0.4, 0, 100); return { lat: r.lat * CAL[i].lat, thr: r.thr * CAL[i].thr, energy: r.energy * CAL[i].energy, acc: r.acc, ovh: clamp(r.ovh * CAL[i].ovh, 1, 95), pdr: 100 - loss }; });
let P = Object.assign({}, REF), metric = 'acc';
$('#presets').innerHTML = Object.keys(PRESETS).map(k => `<button data-p="${k}">${k}</button>`).join('');
$('#presets').onclick = e => { const k = e.target.dataset.p; if (!k) return; P = Object.assign({}, REF, PRESETS[k]); syncCtl(); renderCompare(); };
$('#s-attack').innerHTML = Object.keys(ATK).map(k => `<option>${k}</option>`).join('');
$('#metric-tabs').innerHTML = MET.map(m => `<button data-m="${m.k}">${m.l.replace(/ \(.*/, '')}</button>`).join('');
$('#metric-tabs').onclick = e => { const m = e.target.dataset.m; if (!m) return; metric = m; renderCompare(); };
function syncCtl() { $('#s-nodes').value = P.nodes; $('#s-load').value = P.load; $('#s-attack').value = P.attack; $('#s-int').value = P.intensity; }
[['#s-nodes', 'nodes'], ['#s-load', 'load'], ['#s-int', 'intensity'], ['#s-attack', 'attack']].forEach(([s, k]) => $(s).oninput = e => { P[k] = k === 'attack' ? e.target.value : +e.target.value; renderCompare(); });
syncCtl();
function renderCompare() {
  const R = evalScn(P), m = MET.find(x => x.k === metric), isRef = Object.keys(REF).every(k => P[k] === REF[k]);
  $('#v-nodes').textContent = P.nodes; $('#v-load').textContent = P.load + '%'; $('#v-int').textContent = P.intensity + '%';
  $$('#presets button').forEach(b => b.classList.toggle('on', Object.keys(REF).every(k => P[k] === Object.assign({}, REF, PRESETS[b.dataset.p])[k])));
  $$('#metric-tabs button').forEach(b => b.classList.toggle('on', b.dataset.m === metric));
  $('#ref-badge').innerHTML = isRef ? '<span class="badge" style="background:#15803d">Reference = thesis Table I</span>' : '<span class="badge" style="background:#4f46e5">Custom scenario</span>';
  const vals = R.map(r => +fmt(r[metric], m.d));
  if (charts['ch-cmp'] && charts['ch-cmp'].canvas.isConnected) { const c = charts['ch-cmp']; c.data.datasets[0].data = vals; c.data.datasets[0].label = m.l; c.update('none'); }
  else chart('ch-cmp', { type: 'bar', data: { labels: A, datasets: [{ label: m.l, data: vals, backgroundColor: AC }] }, options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } } });
  $('#cmp-table').innerHTML = `<thead><tr><th>Approach</th>${MET.map(x => `<th>${x.l}${x.lo ? ' ↓' : ' ↑'}</th>`).join('')}</tr></thead><tbody>` + A.map((a, i) => `<tr${i === 3 ? ' class="hl"' : ''}><td>${a}</td>${MET.map(x => { const col = R.map(r => r[x.k]), best = x.lo ? Math.min(...col) : Math.max(...col); return `<td${R[i][x.k] === best ? ' style="color:#15803d;font-weight:700"' : ''}>${fmt(R[i][x.k], x.d)}</td>`; }).join('')}</tr>`).join('') + '</tbody>';
  // ablation
  const parts = [['Full framework', {}], ['− multi-controller', { multi: false }], ['− adaptive routing', { routing: false }], ['− flow aggregation', { agg: false }], ['− edge filtering', { edge: false }], ['− trust-aware mitigation', { trustOn: false }], ['− lightweight crypto (AES-256)', { crypto: 'aes256' }], ['− hybrid IDS (signatures)', { ids: 'sig' }]];
  const av = parts.map(([, o]) => +fmt(evalScn(Object.assign({}, P, o))[3][metric], m.d));
  $('#abl-metric').textContent = `(${m.l}${m.lo ? ', lower is better' : ', higher is better'})`;
  chart('ch-abl', { type: 'bar', data: { labels: parts.map(x => x[0]), datasets: [{ data: av, backgroundColor: av.map((_, i) => i ? '#c7d2fe' : '#4f46e5') }] }, options: { indexAxis: 'y', plugins: { legend: { display: false } } } });
}
$('#btn-sim').onclick = async () => {
  const b = $('#btn-sim'), st = $('#sim-st');
  if (!S.serverOK) { st.textContent = 'The Python engine is offline – try again in a minute (free servers sleep when idle).'; connectServer(); return; }
  b.disabled = true; const t0 = Date.now(), tm = setInterval(() => st.textContent = `Simulating packets… ${Math.round((Date.now() - t0) / 1000)} s`, 500);
  try {
    const r = await api('/api/simulate', { scenario: P, seeds: 3, fidelity: 'quick', use_trained_model: false }, 600000);
    const keys = ['traditional', 'security', 'efficiency', 'proposed'], sm = r.summary;
    const rows = [['latency_ms', 'Latency (ms)', 1, 2], ['throughput_mbps', 'Throughput (Mbps)', 0, 1], ['pdr_pct', 'Packet delivery (%)', 0, 2], ['controller_util_pct', 'Controller load (%)', 1, 1], ['detection_accuracy_pct', 'Detection accuracy (%)', 0, 1], ['false_blocks', 'Innocent devices blocked', 1, 1]];
    const A2 = R => { const v = keys.map(k => sm[k][R[0]].mean); return v; };
    const an = evalScn(P), amap = { latency_ms: 'lat', throughput_mbps: 'thr', pdr_pct: 'pdr', controller_util_pct: 'ovh', detection_accuracy_pct: 'acc' };
    let agree = 0, tot = 0;
    const html = rows.map(R => {
      const v = A2(R), lo = R[2], best = v.slice(0, 3).filter(x => x != null), bb = lo ? Math.min(...best) : Math.max(...best), pv = v[3];
      let ok = '';
      if (amap[R[0]] && pv != null) { const av = an.map(x => x[amap[R[0]]]), ab = lo ? Math.min(...av.slice(0, 3)) : Math.max(...av.slice(0, 3)); const s1 = lo ? ab - av[3] : av[3] - ab, s2 = lo ? bb - pv : pv - bb; tot++; const same = Math.sign(s1) === Math.sign(s2) || Math.abs(s2) < 1e-9; if (same) agree++; ok = same ? '✔' : '✘'; }
      return `<tr><td>${R[1]}${lo ? ' ↓' : ' ↑'}</td>${v.map((x, i) => `<td${x === (lo ? Math.min(...v.filter(y => y != null)) : Math.max(...v.filter(y => y != null))) ? ' style="color:#15803d;font-weight:700"' : ''}${i === 3 ? ' class="hlc"' : ''}>${x == null ? '–' : fmt(x, R[3])}</td>`).join('')}<td>${ok}</td></tr>`;
    }).join('');
    const pk = keys.reduce((s, k) => s + sm[k].packets_simulated.mean * r.seeds, 0);
    $('#sim-out').innerHTML = `<div class="scroll"><table class="tbl"><thead><tr><th>Measured</th><th>Trad.</th><th>Security</th><th>Efficiency</th><th>Proposed</th><th>Agrees with model</th></tr></thead><tbody>${html}</tbody></table></div><p class="small"><b>${agree}/${tot}</b> metrics agree in direction. ${Math.round(pk).toLocaleString()} packets simulated in ${fmt(r.wall_s, 1)} s (mean of ${r.seeds} runs).</p>`;
    st.textContent = '✔ Done';
  } catch (e) { st.textContent = '✘ ' + e.message; }
  clearInterval(tm); b.disabled = false;
};

/* ================= start ================= */
drawTopo(); connectServer().then(() => { if (S.model) $('#srv-card').classList.toggle('hidden', !S.serverOK); });
window.DEMO = { S, go, train, analyse, explain };
})();
