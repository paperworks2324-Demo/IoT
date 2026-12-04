/* lab.js – Scenario Evaluation: dynamic what-if analysis of the
 * Secure and Efficient SDN Framework for IoT Applications.
 *
 * An analytical performance model (queueing + control-plane load + attack/mitigation terms).
 * Each approach is calibrated so that the REFERENCE scenario reproduces Table I exactly;
 * any other scenario is computed relative to that reference.
 */
const LAB = (() => {
  'use strict';
  const $ = s => document.querySelector(s);
  const fmt = (v, d = 2) => Number(v).toFixed(d);
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  const A = ['Traditional SDN-IoT', 'Security-Focused SDN-IoT', 'Efficiency-Focused SDN-IoT', 'Proposed SDN-IoT Framework'];
  const SHORT = ['Traditional', 'Security-Focused', 'Efficiency-Focused', 'Proposed'];
  const COL = ['#94a3b8', '#f59e0b', '#38bdf8', '#7c3aed'];
  const T1 = { lat: [120, 150, 95, 65], thr: [45, 38, 55, 72], energy: [210, 260, 180, 135], acc: [68, 88, 62, 96], ovh: [42, 55, 35, 22] };
  const METRICS = [
    { k: 'lat', label: 'Latency (ms)', lower: true, d: 1 },
    { k: 'thr', label: 'Throughput (Mbps)', d: 1 },
    { k: 'energy', label: 'Energy (J)', lower: true, d: 0 },
    { k: 'acc', label: 'Detection accuracy (%)', d: 1 },
    { k: 'ovh', label: 'Controller overhead (%)', lower: true, d: 1 },
    { k: 'pdr', label: 'Packet delivery ratio (%)', d: 2 },
    { k: 'loss', label: 'Packet loss (%)', lower: true, d: 2 },
    { k: 'dtime', label: 'Detection time (ms)', lower: true, d: 0 }
  ];
  const ATK = { // load = share of capacity an unmitigated attack consumes; drop = packets it destroys; diff = detection difficulty
    'None': { load: 0, drop: 0, diff: 1 },
    'DDoS / Flooding': { load: 1.0, drop: 0.05, diff: 1.0 },
    'Blackhole': { load: 0.25, drop: 0.85, diff: 1.3 },
    'Grayhole': { load: 0.2, drop: 0.45, diff: 1.8 },
    'TDMA scheduling': { load: 0.4, drop: 0.3, diff: 1.1 },
    'Spoofing': { load: 0.3, drop: 0.2, diff: 1.5 },
    'Mixed (all types)': { load: 0.45, drop: 0.4, diff: 1.4 }
  };
  const CRYPTO = { 'none': ['No encryption', 0], 'ascon': ['ASCON-128 (lightweight AEAD)', 0.22], 'ecc': ['ECC-160 + AES-CTR', 0.35], 'aes128': ['AES-128-GCM', 0.6], 'aes256': ['AES-256 + RSA-2048', 1.0] };
  const IDS = { hybrid: ['Hybrid RF + XGBoost', 96], rf: ['Random Forest', 93.5], xgb: ['XGBoost', 93], sig: ['Signature-only (no ML)', 72] };
  const REF = { nodes: 50, load: 50, bw: 100, attack: 'DDoS / Flooding', intensity: 20, multi: true, controllers: 2, routing: true, agg: true, edge: true, trustOn: true, crypto: 'ascon', ids: 'hybrid', useMeasured: false };
  const PRESETS = {
    'Thesis reference (Table I)': {},
    'Smart city – dense, heavy load': { nodes: 200, load: 75, intensity: 25, attack: 'Mixed (all types)', controllers: 3 },
    'Healthcare monitoring – low latency': { nodes: 40, load: 35, intensity: 10, attack: 'Spoofing', crypto: 'ascon' },
    'DDoS stress test': { nodes: 100, load: 60, intensity: 70, attack: 'DDoS / Flooding' },
    'Industrial IoT – insider routing attack': { nodes: 80, load: 55, intensity: 35, attack: 'Grayhole' },
    'Smart agriculture – sparse, low power': { nodes: 25, load: 20, bw: 20, intensity: 15, attack: 'Blackhole', crypto: 'ascon' },
    'No attack (clean network)': { intensity: 0, attack: 'None' }
  };
  let P = Object.assign({}, REF);

  /* ---------------- model ---------------- */
  function profile(i, p) {
    if (i === 0) return { kappa: 1.0, C: 1, resp: 0.15, crypto: 0, route: 0, edge: 0, ids: 68, dt: 900 };
    if (i === 1) return { kappa: 1.15, C: 1, resp: 0.65, crypto: 1.0, route: 0, edge: 0, ids: 88, dt: 420 };
    if (i === 2) return { kappa: 0.75, C: 1, resp: 0.10, crypto: 0, route: 0.6, edge: 0.3, ids: 62, dt: 1250 };
    let ids = IDS[p.ids][1];
    if (p.useMeasured && window.APP && APP.S.model) ids = APP.S.model.evals[p.ids === 'sig' ? 'hybrid' : p.ids === 'xgb' ? 'gb' : p.ids].accuracy * 100;
    return { kappa: p.agg ? 0.55 : 0.85, C: p.multi ? p.controllers : 1, resp: p.trustOn ? 0.9 : 0.7, crypto: CRYPTO[p.crypto][1], route: p.routing ? 0.85 : 0.2, edge: p.edge ? 0.6 : 0, ids, dt: (p.ids === 'sig' ? 520 : 150) * (p.edge ? 1 : 1.6) };
  }
  function raw(pr, p) {
    const n = p.nodes / 50, rho = p.load / 100, a = p.intensity / 100, T = ATK[p.attack];
    let acc = 100 - (100 - pr.ids) * T.diff * (1 + 0.6 * (a - 0.2)) * (1 + 0.05 * Math.log2(Math.max(n, 0.2)));
    if (p.attack === 'Spoofing' && pr.crypto === 0) acc -= 8;          // no message authentication
    acc = clamp(acc, 35, 99.9);
    const m = acc / 100 * pr.resp;                                    // share of attack traffic removed
    const atk = a * T.load * (1 - m);                                 // residual attack load
    const rhoEff = Math.min(0.96, rho * (1 - 0.22 * pr.route) + atk * 0.7);
    const Q = 1 / (1 - rhoEff);                                       // M/M/1-style queueing factor
    const ctrl = n * pr.kappa * (1 + 2 * atk) / Math.sqrt(pr.C) * (1 - 0.35 * pr.edge);
    const drop = a * T.drop * (1 - m) + Math.max(0, rhoEff - 0.75) * 0.6;
    return {
      acc, drop, ctrl,
      lat: 1 + 0.25 * ctrl + 0.6 * Q + 0.35 * pr.crypto + 1.2 * drop,
      thr: (p.bw / 100) * Math.min(rho, 1 - atk * 0.7) * (1 - drop) / (1 + 0.12 * pr.crypto) * (1 + 0.25 * pr.route),
      energy: n * (1 + 0.5 * pr.crypto + 0.15 * pr.kappa * (1 + 2 * atk) + 1.5 * drop + 0.4 * atk) * (1 - 0.15 * pr.edge),
      ovh: ctrl / (ctrl + 3),
      dtime: pr.dt * (1 + 0.12 * Math.max(0, n - 1) / Math.sqrt(pr.C)) * (1 + 0.3 * a)
    };
  }
  let K = null; // calibration constants
  function calibrate() { K = A.map((_, i) => { const r = raw(profile(i, REF), REF); return { lat: T1.lat[i] / r.lat, thr: T1.thr[i] / r.thr, energy: T1.energy[i] / r.energy, ovh: T1.ovh[i] / r.ovh }; }); }
  function evaluate(p) {
    if (!K) calibrate();
    return A.map((_, i) => {
      const r = raw(profile(i, p), p), loss = clamp(100 * r.drop + 0.4, 0, 100);
      return { lat: r.lat * K[i].lat, thr: r.thr * K[i].thr, energy: r.energy * K[i].energy, acc: r.acc, ovh: clamp(r.ovh * K[i].ovh, 1, 95), pdr: 100 - loss, loss, dtime: r.dtime };
    });
  }

  /* ---------------- statistics ---------------- */
  function gauss(r) { let u = 0, v = 0; while (!u) u = r(); while (!v) v = r(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); }
  function lgamma(x) { const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5]; let y = x, t = x + 5.5; t -= (x + 0.5) * Math.log(t); let s = 1.000000000190015; for (const v of c) s += v / ++y; return -t + Math.log(2.5066282746310005 * s / x); }
  function betacf(a, b, x) { let qab = a + b, qap = a + 1, qam = a - 1, c = 1, d = 1 - qab * x / qap; if (Math.abs(d) < 1e-30) d = 1e-30; d = 1 / d; let h = d;
    for (let m = 1; m <= 200; m++) { const m2 = 2 * m; let aa = m * (b - m) * x / ((qam + m2) * (a + m2)); d = 1 + aa * d; if (Math.abs(d) < 1e-30) d = 1e-30; c = 1 + aa / c; if (Math.abs(c) < 1e-30) c = 1e-30; d = 1 / d; h *= d * c;
      aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2)); d = 1 + aa * d; if (Math.abs(d) < 1e-30) d = 1e-30; c = 1 + aa / c; if (Math.abs(c) < 1e-30) c = 1e-30; d = 1 / d; const del = d * c; h *= del; if (Math.abs(del - 1) < 3e-12) break; } return h; }
  function ibeta(x, a, b) { if (x <= 0) return 0; if (x >= 1) return 1; const bt = Math.exp(lgamma(a + b) - lgamma(a) - lgamma(b) + a * Math.log(x) + b * Math.log(1 - x)); return x < (a + 1) / (a + b + 2) ? bt * betacf(a, b, x) / a : 1 - bt * betacf(b, a, 1 - x) / b; }
  const tTwoTail = (t, df) => ibeta(df / (df + t * t), df / 2, 0.5);
  const mean = a => a.reduce((s, v) => s + v, 0) / a.length;
  const sd = a => { const m = mean(a); return Math.sqrt(a.reduce((s, v) => s + (v - m) ** 2, 0) / (a.length - 1)); };
  function welch(x, y) { const vx = sd(x) ** 2 / x.length, vy = sd(y) ** 2 / y.length, t = (mean(x) - mean(y)) / Math.sqrt(vx + vy); const df = (vx + vy) ** 2 / (vx * vx / (x.length - 1) + vy * vy / (y.length - 1)); return { t, df, p: tTwoTail(Math.abs(t), df) }; }
  function tcrit(df) { let lo = 0, hi = 50; for (let i = 0; i < 60; i++) { const m = (lo + hi) / 2; if (tTwoTail(m, df) > 0.05) lo = m; else hi = m; } return lo; }
  function monteCarlo(p, runs, seed) {
    const r = ML.rng(seed), out = A.map(() => Object.fromEntries(METRICS.map(m => [m.k, []])));
    for (let k = 0; k < runs; k++) {
      // each run perturbs the environment (load, intensity, node count) and adds measurement noise
      const q = Object.assign({}, p, { load: clamp(p.load * (1 + 0.06 * gauss(r)), 5, 95), intensity: clamp(p.intensity * (1 + 0.1 * gauss(r)), 0, 100), nodes: Math.max(5, Math.round(p.nodes * (1 + 0.05 * gauss(r)))) });
      evaluate(q).forEach((res, i) => METRICS.forEach(m => out[i][m.k].push(m.k === 'acc' ? clamp(res.acc + 0.6 * gauss(r), 0, 100) : res[m.k] * (1 + 0.025 * gauss(r)))));
    }
    return out;
  }

  /* ---------------- UI ---------------- */
  const chart = (id, cfg) => APP.chart(id, cfg);
  function upd(id, labels, sets) { const ch = APP.charts[id]; if (!ch) return false; ch.data.labels = labels; sets.forEach((s, i) => Object.assign(ch.data.datasets[i], s)); ch.update('none'); return true; }
  const isRef = () => Object.keys(REF).every(k => REF[k] === P[k]);

  function buildControls() {
    $('#lab-preset').innerHTML = Object.keys(PRESETS).map(k => `<option>${k}</option>`).join('');
    $('#lab-attack').innerHTML = Object.keys(ATK).map(k => `<option>${k}</option>`).join('');
    $('#lab-crypto').innerHTML = Object.entries(CRYPTO).map(([k, v]) => `<option value="${k}">${v[0]}</option>`).join('');
    $('#lab-ids').innerHTML = Object.entries(IDS).map(([k, v]) => `<option value="${k}">${v[0]}</option>`).join('');
    const opts = METRICS.map(m => `<option value="${m.k}">${m.label}</option>`).join('');
    ['#lab-metric', '#sweep-metric', '#abl-metric'].forEach(s => $(s).innerHTML = opts);
    $('#abl-metric').value = 'lat';
    document.querySelectorAll('[data-p]').forEach(el => el.addEventListener('input', () => { readControls(); schedule(); }));
    $('#lab-preset').onchange = e => applyPreset(e.target.value);
    $('#lab-reset').onclick = () => applyPreset('Thesis reference (Table I)');
    ['#lab-metric', '#sweep-x', '#sweep-metric', '#abl-metric'].forEach(s => $(s).onchange = () => render());
    $('#lab-stats-run').onclick = runStats;
    $('#lab-share').onclick = share;
    $('#lab-csv').onclick = exportCSV;
    $('#lab-save').onclick = () => download('scenario.json', JSON.stringify(P, null, 2), 'application/json');
    $('#lab-load').onchange = e => { const f = e.target.files[0]; if (!f) return; f.text().then(t => { try { setParams(JSON.parse(t)); } catch (_) { alert('Not a valid scenario file.'); } }); };
  }
  function readControls() {
    document.querySelectorAll('[data-p]').forEach(el => { const k = el.dataset.p; P[k] = el.type === 'checkbox' ? el.checked : el.type === 'range' || el.type === 'number' ? +el.value : el.value; });
    $('#lab-ctrl-wrap').style.opacity = P.multi ? 1 : .4;
  }
  function writeControls() { document.querySelectorAll('[data-p]').forEach(el => { const k = el.dataset.p; if (el.type === 'checkbox') el.checked = !!P[k]; else el.value = P[k]; }); readControls(); }
  function setParams(obj) { P = Object.assign({}, REF, obj); writeControls(); render(); }
  function applyPreset(name) { $('#lab-preset').value = name; setParams(PRESETS[name] || {}); }
  let tmr = null; function schedule() { clearTimeout(tmr); tmr = setTimeout(render, 60); }

  function render() {
    // labels
    document.querySelectorAll('[data-v]').forEach(el => { const k = el.dataset.v; el.textContent = k === 'load' || k === 'intensity' ? P[k] + '%' : k === 'bw' ? P[k] + ' Mbps' : P[k]; });
    $('#lab-ref').innerHTML = isRef() ? '<span class="badge" style="background:#16a34a">Reference scenario: reproduces Table I</span>' : '<span class="badge" style="background:#2f5bea">Custom scenario</span>';
    const measuredOK = !!(window.APP && APP.S.model);
    $('#lab-measured-note').textContent = measuredOK ? `trained model: hybrid ${fmt(APP.S.model.evals.hybrid.accuracy * 100, 1)}%` : '(train the model in 4.19 to enable)';
    $('#lab-measured').disabled = !measuredOK; if (!measuredOK) P.useMeasured = false;
    const R = evaluate(P); LAB.last = R;
    // KPI cards with delta vs best baseline
    $('#lab-kpis').innerHTML = METRICS.map(m => {
      const base = R.slice(0, 3).map(r => r[m.k]), best = m.lower ? Math.min(...base) : Math.max(...base), v = R[3][m.k];
      const gain = m.lower ? (best - v) / best * 100 : (v - best) / best * 100, good = gain >= 0;
      return `<div class="card"><div class="k">${m.label}</div><div class="v">${fmt(v, m.d)}</div><div class="s" style="color:${good ? '#15803d' : '#dc2626'}">${good ? '▲' : '▼'} ${fmt(Math.abs(gain), 1)}% ${good ? 'better' : 'worse'} than best baseline</div></div>`;
    }).join('');
    // table
    $('#lab-table').innerHTML = `<thead><tr><th>Approach</th>${METRICS.map(m => `<th>${m.label}</th>`).join('')}</tr></thead><tbody>` + A.map((a, i) => `<tr${i === 3 ? ' class="hl"' : ''}><td>${a}</td>${METRICS.map(m => { const col = R.map(r => r[m.k]), best = m.lower ? Math.min(...col) : Math.max(...col); return `<td${R[i][m.k] === best ? ' style="color:#15803d;font-weight:700"' : ''}>${fmt(R[i][m.k], m.d)}</td>`; }).join('')}</tr>`).join('') + '</tbody>';
    // bar for selected metric
    const mk = $('#lab-metric').value, mm = METRICS.find(m => m.k === mk);
    if (!upd('lab-bar', SHORT, [{ data: R.map(r => +fmt(r[mk], mm.d)), label: mm.label }]))
      chart('lab-bar', { type: 'bar', data: { labels: SHORT, datasets: [{ label: mm.label, data: R.map(r => +fmt(r[mk], mm.d)), backgroundColor: COL }] }, options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } } });
    // radar (normalised score, higher = better)
    const score = METRICS.map(m => { const col = R.map(r => r[m.k]); return R.map(r => m.lower ? Math.min(...col) / Math.max(r[m.k], 1e-9) * 100 : r[m.k] / Math.max(...col) * 100); });
    const rs = A.map((a, i) => ({ label: SHORT[i], data: score.map(s => +fmt(s[i], 1)) }));
    if (!upd('lab-radar', METRICS.map(m => m.label.replace(/ \(.*/, '')), rs))
      chart('lab-radar', { type: 'radar', data: { labels: METRICS.map(m => m.label.replace(/ \(.*/, '')), datasets: rs.map((d, i) => Object.assign(d, { borderColor: COL[i], backgroundColor: COL[i] + (i === 3 ? '33' : '11'), pointRadius: 2, borderWidth: i === 3 ? 2.5 : 1.5 })) }, options: { scales: { r: { min: 0, max: 100, ticks: { stepSize: 25, display: false } } } } });
    renderSweep(); renderAblation(); writeHash();
    $('#lab-stats-out').innerHTML = '<p class="muted">Scenario changed – click <b>Run</b> to repeat the statistical test.</p>';
  }

  const SWEEP = {
    nodes: { label: 'Number of IoT nodes', xs: [10, 25, 50, 75, 100, 150, 200, 250] },
    load: { label: 'Traffic load (%)', xs: [10, 20, 30, 40, 50, 60, 70, 80, 90] },
    intensity: { label: 'Attack intensity (%)', xs: [0, 10, 20, 30, 40, 50, 60, 70, 80] },
    bw: { label: 'Link bandwidth (Mbps)', xs: [10, 20, 50, 100, 200, 500] },
    controllers: { label: 'SDN controllers (proposed)', xs: [1, 2, 3, 4, 5, 6] }
  };
  function renderSweep() {
    const x = $('#sweep-x').value, mk = $('#sweep-metric').value, mm = METRICS.find(m => m.k === mk), S = SWEEP[x];
    const pts = S.xs.map(v => evaluate(Object.assign({}, P, { [x]: v }, x === 'controllers' ? { multi: true } : {})));
    const sets = A.map((a, i) => ({ label: SHORT[i], data: pts.map(r => +fmt(r[i][mk], mm.d)) }));
    const labels = S.xs.map(String);
    if (!upd('lab-sweep', labels, sets) || APP.charts['lab-sweep'].options.scales.x.title.text !== S.label) {
      chart('lab-sweep', { type: 'line', data: { labels, datasets: sets.map((d, i) => Object.assign(d, { borderColor: COL[i], backgroundColor: COL[i], tension: .3, borderWidth: i === 3 ? 3 : 2, pointRadius: 3 })) }, options: { scales: { x: { title: { display: true, text: S.label } }, y: { title: { display: true, text: mm.label } } } } });
    } else APP.charts['lab-sweep'].options.scales.y.title.text = mm.label, APP.charts['lab-sweep'].update('none');
    $('#sweep-note').textContent = `Current value: ${P[x]}. Other parameters stay as in the scenario.`;
  }
  const COMPONENTS = [['multi', 'Multi-controller'], ['routing', 'Adaptive routing'], ['agg', 'Flow aggregation'], ['edge', 'Edge pre-filtering'], ['trustOn', 'Trust-aware mitigation'], ['crypto', 'Lightweight crypto → AES-256+RSA'], ['ids', 'Hybrid ML IDS → signature-only']];
  function renderAblation() {
    const mk = $('#abl-metric').value, mm = METRICS.find(m => m.k === mk);
    const full = Object.assign({}, P, { multi: true, routing: true, agg: true, edge: true, trustOn: true, crypto: 'ascon', ids: 'hybrid' });
    const rows = [['Full proposed framework', full], ...COMPONENTS.map(([k, l]) => [`− ${l}`, Object.assign({}, full, { [k]: k === 'crypto' ? 'aes256' : k === 'ids' ? 'sig' : false })])];
    const vals = rows.map(([l, q]) => evaluate(q)[3]);
    const fv = vals[0][mk];
    $('#abl-table').innerHTML = '<thead><tr><th>Configuration</th><th>' + mm.label + '</th><th>Change vs full</th></tr></thead>' + rows.map(([l], i) => { const v = vals[i][mk], ch = (v - fv) / fv * 100, worse = mm.lower ? ch > 0.05 : ch < -0.05; return `<tr${i === 0 ? ' class="hl"' : ''}><td>${l}</td><td>${fmt(v, mm.d)}</td><td style="color:${i === 0 ? 'inherit' : worse ? '#dc2626' : '#15803d'}">${i === 0 ? '–' : (ch > 0 ? '+' : '') + fmt(ch, 1) + '%'}</td></tr>`; }).join('');
    const labels = rows.map(r => r[0]), data = vals.map(v => +fmt(v[mk], mm.d));
    if (!upd('lab-abl', labels, [{ data, label: mm.label }]))
      chart('lab-abl', { type: 'bar', data: { labels, datasets: [{ label: mm.label, data, backgroundColor: labels.map((_, i) => i ? '#c4b5fd' : '#7c3aed') }] }, options: { indexAxis: 'y', plugins: { legend: { display: false } } } });
  }
  function runStats() {
    const runs = +$('#lab-runs').value, mc = monteCarlo(P, runs, 2026);
    let h = `<table class="tbl small"><thead><tr><th>Metric</th>${SHORT.map(s => `<th>${s}<br><span class="muted">mean ± SD</span></th>`).join('')}<th>Proposed 95% CI</th><th>p vs Traditional</th><th>p vs Security</th><th>p vs Efficiency</th></tr></thead><tbody>`;
    let sig = 0;
    METRICS.forEach(m => {
      const P3 = mc[3][m.k], tc = tcrit(runs - 1), half = tc * sd(P3) / Math.sqrt(runs);
      const ps = [0, 1, 2].map(i => welch(P3, mc[i][m.k]));
      ps.forEach(t => { if (t.p < 0.05) sig++; });
      const star = p => p < 0.001 ? '***' : p < 0.01 ? '**' : p < 0.05 ? '*' : 'n.s.';
      h += `<tr><td>${m.label}</td>${mc.map(r => `<td>${fmt(mean(r[m.k]), m.d)} ± ${fmt(sd(r[m.k]), m.d)}</td>`).join('')}<td>[${fmt(mean(P3) - half, m.d)}, ${fmt(mean(P3) + half, m.d)}]</td>${ps.map(t => `<td>${t.p < 1e-4 ? '&lt;0.0001' : fmt(t.p, 4)} <b>${star(t.p)}</b></td>`).join('')}</tr>`;
    });
    h += `</tbody></table><p class="muted">${runs} Monte-Carlo runs per approach (seed 2026). Each run perturbs load (±6%), attack intensity (±10%) and node count (±5%) and adds measurement noise. Welch two-sample t-test, two-tailed: * p&lt;0.05, ** p&lt;0.01, *** p&lt;0.001. ${sig}/24 comparisons significant at α = 0.05.</p>`;
    $('#lab-stats-out').innerHTML = h; LAB.stats = { runs, mc, sig };
  }
  function writeHash() {
    const q = new URLSearchParams(); Object.keys(REF).forEach(k => { if (P[k] !== REF[k]) q.set(k, P[k]); });
    if (q.toString()) history.replaceState(null, '', '#scenario?' + q);
    else if (/^#(scenario|lab)/.test(location.hash)) history.replaceState(null, '', location.pathname + location.search);
  }
  function readHash() {
    const h = location.hash; if (!/^#(scenario|lab)\?/.test(h)) return false;
    const q = new URLSearchParams(h.split('?')[1] || ''), o = {};
    q.forEach((v, k) => { if (!(k in REF)) return; o[k] = typeof REF[k] === 'boolean' ? v === 'true' : typeof REF[k] === 'number' ? +v : v; });
    P = Object.assign({}, REF, o); return true;
  }
  function share() { const url = location.href; (navigator.clipboard ? navigator.clipboard.writeText(url) : Promise.reject()).then(() => toastMsg(location.hash ? 'Scenario link copied. Anyone opening it sees this exact scenario.' : 'Link copied (reference scenario).'), () => prompt('Copy this link:', url)); }
  function toastMsg(t) { const el = $('#lab-toast'); el.textContent = t; el.style.opacity = 1; setTimeout(() => el.style.opacity = 0, 2500); }
  function download(name, text, type) { const u = URL.createObjectURL(new Blob([text], { type })); const l = document.createElement('a'); l.href = u; l.download = name; l.click(); URL.revokeObjectURL(u); }
  function exportCSV() {
    const R = evaluate(P), lines = ['# Scenario: ' + Object.entries(P).map(([k, v]) => k + '=' + v).join('; '), 'Approach,' + METRICS.map(m => `"${m.label}"`).join(','), ...A.map((a, i) => a + ',' + METRICS.map(m => fmt(R[i][m.k], m.d)).join(','))];
    download('experiment_lab_results.csv', lines.join('\n'), 'text/csv');
  }

  function init() {
    buildControls(); const fromHash = readHash(); writeControls(); render();
    if (fromHash) document.querySelector('#nav button[data-tab="lab"]').click();
  }
  return { init, evaluate, get params() { return Object.assign({}, P); }, METRICS, A, SHORT, CRYPTO, IDS, applyPreset, runStats, last: null, stats: null, PRESETS };
})();
LAB.init();
