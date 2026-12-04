/* backend.js – connects the web module to the Python FastAPI backend
 * (IDS Engine + packet-level discrete-event SDN simulator). */
const BE = (() => {
  'use strict';
  const $ = s => document.querySelector(s);
  const { S, chart, charts, colorOf, esc, fmt } = APP;
  const pct = v => v == null ? '–' : fmt(v * 100, 2);
  let base = '', online = false, health = null, trainRep = null, simRep = null;
  const key = 'sdn_iot_backend_url';
  const DEFAULT_BACKEND = 'https://sdn-iot-framework.onrender.com';   // Python Research Engine deployed on Render

  async function call(path, opts = {}, timeout = 120000) {
    const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), timeout);
    try {
      const r = await fetch(base + path, Object.assign({ signal: ctl.signal, headers: { 'Content-Type': 'application/json' } }, opts));
      const txt = await r.text(); let j; try { j = JSON.parse(txt); } catch (_) { j = { detail: txt.slice(0, 200) }; }
      if (!r.ok) throw new Error(j.detail || r.statusText);
      return j;
    } finally { clearTimeout(t); }
  }
  const post = (path, body, timeout) => call(path, { method: 'POST', body: JSON.stringify(body) }, timeout);

  function setOnline(ok, msg) {
    online = ok;
    const pill = $('#pill-be'); pill.className = 'pill ' + (ok ? 'on' : 'off'); pill.textContent = ok ? 'Backend: online' : 'Backend: offline';
    const st = $('#be-status'); st.textContent = msg; st.style.background = ok ? '#16a34a' : '#dc2626';
    document.querySelectorAll('.be-need').forEach(b => b.disabled = !ok);
    $('#be-docs').href = (base || '') + '/docs';
    updLiveToggle();
  }
  function updLiveToggle() {
    const ok = online && health && health.model_trained;
    $('#use-backend').disabled = !ok; if (!ok) $('#use-backend').checked = false;
    $('#use-backend-note').textContent = !online ? '(backend offline)' : ok ? `(server model: hybrid ${pct(health.model ? health.model.hybrid_accuracy : null)}%)` : '(train on the server first)';
  }
  async function connect(url, quiet, timeout = 6000) {
    base = (url || '').trim().replace(/\/+$/, '');
    try {
      health = await call('/api/health', {}, timeout);
      setOnline(true, 'connected');
      try { localStorage.setItem(key, base); } catch (_) { }
      renderInfo(); dataInfo(); refreshLog();
      if (health.model_trained) { try { trainRep = await call('/api/report'); renderTrain(trainRep); } catch (_) { } }
      return true;
    } catch (e) {
      health = null; setOnline(false, quiet ? 'offline' : 'cannot reach backend');
      if (!quiet) $('#be-info').innerHTML = `<div class="card bad"><div class="k">Connection failed</div><div class="s">${esc(e.message || e)} – check the URL, that the server is running, and that it allows this origin (CORS).</div></div>`;
      return false;
    }
  }
  function renderInfo() {
    const v = health.versions, card = (k, val, s) => `<div class="card"><div class="k">${k}</div><div class="v" style="font-size:16px">${val}</div><div class="s">${s || ''}</div></div>`;
    $('#be-info').innerHTML = card('Server', 'online', `uptime ${Math.round(health.uptime_s)} s · ${v.cpu_count} CPU`) + card('Python', v.python, v.platform.split('-')[0]) + card('scikit-learn', v.scikit_learn, 'pandas ' + v.pandas) + card('XGBoost', String(v.xgboost).split(' ')[0], 'scipy ' + v.scipy) +
      card('Server model', health.model_trained ? 'trained' : 'none', health.model ? `${health.model.dataset} · hybrid ${pct(health.model.hybrid_accuracy)}%` : 'train in step 2') + card('API usage', health.stats.requests, `${health.stats.predictions} predictions · ${health.stats.simulations} simulations`);
  }
  async function dataInfo() {
    try { const d = await call('/api/dataset'); $('#be-data').innerHTML = `<b>${esc(d.source)}</b>: ${d.rows.toLocaleString()} rows × ${d.columns} columns · label <code>${esc(d.label)}</code><br>${Object.entries(d.class_counts).map(([k, v]) => `${esc(k)}: ${v.toLocaleString()}`).join(' · ')}`; } catch (e) { $('#be-data').textContent = e.message; }
  }
  async function refreshLog() {
    if (!online) return;
    try { const L = await call('/api/log'); $('#be-log').innerHTML = '<thead><tr><th>Time</th><th>Method</th><th>Endpoint</th><th>Status</th><th>Server time (ms)</th></tr></thead>' + L.slice(0, 60).map(l => `<tr><td>${l.time}</td><td>${l.method}</td><td><code>${esc(l.path)}</code></td><td>${l.status}</td><td>${l.ms}</td></tr>`).join(''); } catch (_) { }
  }
  function busy(el, on, txt) { $(el).innerHTML = on ? `<span class="spin"></span>${txt}` : txt; }
  function timer(el, label) { const t0 = Date.now(); const id = setInterval(() => busy(el, true, `${label} ${((Date.now() - t0) / 1000).toFixed(0)} s`), 500); return () => clearInterval(id); }

  /* ---------------- training ---------------- */
  async function train() {
    const btn = $('#be-train'); btn.disabled = true; const stop = timer('#be-train-status', 'training on server…');
    try {
      trainRep = await post('/api/train', { rf_trees: +$('#be-rf').value, xgb_rounds: +$('#be-xgb').value, learning_rate: +$('#be-lr').value, cv_folds: +$('#be-cv').value, test_size: +$('#be-test').value, w_rf: +$('#be-w').value }, 600000);
      stop(); busy('#be-train-status', false, `✔ done in ${trainRep.timing.total_s} s`);
      renderTrain(trainRep); health = await call('/api/health'); renderInfo(); updLiveToggle(); refreshLog();
    } catch (e) { stop(); busy('#be-train-status', false, '✘ ' + e.message); }
    btn.disabled = !online;
  }
  function renderTrain(r) {
    $('#be-results').style.display = '';
    const H = r.results.hybrid, cvh = r.cv.hybrid, card = (k, v, s, c = '') => `<div class="card ${c}"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
    $('#be-kpis').innerHTML = card('Hybrid accuracy', pct(H.accuracy) + '%', 'held-out test set', 'ok') + card('Macro F1', pct(H.macro_f1) + '%', 'test set') + card('MCC', fmt(H.mcc, 4), "Matthews corr. coefficient") + card("Cohen's κ", fmt(H.kappa, 4), 'agreement beyond chance') + card('Macro AUC', fmt(H.macro_auc, 4), 'one-vs-rest') + card(`${r.params.cv_folds}-fold CV accuracy`, `${pct(cvh.accuracy_mean)}%`, `± ${pct(cvh.accuracy_sd)} (SD)`);
    const rows = [['Random Forest', 'rf'], [r.params.boosting_library.startsWith('xgboost') ? 'XGBoost' : 'Gradient boosting', 'xgb'], ['<b>Hybrid (soft voting)</b>', 'hybrid']];
    const M = (k, f) => r.results[k][f];
    $('#be-models').innerHTML = '<thead><tr><th>Model</th><th>Accuracy %</th><th>Precision %</th><th>Recall %</th><th>F1 %</th><th>MCC</th><th>κ</th><th>AUC</th><th>FPR %</th><th>Log-loss</th><th>CV accuracy % (mean ± SD)</th><th>CV F1 % (mean ± SD)</th></tr></thead>' +
      rows.map(([n, k]) => `<tr${k === 'hybrid' ? ' class="hl"' : ''}><td>${n}</td><td>${pct(M(k, 'accuracy'))}</td><td>${pct(M(k, 'macro_precision'))}</td><td>${pct(M(k, 'macro_recall'))}</td><td>${pct(M(k, 'macro_f1'))}</td><td>${fmt(M(k, 'mcc'), 4)}</td><td>${fmt(M(k, 'kappa'), 4)}</td><td>${fmt(M(k, 'macro_auc'), 4)}</td><td>${pct(M(k, 'macro_fpr'))}</td><td>${fmt(M(k, 'log_loss'), 4)}</td><td>${pct(r.cv[k].accuracy_mean)} ± ${pct(r.cv[k].accuracy_sd)}</td><td>${pct(r.cv[k].macro_f1_mean)} ± ${pct(r.cv[k].macro_f1_sd)}</td></tr>`).join('');
    const folds = r.cv.rf.accuracy.map((_, i) => 'Fold ' + (i + 1)), cols = { rf: '#60a5fa', xgb: '#f59e0b', hybrid: '#7c3aed' };
    chart('be-cv-chart', { type: 'bar', data: { labels: folds, datasets: ['rf', 'xgb', 'hybrid'].map(k => ({ label: { rf: 'Random Forest', xgb: 'XGBoost', hybrid: 'Hybrid' }[k], data: r.cv[k].accuracy.map(v => +(v * 100).toFixed(2)), backgroundColor: cols[k] })) },
      options: { scales: { y: { min: Math.floor(Math.min(...['rf', 'xgb', 'hybrid'].flatMap(k => r.cv[k].accuracy)) * 100) - 2, max: 100 } } } });
    $('#be-cv-table').innerHTML = '<thead><tr><th>Model</th>' + folds.map(f => `<th>${f}</th>`).join('') + '<th>Mean ± SD</th></tr></thead>' + ['rf', 'xgb', 'hybrid'].map(k => `<tr><td>${k === 'hybrid' ? 'Hybrid' : k === 'rf' ? 'RF' : 'XGB'}</td>${r.cv[k].accuracy.map(v => `<td>${pct(v)}</td>`).join('')}<td>${pct(r.cv[k].accuracy_mean)} ± ${pct(r.cv[k].accuracy_sd)}</td></tr>`).join('');
    const T = r.tests, sig = p => p == null ? '' : p < 0.05 ? ' <b style="color:#15803d">significant</b>' : ' <span class="muted">n.s.</span>';
    $('#be-tests').innerHTML = '<thead><tr><th>Comparison</th><th>Test</th><th>Statistic</th><th>p-value</th></tr></thead><tbody>' +
      [['Hybrid vs RF', T.mcnemar_hybrid_vs_rf], ['Hybrid vs XGBoost', T.mcnemar_hybrid_vs_xgb]].map(([n, t]) => `<tr><td>${n}</td><td>McNemar (${t.method})</td><td>b=${t.b}, c=${t.c}${t.statistic != null ? ', χ²=' + t.statistic : ''}</td><td>${t.p_value}${sig(t.p_value)}</td></tr>`).join('') +
      [['Hybrid vs RF', T.cv_f1_hybrid_vs_rf], ['Hybrid vs XGBoost', T.cv_f1_hybrid_vs_xgb]].map(([n, t]) => `<tr><td>${n}</td><td>Paired t-test (CV macro-F1)</td><td>Δ=${fmt(t.mean_diff * 100, 2)} pts, t=${t.paired_t}</td><td>${t.p_value_t}${sig(t.p_value_t)}</td></tr><tr><td>${n}</td><td>Wilcoxon signed-rank (CV)</td><td>–</td><td>${t.p_value_wilcoxon}${sig(t.p_value_wilcoxon)}</td></tr>`).join('') + '</tbody>';
    // confusion matrix
    const cm = H.confusion_matrix, mx = Math.max(...cm.flat()), C = r.classes;
    const col = v => { const t = v / mx, a = [59, 76, 192], b = [221, 221, 221], c = [180, 4, 38]; const m = t < .5 ? a.map((x, i) => x + (b[i] - x) * t * 2) : b.map((x, i) => x + (c[i] - x) * (t - .5) * 2); return `rgb(${m.map(Math.round)})`; };
    let h = `<table><tr><td></td>${C.map(c => `<th style="font-size:10px">${esc(c)}</th>`).join('')}</tr>`;
    cm.forEach((row, i) => h += `<tr><th style="text-align:right;font-size:10px">${esc(C[i])}</th>${row.map(v => `<td class="cell" style="width:46px;height:38px;background:${col(v)};color:${v / mx > .25 && v / mx < .7 ? '#111' : '#fff'}">${v}</td>`).join('')}</tr>`);
    $('#be-cm').innerHTML = h + '</table><p class="muted" style="text-align:center">rows = true class, columns = predicted</p>';
    chart('be-roc', { type: 'scatter', data: { datasets: [...H.roc.map((x, k) => ({ label: `${C[k]} (${fmt(x.auc, 3)})`, data: x.fpr.map((f, i) => ({ x: f, y: x.tpr[i] })), showLine: true, pointRadius: 0, borderColor: colorOf(C[k], k), borderWidth: 2 })), { label: 'random', data: [{ x: 0, y: 0 }, { x: 1, y: 1 }], showLine: true, pointRadius: 0, borderColor: '#cbd5e1', borderDash: [5, 4] }] }, options: { plugins: { legend: { labels: { boxWidth: 10, font: { size: 10 } } } }, scales: { x: { min: 0, max: 1, title: { display: true, text: 'FPR' } }, y: { min: 0, max: 1, title: { display: true, text: 'TPR' } } } } });
    chart('be-imp', { type: 'bar', data: { labels: r.importance.map(x => x.feature), datasets: [{ label: 'accuracy drop', data: r.importance.map(x => +(x.mean * 100).toFixed(2)), backgroundColor: '#0f766e' }] }, options: { indexAxis: 'y', plugins: { legend: { display: false }, tooltip: { callbacks: { label: c => `${c.raw} pts ± ${fmt(r.importance[c.dataIndex].sd * 100, 2)}` } } } } });
    $('#be-steps').innerHTML = r.preprocessing.map(x => `<li class="done">${esc(x)}</li>`).join('');
    const tm = r.timing, v = r.versions;
    $('#be-timing').innerHTML = `<tbody><tr><td>Trained at</td><td>${r.trained_at}</td></tr><tr><td>Dataset</td><td>${esc(r.dataset)} – ${r.n_train} train / ${r.n_test} test, ${r.features.length} features</td></tr><tr><td>Boosting library</td><td>${esc(r.params.boosting_library)}</td></tr><tr><td>Fit time RF / XGB (final models)</td><td>${tm.train_rf_s} s / ${tm.train_xgb_s} s</td></tr><tr><td>Total incl. ${r.params.cv_folds}-fold CV &amp; tests</td><td>${tm.total_s} s</td></tr><tr><td>Inference (batch)</td><td>${tm.infer_batch_ms_per_flow} ms per flow</td></tr><tr><td>Inference (single flow)</td><td>${tm.infer_single_ms} ms</td></tr><tr><td>Environment</td><td>Python ${v.python} · scikit-learn ${v.scikit_learn} · ${esc(String(v.xgboost))} · ${v.cpu_count} CPU</td></tr></tbody>`;
    if (S.data && r.features.some(f => !S.data.feats.includes(f))) $('#be-train-status').innerHTML += ' <span style="color:#ea580c">⚠ server features differ from the dataset loaded in 4.18 – send that dataset to the server for live classification.</span>';
  }

  /* ---------------- simulation ---------------- */
  const SIMKEYS = { traditional: 'Traditional', security: 'Security-Focused', efficiency: 'Efficiency-Focused', proposed: 'Proposed' };
  const SCOL = ['#94a3b8', '#f59e0b', '#38bdf8', '#7c3aed'];
  function showScenario() { const p = LAB.params; $('#be-scn').innerHTML = `<b>${p.nodes}</b> nodes · load <b>${p.load}%</b> · <b>${p.bw}</b> Mbps · <b>${esc(p.attack)}</b> at <b>${p.intensity}%</b> · proposed: ${p.multi ? p.controllers + ' controllers' : '1 controller'}, routing ${p.routing ? 'on' : 'off'}, aggregation ${p.agg ? 'on' : 'off'}, edge ${p.edge ? 'on' : 'off'}, trust ${p.trustOn ? 'on' : 'off'}, ${esc(LAB.CRYPTO[p.crypto][0])}, ${esc(LAB.IDS[p.ids][0])}`; }
  async function simulate() {
    const btn = $('#be-sim'); btn.disabled = true; const stop = timer('#be-sim-status', 'simulating packets…');
    const p = LAB.params;
    try {
      simRep = await post('/api/simulate', { scenario: p, seeds: +$('#be-seeds').value, fidelity: $('#be-fid').value, use_trained_model: $('#be-usemodel').checked }, 900000);
      simRep.labParams = p; stop();
      const pk = Object.values(simRep.summary).reduce((a, s) => a + s.packets_simulated.mean * simRep.seeds, 0), evn = Object.values(simRep.summary).reduce((a, s) => a + s.events.mean * simRep.seeds, 0);
      busy('#be-sim-status', false, `✔ ${simRep.seeds} seed(s) × 4 approaches · ${Math.round(pk).toLocaleString()} packets · ${Math.round(evn).toLocaleString()} events · ${fmt(simRep.wall_s, 1)} s on server · IDS accuracy from ${simRep.ids_accuracy_source}`);
      renderSim(); refreshLog();
    } catch (e) { stop(); busy('#be-sim-status', false, '✘ ' + e.message); }
    btn.disabled = !online;
  }
  function renderSim() {
    const r = simRep; if (!r) return; $('#be-sim-out').style.display = '';
    const keys = Object.keys(SIMKEYS), d = m => m.key.includes('pct') || m.key.includes('ms') || m.key.includes('mbps') ? 2 : 1;
    const cell = (k, m) => { const s = r.summary[k][m.key]; return s.mean == null ? '–' : `${fmt(s.mean, d(m))}${r.seeds > 1 ? ` <span class="muted">± ${fmt(s.sd, d(m))}</span>` : ''}`; };
    const best = m => { const v = keys.map(k => r.summary[k][m.key].mean).filter(x => x != null); return v.length ? (m.lower_is_better ? Math.min(...v) : Math.max(...v)) : null; };
    const pv = (m, b) => { const p = r.tests[m.key] && r.tests[m.key][b]; return p == null ? '–' : (p < 1e-4 ? '<0.0001' : fmt(p, 4)) + (p < 0.05 ? ' *' : ''); };
    $('#be-sim-table').innerHTML = `<thead><tr><th>Measured metric</th>${keys.map(k => `<th>${SIMKEYS[k]}</th>`).join('')}<th>p vs Trad.</th><th>p vs Sec.</th><th>p vs Eff.</th></tr></thead><tbody>` +
      r.metrics.map(m => { const b = best(m); return `<tr><td>${m.label} ${m.lower_is_better ? '↓' : '↑'}</td>${keys.map(k => `<td${r.summary[k][m.key].mean === b && b != null ? ' style="color:#15803d;font-weight:700"' : ''}${k === 'proposed' ? ' class="hlc"' : ''}>${cell(k, m)}</td>`).join('')}<td>${pv(m, 'traditional')}</td><td>${pv(m, 'security')}</td><td>${pv(m, 'efficiency')}</td></tr>`; }).join('') +
      `<tr><td class="muted">Packets simulated per run</td>${keys.map(k => `<td class="muted">${Math.round(r.summary[k].packets_simulated.mean).toLocaleString()}</td>`).join('')}<td colspan="3" class="muted">Welch t-test over seeds, * p &lt; 0.05${r.seeds < 3 ? ' (needs ≥ 3 seeds)' : ''}</td></tr></tbody>`;
    const sel = $('#be-sim-metric'); if (!sel.options.length) { sel.innerHTML = r.metrics.map(m => `<option value="${m.key}">${m.label}</option>`).join(''); sel.value = 'pdr_pct'; sel.onchange = renderSimChart; }
    renderSimChart(); renderXval();
  }
  function renderSimChart() {
    const r = simRep, mk = $('#be-sim-metric').value, keys = Object.keys(SIMKEYS);
    chart('be-sim-chart', { type: 'bar', data: { labels: keys.map(k => SIMKEYS[k]), datasets: [{ label: 'mean', data: keys.map(k => r.summary[k][mk].mean == null ? 0 : +r.summary[k][mk].mean.toFixed(3)), backgroundColor: SCOL },
      { label: '± SD', type: 'scatter', data: keys.map((k, i) => ({ x: SIMKEYS[k], y: r.summary[k][mk].mean == null ? null : +(r.summary[k][mk].mean + r.summary[k][mk].sd).toFixed(3) })), pointStyle: 'line', pointRadius: 14, borderColor: '#111', borderWidth: 2 }] },
      options: { plugins: { legend: { display: false }, tooltip: { callbacks: { label: c => c.datasetIndex ? `mean + SD = ${c.raw.y}` : `mean ${c.raw}` } } }, scales: { y: { beginAtZero: true } } } });
  }
  function renderXval() {
    const r = simRep, A = LAB.evaluate(r.labParams);
    const pairs = [['Latency', 'lat', 'latency_ms', true], ['Throughput', 'thr', 'throughput_mbps', false], ['Packet delivery ratio', 'pdr', 'pdr_pct', false], ['Packet loss', 'loss', 'loss_pct', true], ['Detection accuracy', 'acc', 'detection_accuracy_pct', false], ['Controller load', 'ovh', 'controller_util_pct', true], ['Detection time', 'dtime', 'detection_time_ms', true]];
    const gain = (vals, lower) => { const b = vals.slice(0, 3).filter(v => v != null), p = vals[3]; if (p == null || !b.length) return null; const best = lower ? Math.min(...b) : Math.max(...b); if (best === 0) return p === 0 ? 0 : -100; return lower ? (best - p) / Math.abs(best) * 100 : (p - best) / Math.abs(best) * 100; };
    let agree = 0, tot = 0;
    $('#be-xval').innerHTML = '<thead><tr><th>Metric</th><th>Analytical model</th><th>Packet-level DES</th><th>Same direction?</th></tr></thead>' + pairs.map(([l, ak, sk, lower]) => {
      const ga = gain(A.map(x => x[ak]), lower), gs = gain(Object.keys(SIMKEYS).map(k => r.summary[k][sk].mean), lower);
      const same = ga != null && gs != null && (Math.sign(ga) === Math.sign(gs) || (Math.abs(ga) < 1 && Math.abs(gs) < 1)); if (ga != null && gs != null) { tot++; if (same) agree++; }
      const f = g => g == null ? '–' : `<span style="color:${g >= 0 ? '#15803d' : '#dc2626'}">${g >= 0 ? '+' : ''}${fmt(g, 1)}%</span>`;
      return `<tr><td>${l}</td><td>${f(ga)}</td><td>${f(gs)}</td><td>${ga == null || gs == null ? '–' : same ? '✔' : '✘'}</td></tr>`;
    }).join('') + `<tr class="hl"><td colspan="3">Agreement</td><td>${agree}/${tot}</td></tr>`;
    r.agree = `${agree}/${tot}`;
  }

  /* ---------------- wiring ---------------- */
  $('#be-connect').onclick = () => connect($('#be-url').value);
  $('#be-url').onkeydown = e => { if (e.key === 'Enter') connect(e.target.value); };
  $('#be-sample').onclick = async () => { try { await post('/api/dataset', {}); dataInfo(); } catch (e) { alert(e.message); } };
  $('#be-send').onclick = async () => { if (!S.data) { alert('Load a dataset in 4.18 first.'); return; } try { await post('/api/dataset', { csv: S.data.csvText, name: S.data.srcName }, 300000); dataInfo(); } catch (e) { alert(e.message); } };
  $('#be-train').onclick = train; $('#be-sim').onclick = simulate; $('#be-log-refresh').onclick = refreshLog;
  $('#use-backend').onchange = () => { if (S.stats) { S.stats.inferTot = 0; S.stats.inferN = 0; } };
  $('#lab-verify').onclick = () => { APP.go('backend'); if (!online) { $('#be-url').focus(); setOnline(false, 'connect the backend first'); return; } showScenario(); simulate(); };
  document.querySelector('#nav button[data-tab="backend"]').addEventListener('click', () => { showScenario(); refreshLog(); if (online) call('/api/health').then(h => { health = h; renderInfo(); }).catch(() => setOnline(false, 'connection lost')); });
  setOnline(false, 'not connected');
  (async () => {
    let saved = ''; try { saved = localStorage.getItem(key) || ''; } catch (_) { }
    if (location.protocol.startsWith('http') && !location.hostname.endsWith('github.io') && await connect('', true)) { $('#be-url').value = ''; $('#be-help').textContent = 'This page is served by the backend – connected automatically.'; return; }
    const target = saved || (location.hostname.endsWith('github.io') ? DEFAULT_BACKEND : '');
    if (target) {
      $('#be-url').value = target;
      const st = $('#be-status'); st.textContent = 'waking up research engine…'; st.style.background = '#ea8a0c';
      const pill = $('#pill-be'); pill.textContent = 'Backend: waking up…';
      if (!(await connect(target, true, 90000))) { $('#be-help').innerHTML = 'The research engine on Render could not be reached (free servers sleep when idle). Press <b>Connect</b> to try again; everything except this screen also works without it.'; }
    }
  })();

  return { ready: () => online && !!(health && health.model_trained), online: () => online, predict: recs => post('/api/predict', { records: recs }, 8000), train, simulate, get trainRep() { return trainRep; }, get simRep() { return simRep; }, get health() { return health; }, connect };
})();
window.BE = BE;
