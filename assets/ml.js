/* ml.js – lightweight in-browser ML for the SDN-IoT IDS module.
 * - Histogram (binned) decision trees
 * - Random Forest classifier (bootstrap + random feature subsets, Gini)
 * - XGBoost-style gradient boosting (softmax, 2nd-order gradients, L2 leaf regularisation)
 * - Hybrid soft-voting ensemble + metrics (confusion matrix, precision/recall/F1)
 */
const ML = (() => {
  function rng(seed) { // mulberry32
    let a = seed >>> 0;
    return () => { a |= 0; a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a);
      t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
  }

  /* ---------- binning ---------- */
  function makeBinner(X, nBins = 32) {
    const F = X[0].length, edges = [];
    for (let f = 0; f < F; f++) {
      const col = X.map(r => r[f]).sort((a, b) => a - b);
      const uniq = [...new Set(col)];
      let e = [];
      if (uniq.length <= nBins) { for (let i = 0; i < uniq.length - 1; i++) e.push((uniq[i] + uniq[i + 1]) / 2); }
      else { for (let i = 1; i < nBins; i++) e.push(col[Math.floor(i * col.length / nBins)]); e = [...new Set(e)]; }
      edges.push(e);
    }
    const binVal = (f, v) => { const e = edges[f]; let lo = 0, hi = e.length; while (lo < hi) { const m = (lo + hi) >> 1; if (v > e[m]) lo = m + 1; else hi = m; } return lo; };
    const binRow = r => r.map((v, f) => binVal(f, v));
    return { edges, nBins: Math.max(...edges.map(e => e.length + 1)), binRow, F };
  }

  /* ---------- Random Forest ---------- */
  function buildClsTree(B, y, idx, K, opt, r, imp) {
    const F = B[0].length;
    const node = (ids, depth) => {
      const cnt = new Array(K).fill(0); ids.forEach(i => cnt[y[i]]++);
      const n = ids.length, gini = 1 - cnt.reduce((s, c) => s + (c / n) ** 2, 0);
      if (depth >= opt.maxDepth || n < opt.minSplit || gini === 0) return { leaf: cnt.map(c => c / n) };
      const feats = []; const pool = [...Array(F).keys()];
      for (let k = 0; k < opt.mtry; k++) feats.push(pool.splice(Math.floor(r() * pool.length), 1)[0]);
      let best = { gain: 1e-9 };
      for (const f of feats) {
        const nb = opt.nBins, h = new Float64Array(nb * K);
        for (const i of ids) h[B[i][f] * K + y[i]]++;
        const L = new Float64Array(K); let nL = 0;
        for (let b = 0; b < nb - 1; b++) {
          for (let k = 0; k < K; k++) { L[k] += h[b * K + k]; nL += h[b * K + k]; }
          const nR = n - nL; if (nL < 1 || nR < 1) continue;
          let gL = 1, gR = 1;
          for (let k = 0; k < K; k++) { gL -= (L[k] / nL) ** 2; gR -= ((cnt[k] - L[k]) / nR) ** 2; }
          const gain = gini - (nL / n) * gL - (nR / n) * gR;
          if (gain > best.gain) best = { gain, f, t: b };
        }
      }
      if (best.f === undefined) return { leaf: cnt.map(c => c / n) };
      imp[best.f] += best.gain * n;
      const li = [], ri = []; for (const i of ids) (B[i][best.f] <= best.t ? li : ri).push(i);
      return { f: best.f, t: best.t, l: node(li, depth + 1), r: node(ri, depth + 1) };
    };
    return node(idx, 0);
  }
  const walk = (t, b) => { while (!('leaf' in t) && !('v' in t)) t = b[t.f] <= t.t ? t.l : t.r; return t; };

  async function trainRF(B, y, K, opt, onProgress) {
    const r = rng(opt.seed || 7), n = B.length, trees = [], imp = new Array(B[0].length).fill(0);
    for (let t = 0; t < opt.nTrees; t++) {
      const idx = Array.from({ length: n }, () => Math.floor(r() * n));
      trees.push(buildClsTree(B, y, idx, K, opt, r, imp));
      if (onProgress) { onProgress(t + 1, opt.nTrees); await new Promise(s => setTimeout(s, 0)); }
    }
    const s = imp.reduce((a, b) => a + b, 0) || 1;
    return { type: 'rf', trees, K, importance: imp.map(v => v / s),
      proba(b) { const p = new Array(K).fill(0); for (const t of trees) walk(t, b).leaf.forEach((v, k) => p[k] += v); return p.map(v => v / trees.length); } };
  }

  /* ---------- XGBoost-style gradient boosting ---------- */
  function buildRegTree(B, g, h, ids, opt) {
    const F = B[0].length, lam = opt.lambda, nb = opt.nBins;
    const node = (ids, depth) => {
      let G = 0, H = 0; for (const i of ids) { G += g[i]; H += h[i]; }
      const leaf = { v: -G / (H + lam) * opt.lr };
      if (depth >= opt.maxDepth || ids.length < opt.minSplit) return leaf;
      const base = G * G / (H + lam); let best = { gain: opt.gamma };
      for (let f = 0; f < F; f++) {
        const hg = new Float64Array(nb), hh = new Float64Array(nb);
        for (const i of ids) { const b = B[i][f]; hg[b] += g[i]; hh[b] += h[i]; }
        let GL = 0, HL = 0;
        for (let b = 0; b < nb - 1; b++) {
          GL += hg[b]; HL += hh[b]; const GR = G - GL, HR = H - HL;
          if (HL < opt.minChild || HR < opt.minChild) continue;
          const gain = 0.5 * (GL * GL / (HL + lam) + GR * GR / (HR + lam) - base);
          if (gain > best.gain) best = { gain, f, t: b };
        }
      }
      if (best.f === undefined) return leaf;
      const li = [], ri = []; for (const i of ids) (B[i][best.f] <= best.t ? li : ri).push(i);
      return { f: best.f, t: best.t, l: node(li, depth + 1), r: node(ri, depth + 1) };
    };
    return node(ids, 0);
  }
  const softmax = s => { const m = Math.max(...s), e = s.map(v => Math.exp(v - m)), z = e.reduce((a, b) => a + b, 0); return e.map(v => v / z); };

  async function trainGB(B, y, K, opt, onProgress) {
    const n = B.length, ids = [...Array(n).keys()], rounds = [];
    const S = Array.from({ length: n }, () => new Array(K).fill(0));
    for (let r = 0; r < opt.rounds; r++) {
      const P = S.map(softmax), trees = [];
      for (let k = 0; k < K; k++) {
        const g = new Float64Array(n), h = new Float64Array(n);
        for (let i = 0; i < n; i++) { const p = P[i][k]; g[i] = p - (y[i] === k ? 1 : 0); h[i] = Math.max(p * (1 - p), 1e-6); }
        const t = buildRegTree(B, g, h, ids, opt); trees.push(t);
        for (let i = 0; i < n; i++) S[i][k] += walk(t, B[i]).v;
      }
      rounds.push(trees);
      if (onProgress) { onProgress(r + 1, opt.rounds, logloss(P, y)); await new Promise(s => setTimeout(s, 0)); }
    }
    return { type: 'gb', rounds, K,
      proba(b) { const s = new Array(K).fill(0); for (const ts of rounds) ts.forEach((t, k) => s[k] += walk(t, b).v); return softmax(s); } };
  }
  const logloss = (P, y) => -P.reduce((a, p, i) => a + Math.log(Math.max(p[y[i]], 1e-12)), 0) / P.length;

  function hybrid(models, w) {
    const K = models[0].K;
    return { type: 'hybrid', K, proba(b) { const p = new Array(K).fill(0); models.forEach((m, j) => m.proba(b).forEach((v, k) => p[k] += v * w[j])); return p; } };
  }

  /* ---------- metrics ---------- */
  const argmax = a => a.reduce((bi, v, i) => v > a[bi] ? i : bi, 0);
  function evaluate(model, B, y, K) {
    const cm = Array.from({ length: K }, () => new Array(K).fill(0)); let ll = 0;
    B.forEach((b, i) => { const p = model.proba(b); cm[y[i]][argmax(p)]++; ll -= Math.log(Math.max(p[y[i]], 1e-12)); });
    const per = cm.map((row, k) => {
      const tp = cm[k][k], sup = row.reduce((a, b) => a + b, 0), pred = cm.reduce((a, r) => a + r[k], 0);
      const pr = pred ? tp / pred : 0, rc = sup ? tp / sup : 0, f1 = pr + rc ? 2 * pr * rc / (pr + rc) : 0;
      const fp = pred - tp, tn = B.length - sup - fp, fpr = fp + tn ? fp / (fp + tn) : 0;
      return { precision: pr, recall: rc, f1, support: sup, fpr };
    });
    const N = B.length, acc = cm.reduce((a, r, k) => a + r[k], 0) / N;
    const avg = (key, wt) => per.reduce((a, p) => a + p[key] * (wt ? p.support / N : 1 / K), 0);
    return { cm, per, accuracy: acc, logloss: ll / N,
      macro: { precision: avg('precision'), recall: avg('recall'), f1: avg('f1') },
      weighted: { precision: avg('precision', 1), recall: avg('recall', 1), f1: avg('f1', 1) },
      fpr: avg('fpr') };
  }

  function stratifiedSplit(y, testFrac, seed) {
    const r = rng(seed), by = {}; y.forEach((c, i) => (by[c] = by[c] || []).push(i));
    const tr = [], te = [];
    Object.values(by).forEach(ids => { for (let i = ids.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [ids[i], ids[j]] = [ids[j], ids[i]]; }
      const nt = Math.round(ids.length * testFrac); te.push(...ids.slice(0, nt)); tr.push(...ids.slice(nt)); });
    return { tr, te };
  }

  return { rng, makeBinner, trainRF, trainGB, hybrid, evaluate, stratifiedSplit, argmax };
})();
