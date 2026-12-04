/* app.js – SDN-IoT Intrusion Detection Framework implementation module (browser simulation) */
(() => {
'use strict';
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s).replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const rnd = (a, b) => a + Math.random() * (b - a), rint = (a, b) => Math.floor(rnd(a, b + 1)), pick = a => a[Math.floor(Math.random() * a.length)];
const fmt = (v, d = 2) => Number(v).toFixed(d);
const T0 = performance.now(), now = () => (performance.now() - T0) / 1000;
const hasChart = typeof Chart !== 'undefined';
const charts = {};
function chart(id, cfg) {
  if (!hasChart) return null;
  if (charts[id]) charts[id].destroy();
  cfg.options = Object.assign({ responsive: true, animation: false, plugins: { legend: { labels: { boxWidth: 12, font: { size: 11 } } } } }, cfg.options || {});
  return (charts[id] = new Chart(document.getElementById(id), cfg));
}
const COLORS = { Normal: '#16a34a', Blackhole: '#dc2626', Grayhole: '#9333ea', Flooding: '#ea580c', TDMA: '#2563eb' };
const colorOf = (c, i) => COLORS[c] || ['#0891b2', '#ca8a04', '#db2777', '#4f46e5', '#65a30d'][i % 5];

/* ================= STATE ================= */
const S = {
  topo: null, ctrl: false, flows: {}, blocked: new Map(), packets: [], capturing: false, pktNo: 0,
  data: null, model: null, live: false, liveTimer: null, stats: null, load: { training: 0 },
  inferMs: null, trainSec: null
};

/* ================= NAV ================= */
$$('#nav button').forEach(b => b.onclick = () => {
  $$('#nav button').forEach(x => x.classList.toggle('active', x === b));
  $$('.tab').forEach(t => t.classList.toggle('active', t.id === 'tab-' + b.dataset.tab));
  const tabEl = $('#tab-' + b.dataset.tab);
  requestAnimationFrame(() => Object.values(charts).forEach(ch => { if (tabEl.contains(ch.canvas)) ch.resize(); }));
  if (b.dataset.tab === 'flows') renderFlows();
  if (b.dataset.tab === 'analysis') renderMeasured();
});
function pills() {
  const p = (id, on, txt) => { const e = $(id); e.className = 'pill ' + (on ? 'on' : 'off'); e.textContent = txt; };
  p('#pill-topo', !!S.topo, S.topo ? `Topology: ${S.topo.name} (${S.topo.switches.length}S/${S.topo.hosts.length}H)` : 'Topology: none');
  p('#pill-ctrl', S.ctrl, S.ctrl ? 'Controller: RYU running' : 'Controller: stopped');
  p('#pill-model', !!S.model, S.model ? `Model: hybrid ${fmt(S.model.evals.hybrid.accuracy * 100, 1)}%` : 'Model: not trained');
}

/* ================= TERMINAL HELPERS ================= */
function tw(el, html) { el.insertAdjacentHTML('beforeend', html); el.scrollTop = el.scrollHeight; }
async function tlines(el, lines, delay = 25) { for (const l of lines) { tw(el, l + '\n'); if (delay) await sleep(delay); } }
const c = (cls, t) => `<span class="${cls}">${esc(t)}</span>`;

/* ================= 4.11 ENVIRONMENT ================= */
const ENV = [
  ['Operating system', 'Ubuntu 22.04 LTS', 'Host OS for the testbed'],
  ['Network emulator', 'Mininet 2.3.0', 'Virtual IoT hosts & links'],
  ['Software switch', 'Open vSwitch 2.17', 'OpenFlow 1.3 data plane'],
  ['SDN controller', 'RYU 4.34', 'Centralised control plane'],
  ['Language', 'Python 3.10', 'Controller apps & ML'],
  ['ML libraries', 'scikit-learn · XGBoost', 'Hybrid RF + XGBoost IDS'],
  ['Traffic analysis', 'Wireshark 3.6', 'TCP / UDP / OpenFlow / MQTT']
];
$('#env-cards').innerHTML = ENV.map(e => `<div class="card"><div class="k">${e[0]}</div><div class="v" style="font-size:16px">${e[1]}</div><div class="s">${e[2]}</div></div>`).join('');
$('#btn-envcheck').onclick = async () => {
  const t = $('#term-env'); t.innerHTML = ''; const P = c('g', 'user@sdn-iot') + ':' + c('b', '~') + '$ ';
  const steps = [
    ['lsb_release -a', ['Distributor ID:\tUbuntu', 'Description:\tUbuntu 22.04.4 LTS', 'Release:\t22.04', 'Codename:\tjammy']],
    ['mn --version', ['2.3.0']], ['ovs-vsctl --version', ['ovs-vsctl (Open vSwitch) 2.17.9', 'DB Schema 8.3.0']],
    ['ryu-manager --version', ['ryu-manager 4.34']], ['python3 --version', ['Python 3.10.12']],
    ['python3 -c "import sklearn, xgboost, pandas; print(\'ML stack OK\')"', ['ML stack OK']],
    ['sudo mn -c', ['*** Removing excess controllers/ofprotocols/ofdatapaths/pings/noxes', '*** Cleanup complete.']]
  ];
  for (const [cmd, out] of steps) { tw(t, P + esc(cmd) + '\n'); await sleep(250); await tlines(t, out.map(esc), 40); }
  tw(t, '\n' + c('y', '# Browser module self-check') + '\n');
  tw(t, `JavaScript engine ........ ${c('g', 'OK')}\nChart.js ................. ${hasChart ? c('g', 'loaded') : c('r', 'not loaded (offline?)')}\nML engine (ml.js) ........ ${typeof ML !== 'undefined' ? c('g', 'OK') : c('r', 'missing')}\n`);
  tw(t, c('g', '✔ Environment ready for the SDN-IoT experiments.') + '\n' + P + '<span class="cursor">█</span>');
};

/* ================= 4.12 TOPOLOGY ================= */
function buildTopo(type, depth, fan) {
  const switches = [], hosts = [], links = [];
  const addS = () => { const n = 's' + (switches.length + 1); switches.push(n); return n; };
  const addH = () => { const i = hosts.length + 1; const n = 'h' + i; hosts.push(n); return n; };
  if (type === 'tree') {
    const add = d => { if (d > 0) { const s = addS(); for (let i = 0; i < fan; i++) { const ch = add(d - 1); links.push([s, ch]); } return s; } return addH(); };
    add(depth);
  } else if (type === 'linear') {
    let prev = null; for (let i = 0; i < fan; i++) { const s = addS(), h = addH(); links.push([h, s]); if (prev) links.push([s, prev]); prev = s; }
  } else { const s = addS(); for (let i = 0; i < fan; i++) links.push([addH(), s]); }
  // ports
  const ports = {}; const portOf = (n, m) => ports[n][m];
  [...switches, ...hosts].forEach(n => ports[n] = {});
  const cnt = {}; links.forEach(([a, b]) => { [[a, b], [b, a]].forEach(([x, y]) => { if (x[0] === 'h') ports[x][y] = 0; else { cnt[x] = (cnt[x] || 0) + 1; ports[x][y] = cnt[x]; } }); });
  const adj = {}; [...switches, ...hosts].forEach(n => adj[n] = []); links.forEach(([a, b]) => { adj[a].push(b); adj[b].push(a); });
  const ipOf = h => '10.0.0.' + h.slice(1), macOf = h => '00:00:00:00:00:' + (+h.slice(1)).toString(16).padStart(2, '0');
  const dpid = s => (+s.slice(1)).toString(16).padStart(16, '0');
  const edgeSw = h => adj[h][0];
  const name = type === 'tree' ? `tree,${depth},${fan}` : `${type},${fan}`;
  return { type, name, switches, hosts, links, ports, portOf, adj, ipOf, macOf, dpid, edgeSw, created: now() };
}
function path(T, a, b) {
  const prev = { [a]: null }, q = [a];
  while (q.length) { const n = q.shift(); if (n === b) break; for (const m of T.adj[n]) if (!(m in prev)) { prev[m] = n; q.push(m); } }
  const p = []; for (let n = b; n !== null; n = prev[n]) p.unshift(n); return p;
}
function layout(T) {
  const pos = {}, W = 800, H = 460;
  if (T.type === 'tree') {
    const kids = n => T.adj[n].filter(m => (pos[m] === undefined) && m !== 'c0');
    const leaves = []; const depthOf = {};
    const dfs = (n, d, par) => { depthOf[n] = d; const ch = T.adj[n].filter(m => m !== par); if (!ch.length) leaves.push(n); ch.forEach(m => dfs(m, d + 1, n)); };
    dfs('s1', 0, null);
    const maxD = Math.max(...Object.values(depthOf));
    leaves.forEach((l, i) => pos[l] = { x: 40 + (W - 80) * (leaves.length === 1 ? .5 : i / (leaves.length - 1)), y: 0 });
    const place = (n, par) => { const ch = T.adj[n].filter(m => m !== par); if (ch.length) { ch.forEach(m => place(m, n)); pos[n] = { x: ch.reduce((a, m) => a + pos[m].x, 0) / ch.length }; } pos[n].y = 110 + depthOf[n] * ((H - 150) / Math.max(maxD, 1)); };
    place('s1', null); void kids;
  } else if (T.type === 'linear') {
    const n = T.switches.length; T.switches.forEach((s, i) => { const x = 60 + (W - 120) * (n === 1 ? .5 : i / (n - 1)); pos[s] = { x, y: 220 }; pos['h' + (i + 1)] = { x, y: 380 }; });
  } else {
    pos.s1 = { x: W / 2, y: 200 }; const n = T.hosts.length; T.hosts.forEach((h, i) => pos[h] = { x: 40 + (W - 80) * (n === 1 ? .5 : i / (n - 1)), y: 390 });
  }
  pos.c0 = { x: W / 2, y: 36 }; return pos;
}
function drawTopo() {
  const T = S.topo, svg = $('#topo-svg'); if (!T) { svg.innerHTML = ''; return; }
  const pos = layout(T); let h = '';
  const small = T.hosts.length > 24;
  T.switches.forEach(s => h += `<line x1="${pos.c0.x}" y1="${pos.c0.y}" x2="${pos[s].x}" y2="${pos[s].y}" stroke="#dc2626" stroke-dasharray="5 4" stroke-width="1.2" opacity=".55"/>`);
  T.links.forEach(([a, b]) => h += `<line x1="${pos[a].x}" y1="${pos[a].y}" x2="${pos[b].x}" y2="${pos[b].y}" stroke="#1d4ed8" stroke-width="2"/>`);
  h += `<g><rect x="${pos.c0.x - 46}" y="${pos.c0.y - 20}" width="92" height="38" rx="8" fill="#1d2433"/><text x="${pos.c0.x}" y="${pos.c0.y - 2}" fill="#fff" font-size="12" text-anchor="middle" font-weight="700">RYU (c0)</text><text x="${pos.c0.x}" y="${pos.c0.y + 12}" fill="${S.ctrl ? '#4ade80' : '#f87171'}" font-size="10" text-anchor="middle">${S.ctrl ? 'running' : 'stopped'} · :6653</text></g>`;
  T.switches.forEach(s => h += `<g><circle cx="${pos[s].x}" cy="${pos[s].y}" r="17" fill="#e0e7ff" stroke="#2f5bea" stroke-width="2"/><text x="${pos[s].x}" y="${pos[s].y + 4}" font-size="11" text-anchor="middle" font-weight="700" fill="#1e3a8a">${s}</text></g>`);
  T.hosts.forEach(n => { const p = pos[n], bl = S.blocked.has(n), w = small ? 18 : 30;
    h += `<g><rect x="${p.x - w / 2}" y="${p.y - 13}" width="${w}" height="22" rx="3" fill="${bl ? '#fee2e2' : '#f1f5f9'}" stroke="${bl ? '#dc2626' : '#334155'}"/><text x="${p.x}" y="${p.y + 2}" font-size="${small ? 7 : 10}" text-anchor="middle">${n}</text>${small ? '' : `<text x="${p.x}" y="${p.y + 24}" font-size="8" text-anchor="middle" fill="#64748b">${T.ipOf(n)}</text>`}</g>`; });
  svg.innerHTML = h;
}
const updLabels = () => { const t = $('#topo-type').value; $('#lbl-depth').style.display = t === 'tree' ? '' : 'none'; $('#btn-topo').textContent = '▶ sudo mn --topo ' + (t === 'tree' ? `tree,${$('#topo-depth').value},${$('#topo-fan').value}` : `${t},${$('#topo-fan').value}`) + ' --controller=remote'; };
['#topo-type', '#topo-depth', '#topo-fan'].forEach(s => $(s).oninput = updLabels); updLabels();

async function createTopo(type, depth, fan, quiet) {
  const T = buildTopo(type, depth, fan);
  if (T.hosts.length > 64) { alert('Please keep the topology at 64 hosts or fewer.'); return false; }
  S.topo = T; S.flows = {}; S.blocked.clear(); T.switches.forEach(s => S.flows[s] = []);
  const t = $('#term-topo');
  t.innerHTML = c('g', 'mininet@sdn-iot') + ':~$ ' + esc(`sudo mn --topo ${T.name} --mac --switch ovsk,protocols=OpenFlow13 --controller=remote,ip=127.0.0.1,port=6653`) + '\n';
  const linkTxt = T.links.map(([a, b]) => `(${a}, ${b})`).join(' ');
  await tlines(t, ['*** Creating network', '*** Adding controller', 'Connecting to remote controller at 127.0.0.1:6653', '*** Adding hosts:', T.hosts.join(' '), '*** Adding switches:', T.switches.join(' '), '*** Adding links:', linkTxt, '*** Configuring hosts', T.hosts.join(' '), '*** Starting controller', 'c0', `*** Starting ${T.switches.length} switches`, T.switches.join(' ') + ' ...', '*** Starting CLI:'].map(esc), quiet ? 0 : 60);
  tw(t, `\n${c('y', `A network of ${T.hosts.length} IoT devices, ${T.switches.length} switches and 1 controller [RYU].`)}\nmininet&gt; `);
  drawTopo(); pills(); fillFlowSel();
  $('#term-conn').innerHTML = 'mininet&gt; ';
  if (S.ctrl) await registerSwitches();
  else tw($('#term-ctrl'), c('y', '# Topology created – start the controller to register switches.') + '\n');
  return true;
}
$('#btn-topo').onclick = () => createTopo($('#topo-type').value, +$('#topo-depth').value, +$('#topo-fan').value);
async function ensureTopo() { if (!S.topo) await createTopo('tree', 3, 2, true); if (!S.ctrl) await startCtrl(true); }

/* ================= 4.13-4.14 CONTROLLER ================= */
function addFlow(sw, f) {
  const list = S.flows[sw]; if (!list) return;
  const ex = list.find(x => x.match === f.match && x.priority === f.priority);
  if (ex) { ex.n_packets += f.n_packets || 0; ex.n_bytes += f.n_bytes || 0; ex.last = now(); return ex; }
  const nf = Object.assign({ cookie: '0x0', n_packets: 0, n_bytes: 0, t: now(), last: now() }, f); list.push(nf);
  // challenge 4.4: flow-table overflow → evict idle low-priority entries (adaptive aggregation)
  if (list.length > 120) { list.sort((a, b) => a.last - b.last); const i = list.findIndex(x => x.priority === 1); if (i >= 0) list.splice(i, 1); }
  return nf;
}
async function registerSwitches() {
  const t = $('#term-ctrl');
  for (const s of S.topo.switches) {
    addFlow(s, { priority: 0, match: '', actions: 'CONTROLLER:65535' });
    tw(t, `${c('g', '[SWITCH]')} connected: dpid=${S.topo.dpid(s)} (${s}) OpenFlow 1.3\n  table-miss flow installed on ${s}: priority=0 actions=CONTROLLER:65535\n`);
    await sleep(60);
  }
  tw(t, `${c('y', `[TOPOLOGY]`)} ${S.topo.switches.length} switches, ${S.topo.links.filter(l => l[0][0] === 's' && l[1][0] === 's').length} inter-switch links discovered (LLDP)\n`);
  renderSwitches(); drawTopo();
}
function renderSwitches() {
  const tb = $('#tbl-switches tbody');
  if (!S.topo || !S.ctrl) { tb.innerHTML = '<tr><td colspan="5" class="muted">No switches registered.</td></tr>'; return; }
  tb.innerHTML = S.topo.switches.map(s => `<tr><td>${s}</td><td><code>${S.topo.dpid(s)}</code></td><td>1.3 (0x04)</td><td>${Object.keys(S.topo.ports[s]).length}</td><td><span class="badge" style="background:#16a34a">CONNECTED</span></td></tr>`).join('');
}
async function startCtrl(quiet) {
  if (S.ctrl) return; S.ctrl = true; pills();
  const t = $('#term-ctrl');
  tw(t, c('g', 'ryu@sdn-iot') + ':~/ryu/app$ ryu-manager --observe-links ids_controller.py\n');
  await tlines(t, ['loading app ids_controller.py', 'loading app ryu.controller.ofp_handler', 'instantiating app ids_controller.py of SDNIoTIDS', 'instantiating app ryu.controller.ofp_handler of OFPHandler', 'OpenFlow listener started on 0.0.0.0:6653', S.model ? '[IDS] hybrid RF+XGBoost model loaded (' + S.data.classes.length + ' classes)' : '[IDS] no trained model yet – detection disabled until training (Fig 4.19)'].map(esc), quiet ? 0 : 120);
  if (S.topo) await registerSwitches(); else tw(t, c('y', '# Waiting for switches – create a topology (Fig 4.12).') + '\n');
  renderSwitches(); drawTopo();
}
$('#btn-ctrl').onclick = () => startCtrl();
$('#btn-ctrl-stop').onclick = () => { if (!S.ctrl) return; S.ctrl = false; stopLive(); tw($('#term-ctrl'), '^C\n' + c('r', '[CONTROLLER] stopped – switches disconnected') + '\n'); renderSwitches(); drawTopo(); pills(); };

/* ================= 4.15 CONNECTIVITY (CLI) ================= */
function deliver(src, dst, proto = 'ICMP', count = 1, bytes = 98) {
  const T = S.topo; if (!S.ctrl) return false;
  if (S.blocked.has(src) || S.blocked.has(dst)) { const sw = T.edgeSw(S.blocked.has(src) ? src : dst); const f = S.flows[sw].find(x => x.actions === 'drop' && x.match.includes(T.ipOf(S.blocked.has(src) ? src : dst))); if (f) { f.n_packets += count; f.n_bytes += bytes * count; f.last = now(); } return false; }
  const p = path(T, src, dst);
  for (let i = 1; i < p.length - 1; i++) {
    const sw = p[i], inP = T.ports[sw][p[i - 1]], outP = T.ports[sw][p[i + 1]];
    const isNew = !S.flows[sw].some(f => f.match === `in_port=${inP},dl_src=${T.macOf(src)},dl_dst=${T.macOf(dst)}`);
    addFlow(sw, { priority: 1, match: `in_port=${inP},dl_src=${T.macOf(src)},dl_dst=${T.macOf(dst)}`, actions: `output:${outP}`, n_packets: count, n_bytes: bytes * count, idle_timeout: 60 });
    if (isNew) { ctrlLog(`packet in ${T.dpid(sw)} ${T.macOf(src)} ${T.macOf(dst)} ${inP}`); if (S.capturing) addPkt(mkPkt('OpenFlow', T, src, dst, 'OFPT_PACKET_IN'), mkPkt('OpenFlow', T, src, dst, 'OFPT_FLOW_MOD')); }
  }
  if (S.capturing && proto) addPkt(mkPkt(proto, T, src, dst));
  return true;
}
let ctrlBuf = 0;
function ctrlLog(line) { const t = $('#term-ctrl'); if (t.textContent.length > 60000) t.textContent = t.textContent.slice(-30000); tw(t, esc(line) + '\n'); ctrlBuf++; }
async function cli(cmd) {
  const t = $('#term-conn'); cmd = cmd.trim(); if (!cmd) return;
  tw(t, esc(cmd) + '\n');
  if (cmd !== 'help' && !S.topo) { tw(t, c('r', '*** No network – create a topology first (Fig 4.12).') + '\nmininet&gt; '); return; }
  const T = S.topo, out = [];
  let m;
  if (cmd === 'pingall') {
    out.push('*** Ping: testing ping reachability'); let ok = 0, tot = 0;
    for (const a of T.hosts) { const r = []; for (const b of T.hosts) if (a !== b) { tot++; const d = deliver(a, b) && deliver(b, a, null); if (d) ok++; r.push(d ? b : 'X'); } out.push(`${a} -> ${r.join(' ')}`); }
    out.push(`*** Results: ${Math.round((tot - ok) / tot * 100)}% dropped (${ok}/${tot} received)`);
    if (!S.ctrl) out.push(c('y', '# Controller not running: switches have no flow rules, so every packet is dropped.'));
  } else if (cmd === 'iperf' || (m = cmd.match(/^iperf (h\d+) (h\d+)$/))) {
    const a = m ? m[1] : T.hosts[0], b = m ? m[2] : T.hosts[T.hosts.length - 1];
    out.push(`*** Iperf: testing TCP bandwidth between ${a} and ${b}`);
    if (deliver(a, b, 'TCP', 2000, 1500)) { const bw = rnd(28, 40); out.push(`*** Results: ['${fmt(bw, 1)} Gbits/sec', '${fmt(bw - rnd(0, .4), 1)} Gbits/sec']`); }
    else out.push(c('r', '*** Results: connection failed (no route / blocked)'));
  } else if (cmd === 'dump') {
    T.hosts.forEach((h, i) => out.push(`&lt;Host ${h}: ${h}-eth0:${T.ipOf(h)} pid=${25090 + i}&gt;`));
    T.switches.forEach((s, i) => out.push(`&lt;OVSSwitch{'protocols': 'OpenFlow13'} ${s}: lo:127.0.0.1,${Object.values(T.ports[s]).sort((a, b) => a - b).map(p => `${s}-eth${p}:None`).join(',')} pid=${25200 + i}&gt;`));
    out.push(`&lt;RemoteController{'ip': '127.0.0.1', 'port': 6653} c0: 127.0.0.1:6653 pid=25083&gt;`);
  } else if (cmd === 'nodes') { out.push('available nodes are:', ['c0', ...T.hosts, ...T.switches].join(' ')); }
  else if (cmd === 'links' || cmd === 'net') {
    T.links.forEach(([a, b]) => { const ia = a[0] === 'h' ? `${a}-eth0` : `${a}-eth${T.ports[a][b]}`, ib = b[0] === 'h' ? `${b}-eth0` : `${b}-eth${T.ports[b][a]}`; out.push(`${ia}&lt;-&gt;${ib} (OK OK)`); });
  } else if ((m = cmd.match(/^(h\d+) ping (?:-c\s*(\d+)\s+)?(h\d+)$/))) {
    const [, a, n, b] = m, cnt = Math.min(+(n || 4), 20);
    if (!T.hosts.includes(a) || !T.hosts.includes(b)) out.push(c('r', `*** Unknown host`));
    else { out.push(`PING ${T.ipOf(b)} (${T.ipOf(b)}) 56(84) bytes of data.`); let rec = 0;
      for (let i = 1; i <= cnt; i++) { const ok = deliver(a, b) && deliver(b, a, null); if (ok) { rec++; out.push(`64 bytes from ${T.ipOf(b)}: icmp_seq=${i} ttl=64 time=${fmt(i === 1 ? rnd(8, 40) : rnd(.04, .3), 3)} ms`); } }
      out.push('', `--- ${T.ipOf(b)} ping statistics ---`, `${cnt} packets transmitted, ${rec} received, ${Math.round((cnt - rec) / cnt * 100)}% packet loss`); }
  } else if ((m = cmd.match(/^(?:sh )?ovs-ofctl (?:-O OpenFlow13 )?dump-flows (s\d+)$/))) { out.push(...flowDump(m[1]).map(esc)); }
  else if (cmd === 'clear') { t.innerHTML = 'mininet&gt; '; return; }
  else if (cmd === 'help') out.push('Commands: pingall, iperf [hA hB], dump, nodes, links, net, hA ping [-c N] hB, sh ovs-ofctl dump-flows sN, clear');
  else out.push(`*** Unknown command: ${esc(cmd)}`);
  await tlines(t, out, cmd === 'pingall' ? 30 : 15); tw(t, 'mininet&gt; '); renderFlows();
}
$$('[data-cmd]').forEach(b => b.onclick = () => cli(b.dataset.cmd));
$('#cli-input').onkeydown = e => { if (e.key === 'Enter') { cli(e.target.value); e.target.value = ''; } };

/* ================= 4.16 FLOW TABLES ================= */
function fillFlowSel() { $('#flow-sw').innerHTML = S.topo ? S.topo.switches.map(s => `<option>${s}</option>`).join('') : ''; }
function flowDump(sw) {
  const L = ['NXST_FLOW reply (xid=0x4):'];
  (S.flows[sw] || []).slice().sort((a, b) => b.priority - a.priority).forEach(f => {
    L.push(` cookie=${f.cookie}, duration=${fmt(now() - f.t, 3)}s, table=0, n_packets=${f.n_packets}, n_bytes=${f.n_bytes},${f.idle_timeout ? ` idle_timeout=${f.idle_timeout},` : ''} idle_age=${Math.floor(now() - f.last)}, priority=${f.priority}${f.match ? ',' + f.match : ''} actions=${f.actions}`);
  });
  return L;
}
function renderFlows() {
  const t = $('#term-flows'), sw = $('#flow-sw').value;
  if (!S.topo) { t.innerHTML = c('y', '# No topology yet.'); return; }
  const lines = flowDump(sw).map(l => l.includes('actions=drop') ? c('r', l) : esc(l));
  t.innerHTML = `${c('g', 'mininet')}&gt; sh ovs-ofctl -O OpenFlow13 dump-flows ${sw}\n` + lines.join('\n') + (S.flows[sw].length <= 1 ? '\n\n' + c('y', '# Only the table-miss rule so far – run pingall (Fig 4.15) to install forwarding flows.') : '');
}
$('#flow-sw').onchange = renderFlows; $('#btn-flow-refresh').onclick = renderFlows;

/* ================= 4.17 PACKET CAPTURE ================= */
const hostsOrDefault = () => S.topo ? S.topo.hosts : ['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'h7', 'h8'];
const ip = h => '10.0.0.' + h.slice(1);
function mkPkt(proto, T, a, b, info) {
  a = a || pick(hostsOrDefault()); b = b || pick(hostsOrDefault().filter(x => x !== a));
  const sp = rint(32768, 60999); let src = ip(a), dst = ip(b), len, inf, l4;
  switch (proto) {
    case 'TCP': len = rint(66, 1514); l4 = { sp, dp: pick([80, 443, 5001]) }; inf = info || `${l4.sp} → ${l4.dp} [${pick(['ACK', 'PSH, ACK', 'SYN', 'SYN, ACK'])}] Seq=${rint(1, 9e4)} Win=64256 Len=${len - 66}`; break;
    case 'UDP': len = rint(60, 300); l4 = { sp, dp: pick([5683, 53, 123]) }; inf = info || `${l4.sp} → ${l4.dp} Len=${len - 42}${l4.dp === 5683 ? ' (CoAP sensor report)' : ''}`; break;
    case 'MQTT': len = rint(80, 220); l4 = { sp, dp: 1883 }; inf = info || pick([`Publish Message [iot/${a}/temperature]`, `Publish Message [iot/${a}/humidity]`, 'Connect Command', 'Ping Request', `Subscribe Request (id=${rint(1, 99)}) [iot/+/alerts]`]); break;
    case 'ICMP': len = 98; inf = info || `Echo (ping) request id=0x${rint(4096, 65535).toString(16)}, seq=${rint(1, 20)}/256, ttl=64`; break;
    case 'ARP': len = 42; src = (T ? T.macOf(a) : '00:00:00:00:00:0' + a.slice(1)); dst = 'Broadcast'; inf = info || `Who has ${ip(b)}? Tell ${ip(a)}`; break;
    case 'OpenFlow': len = info === 'OFPT_FLOW_MOD' ? 146 : 126; const up = info !== 'OFPT_FLOW_MOD'; src = up ? '127.0.0.1:' + rint(40000, 60000) : '127.0.0.1:6653'; dst = up ? '127.0.0.1:6653' : '127.0.0.1:' + rint(40000, 60000);
      inf = 'Type: ' + (info || pick(['OFPT_ECHO_REQUEST', 'OFPT_ECHO_REPLY', 'OFPT_MULTIPART_REQUEST', 'OFPT_PACKET_IN'])); break;
  }
  return { proto, src, dst, len, info: inf, a, b, l4 };
}
function addPkt(...ps) { ps.forEach(p => { p.no = ++S.pktNo; p.time = now(); S.packets.push(p); }); if (S.packets.length > 3000) S.packets.splice(0, 1000); pcapDirty = true; }
let pcapDirty = false, selPkt = null;
function pcapMatch(p, f) {
  if (!f) return true;
  return f.split(/&&|\band\b/).every(cond => { cond = cond.trim().toLowerCase(); if (!cond) return true;
    let m; if ((m = cond.match(/^ip\.(src|dst|addr)\s*==\s*([\d.]+)$/))) { const s = p.src.split(':')[0], d = p.dst.split(':')[0]; return m[1] === 'src' ? s === m[2] : m[1] === 'dst' ? d === m[2] : s === m[2] || d === m[2]; }
    const pr = p.proto.toLowerCase(); if (cond.startsWith('openflow')) return pr === 'openflow';
    if (cond === 'tcp') return pr === 'tcp' || pr === 'mqtt' || pr === 'openflow'; return pr === cond; });
}
function renderPcap() {
  if (!pcapDirty) return; pcapDirty = false;
  const f = $('#cap-filter').value, rows = S.packets.filter(p => pcapMatch(p, f));
  $('#cap-count').textContent = `Packets: ${S.packets.length} · Displayed: ${rows.length}`;
  const tb = $('#tbl-pcap tbody'), wrap = tb.closest('.ws-list'), atBottom = wrap.scrollTop + wrap.clientHeight >= wrap.scrollHeight - 30;
  tb.innerHTML = rows.slice(-400).map(p => `<tr class="p-${p.proto}${p.no === selPkt ? ' sel' : ''}" data-no="${p.no}"><td>${p.no}</td><td>${fmt(p.time, 6)}</td><td>${esc(p.src)}</td><td>${esc(p.dst)}</td><td>${p.proto === 'OpenFlow' ? 'OpenFlow' : p.proto}</td><td>${p.len}</td><td>${esc(p.info)}</td></tr>`).join('');
  if (atBottom) wrap.scrollTop = wrap.scrollHeight;
}
$('#tbl-pcap').onclick = e => { const tr = e.target.closest('tr[data-no]'); if (!tr) return; selPkt = +tr.dataset.no; const p = S.packets.find(x => x.no === selPkt); pcapDirty = true; renderPcap(); showPkt(p); };
function showPkt(p) {
  const L = [`Frame ${p.no}: ${p.len} bytes on wire (${p.len * 8} bits), ${p.len} bytes captured`, `Ethernet II, Src: ${S.topo ? S.topo.macOf(p.a) : '00:00:00:00:00:01'}, Dst: ${S.topo ? S.topo.macOf(p.b) : '00:00:00:00:00:02'}`];
  if (p.proto !== 'ARP') L.push(`Internet Protocol Version 4, Src: ${p.src.split(':')[0]}, Dst: ${p.dst.split(':')[0]}`);
  if (p.proto === 'TCP' || p.proto === 'MQTT') L.push(`Transmission Control Protocol, Src Port: ${p.l4.sp}, Dst Port: ${p.l4.dp}`);
  if (p.proto === 'UDP') L.push(`User Datagram Protocol, Src Port: ${p.l4.sp}, Dst Port: ${p.l4.dp}`);
  if (p.proto === 'MQTT') L.push(`MQ Telemetry Transport Protocol, ${p.info}`);
  if (p.proto === 'OpenFlow') L.push('Transmission Control Protocol, Port 6653', `OpenFlow 1.3`, `    Version: 1.3 (0x04)`, `    ${p.info}`, `    Transaction ID: ${rint(1, 9e5)}`);
  if (p.proto === 'ICMP') L.push('Internet Control Message Protocol', `    ${p.info}`);
  if (p.proto === 'ARP') L.push('Address Resolution Protocol (request)', `    ${p.info}`);
  let hex = ''; const r = ML.rng(p.no);
  for (let o = 0; o < Math.min(p.len, 96); o += 16) { const bytes = Array.from({ length: Math.min(16, p.len - o) }, () => Math.floor(r() * 256)); hex += o.toString(16).padStart(4, '0') + '  ' + bytes.map(b => b.toString(16).padStart(2, '0')).join(' ').padEnd(49) + bytes.map(b => b > 31 && b < 127 ? String.fromCharCode(b) : '.').join('') + '\n'; }
  $('#pcap-detail').textContent = L.join('\n') + '\n\n' + hex;
}
$('#cap-filter').oninput = () => { pcapDirty = true; renderPcap(); };
let capTimer = null;
$('#btn-cap').onclick = () => {
  S.capturing = !S.capturing; $('#btn-cap').textContent = S.capturing ? '■ Stop capture' : '▶ Start capture';
  if (S.capturing) capTimer = setInterval(() => {
    for (let i = rint(1, 4); i > 0; i--) addPkt(mkPkt(pick(['TCP', 'TCP', 'MQTT', 'MQTT', 'UDP', 'OpenFlow', 'ICMP', 'ARP']), S.topo));
    renderPcap();
  }, 350); else clearInterval(capTimer);
};

/* ================= 4.18 DATASET ================= */
function parseCSV(text) {
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) { const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += ch; }
    else if (ch === '"') q = true; else if (ch === ',') { row.push(cur); cur = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i + 1] === '\n') i++; row.push(cur); cur = ''; if (row.length > 1 || row[0] !== '') rows.push(row); row = []; }
    else cur += ch; }
  if (cur !== '' || row.length) { row.push(cur); rows.push(row); }
  return rows;
}
function loadDataset(text, srcName) {
  const raw = parseCSV(text); const header = raw[0].map(h => h.trim()); let rows = raw.slice(1).filter(r => r.length === header.length);
  const steps = [];
  let li = header.findIndex(h => /attack|label|class|category/i.test(h)); if (li < 0) li = header.length - 1;
  const labelName = header[li];
  const idCols = header.map((h, i) => i !== li && /^(id|no|index|unnamed.*)$|who_?ch|^time$|timestamp|flow_?id|src_?ip|dst_?ip/i.test(h.trim()) ? i : -1).filter(i => i >= 0);
  steps.push(`Loaded <b>${rows.length.toLocaleString()}</b> records × ${header.length} columns from <code>${esc(srcName)}</code>; label column: <b>${esc(labelName)}</b>`);
  steps.push(`Removed identifier / leakage columns: ${idCols.length ? idCols.map(i => '<code>' + esc(header[i]) + '</code>').join(', ') : 'none'}`);
  let featIdx = header.map((_, i) => i).filter(i => i !== li && !idCols.includes(i));
  const numericOK = i => rows.slice(0, 200).every(r => r[i].trim() === '' || !isNaN(+r[i]));
  const nonNum = featIdx.filter(i => !numericOK(i)); featIdx = featIdx.filter(i => numericOK(i));
  if (nonNum.length) steps.push(`Dropped non-numeric columns: ${nonNum.map(i => '<code>' + esc(header[i]) + '</code>').join(', ')}`);
  const before = rows.length; rows = rows.filter(r => featIdx.every(i => r[i].trim() !== '' && isFinite(+r[i])) && r[li].trim() !== '');
  steps.push(`Data cleaning: removed ${before - rows.length} rows with missing / infinite values`);
  const seen = new Set(), b2 = rows.length; rows = rows.filter(r => { const k = featIdx.map(i => r[i]).join(',') + '|' + r[li]; if (seen.has(k)) return false; seen.add(k); return true; });
  steps.push(`Removed ${b2 - rows.length} duplicate records`);
  // class balancing (challenge 4.4 – dataset imbalance)
  const maxRows = +$('#max-rows').value || 6000, byC = {};
  rows.forEach(r => (byC[r[li].trim()] = byC[r[li].trim()] || []).push(r));
  const classes = Object.keys(byC).sort((a, b) => a === 'Normal' ? -1 : b === 'Normal' ? 1 : a.localeCompare(b));
  const cap = Math.ceil(maxRows / classes.length), r0 = ML.rng(11); let bal = [];
  const counts0 = classes.map(k => byC[k].length);
  classes.forEach(k => { const a = byC[k]; for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r0() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } bal.push(...a.slice(0, cap)); });
  steps.push(`Class balancing: undersampled to ≤ ${cap.toLocaleString()} records per class (${bal.length.toLocaleString()} kept; original counts ${classes.map((k, i) => k + ': ' + counts0[i].toLocaleString()).join(', ')})`);
  let X = bal.map(r => featIdx.map(i => +r[i])), y = bal.map(r => classes.indexOf(r[li].trim()));
  steps.push(`Label encoding: ${classes.map((k, i) => `${esc(k)}→${i}`).join(', ')}`);
  // variance-based feature selection
  const keep = featIdx.map((_, j) => { const col = X.map(r => r[j]); return Math.max(...col) !== Math.min(...col); });
  const dropped = featIdx.filter((_, j) => !keep[j]); X = X.map(r => r.filter((_, j) => keep[j])); const feats = featIdx.filter((_, j) => keep[j]).map(i => header[i]);
  steps.push(`Feature selection: ${feats.length} features kept${dropped.length ? ', removed zero-variance: ' + dropped.map(i => header[i]).join(', ') : ''}`);
  const mins = feats.map((_, j) => Math.min(...X.map(r => r[j]))), maxs = feats.map((_, j) => Math.max(...X.map(r => r[j])));
  const Xn = X.map(r => r.map((v, j) => (v - mins[j]) / ((maxs[j] - mins[j]) || 1)));
  steps.push('Min-max normalisation of all features to [0, 1]');
  S.data = { csvText: text, header, rawHead: raw.slice(1, 9), labelName, feats, X: Xn, y, classes, steps, srcName, total: raw.length - 1, mins, maxs };
  S.model = null; pills();
  // render
  $('#data-info').innerHTML = `<b>${esc(srcName)}</b>: ${(raw.length - 1).toLocaleString()} rows × ${header.length} columns → ${Xn.length.toLocaleString()} rows × ${feats.length} features after preprocessing · classes: ${classes.map(esc).join(', ')}`;
  $('#tbl-head').innerHTML = `<thead><tr><th></th>${header.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${S.data.rawHead.map((r, i) => `<tr><td><b>${i}</b></td>${r.map(v => `<td>${esc(v)}</td>`).join('')}</tr>`).join('')}</tbody>`;
  $('#prep-steps').innerHTML = steps.map(s => `<li class="done">${s}</li>`).join('');
  $('#code-load').textContent = `import pandas as pd\ndf = pd.read_csv('${srcName}')\nprint(df.shape)            # (${raw.length - 1}, ${header.length})\ndf.head()`;
  const cnt = classes.map((_, k) => y.filter(v => v === k).length);
  chart('chart-classes', { type: 'bar', data: { labels: classes, datasets: [{ label: 'records after balancing', data: cnt, backgroundColor: classes.map(colorOf) }, { label: 'original records', data: counts0, backgroundColor: '#cbd5e1' }] }, options: { scales: { y: { beginAtZero: true } } } });
  $('#term-train').textContent = `Dataset ready: ${Xn.length} samples, ${feats.length} features, ${classes.length} classes.\nClick "Train hybrid model".`;
}
$('#btn-load-sample').onclick = async () => {
  try { const r = await fetch('data/sdn_iot_traffic_sample.csv'); if (!r.ok) throw 0; loadDataset(await r.text(), 'data/sdn_iot_traffic_sample.csv'); }
  catch (e) { alert('Could not fetch the sample file. If you opened index.html directly from disk, run a local server (python -m http.server) or use "Upload CSV".'); }
};
$('#file-csv').onchange = e => { const f = e.target.files[0]; if (!f) return; const rd = new FileReader(); rd.onload = () => loadDataset(rd.result, f.name); rd.readAsText(f); };

/* ================= 4.19 TRAINING ================= */
function report(name, ev, classes) {
  const w = Math.max(12, ...classes.map(c => c.length)) + 2, p = (s, n = 10) => String(s).padStart(n);
  const L = [`${name} Results:`, ' '.repeat(w) + p('precision') + p('recall') + p('f1-score') + p('support'), ''];
  ev.per.forEach((r, k) => L.push(classes[k].padStart(w) + p(fmt(r.precision)) + p(fmt(r.recall)) + p(fmt(r.f1)) + p(r.support)));
  const N = ev.per.reduce((a, r) => a + r.support, 0);
  L.push('', 'accuracy'.padStart(w) + p('') + p('') + p(fmt(ev.accuracy)) + p(N));
  L.push('macro avg'.padStart(w) + p(fmt(ev.macro.precision)) + p(fmt(ev.macro.recall)) + p(fmt(ev.macro.f1)) + p(N));
  L.push('weighted avg'.padStart(w) + p(fmt(ev.weighted.precision)) + p(fmt(ev.weighted.recall)) + p(fmt(ev.weighted.f1)) + p(N), '');
  L.push(`✅ Accuracy: ${fmt(ev.accuracy, 4)}`, `✅ Precision: ${fmt(ev.macro.precision, 4)}`, `✅ Recall: ${fmt(ev.macro.recall, 4)}`, `✅ F1-score: ${fmt(ev.macro.f1, 4)}`, `✅ Log-loss: ${fmt(ev.logloss, 4)}`, '');
  return L.join('\n');
}
$('#btn-train').onclick = async () => {
  const D = S.data; if (!D) { alert('Load a dataset first (Figure 4.18).'); return; }
  const btn = $('#btn-train'), term = $('#term-train'), bar = $('#train-bar'); btn.disabled = true; S.load.training = 1;
  const out = s => { term.textContent += s + '\n'; term.scrollTop = term.scrollHeight; };
  term.textContent = '';
  const split = ML.stratifiedSplit(D.y, +$('#test-split').value, 42);
  const Xtr = split.tr.map(i => D.X[i]), ytr = split.tr.map(i => D.y[i]), Xte = split.te.map(i => D.X[i]), yte = split.te.map(i => D.y[i]);
  out(`>>> X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=${$('#test-split').value}, stratify=y)`);
  out(`Train: ${Xtr.length}  Test: ${Xte.length}  Features: ${D.feats.length}  Classes: ${D.classes.length}\n`);
  const binner = ML.makeBinner(Xtr, 32), Btr = Xtr.map(binner.binRow), Bte = Xte.map(binner.binRow), K = D.classes.length;
  const t0 = performance.now();
  const rfOpt = { nTrees: +$('#rf-trees').value, maxDepth: +$('#rf-depth').value, minSplit: 4, mtry: Math.max(1, Math.round(Math.sqrt(D.feats.length))), nBins: binner.nBins, seed: 7 };
  out(`>>> rf = RandomForestClassifier(n_estimators=${rfOpt.nTrees}, max_depth=${rfOpt.maxDepth}, max_features='sqrt')`);
  const rf = await ML.trainRF(Btr, ytr, K, rfOpt, (i, n) => { bar.style.width = (i / n * 45) + '%'; if (i % 10 === 0 || i === n) out(`  building tree ${i} of ${n}`); });
  const evRF = ML.evaluate(rf, Bte, yte, K); out('\n🌲 ' + report('Random Forest', evRF, D.classes));
  const gbOpt = { rounds: +$('#gb-rounds').value, lr: +$('#gb-lr').value, maxDepth: 4, lambda: 1, gamma: 0, minChild: 1, minSplit: 4, nBins: binner.nBins };
  out(`>>> xgb = XGBClassifier(objective='multi:softprob', n_estimators=${gbOpt.rounds}, learning_rate=${gbOpt.lr}, max_depth=4, reg_lambda=1, tree_method='hist')`);
  const gb = await ML.trainGB(Btr, ytr, K, gbOpt, (i, n, ll) => { bar.style.width = (45 + i / n * 50) + '%'; if (i === 1 || i % 5 === 0 || i === n) out(`  [${String(i - 1).padStart(3)}]\ttrain-mlogloss:${fmt(ll, 5)}`); });
  const evGB = ML.evaluate(gb, Bte, yte, K); out('\n⚡ ' + report('XGBoost', evGB, D.classes));
  const hy = ML.hybrid([rf, gb], [0.5, 0.5]); const evHY = ML.evaluate(hy, Bte, yte, K);
  out(">>> hybrid = VotingClassifier([('rf', rf), ('xgb', xgb)], voting='soft', weights=[0.5, 0.5])");
  out('\n🛡 ' + report('Hybrid RF + XGBoost', evHY, D.classes));
  S.trainSec = (performance.now() - t0) / 1000;
  const ti = performance.now(); Bte.forEach(b => hy.proba(b)); S.inferMs = (performance.now() - ti) / Bte.length;
  out(`Training time: ${fmt(S.trainSec, 2)} s · Mean inference latency (hybrid): ${fmt(S.inferMs, 3)} ms / flow`);
  bar.style.width = '100%';
  const byClass = D.classes.map((_, k) => split.te.filter(i => D.y[i] === k));
  const nk = D.classes.indexOf('Normal'), ref = nk >= 0 ? Xtr.filter((_, i) => ytr[i] === nk) : Xtr;
  const normalMedian = D.feats.map((_, j) => { const c = ref.map(r => r[j]).sort((a, b) => a - b); return c[Math.floor(c.length / 2)]; });
  S.model = { rf, gb, hybrid: hy, binner, evals: { rf: evRF, gb: evGB, hybrid: evHY }, byClass, Bte, yte, normalMedian, roc: {} };
  btn.disabled = false; S.load.training = 0; pills(); renderResults();
  if (S.ctrl) ctrlLog('[IDS] hybrid RF+XGBoost model loaded into controller');
  ledgerAdd('MODEL_DEPLOYED', { model: 'Hybrid RF + XGBoost (soft voting)', dataset: D.srcName, samples: D.X.length, accuracy: +fmt(evHY.accuracy, 4), macro_f1: +fmt(evHY.macro.f1, 4) });
};

/* ================= 4.20 RESULTS ================= */
function renderResults() {
  if (!S.model) return; const D = S.data, key = $('#res-model').value, ev = S.model.evals[key];
  const card = (k, v, s, cls = '') => `<div class="card ${cls}"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  $('#res-kpis').innerHTML = card('Accuracy', fmt(ev.accuracy * 100) + '%', 'test set', 'ok') + card('Precision', fmt(ev.macro.precision * 100) + '%', 'macro avg') + card('Recall', fmt(ev.macro.recall * 100) + '%', 'macro avg') + card('F1-score', fmt(ev.macro.f1 * 100) + '%', 'macro avg') + card('False-positive rate', fmt(ev.fpr * 100) + '%', 'macro avg', 'warn') + card('Test samples', ev.per.reduce((a, r) => a + r.support, 0), D.classes.length + ' classes');
  const mx = Math.max(...ev.cm.flat()), col = v => { const t = v / mx; const a = [59, 76, 192], b = [221, 221, 221], cc = [180, 4, 38];
    const m = t < .5 ? a.map((x, i) => x + (b[i] - x) * t * 2) : b.map((x, i) => x + (cc[i] - x) * (t - .5) * 2); return `rgb(${m.map(Math.round)})`; };
  let h = `<table><tr><td></td><td></td><th colspan="${D.classes.length}">Predicted label</th></tr><tr><td></td><td></td>${D.classes.map(c => `<th>${esc(c)}</th>`).join('')}</tr>`;
  ev.cm.forEach((r, i) => { h += `<tr>${i === 0 ? `<th rowspan="${D.classes.length}" class="rot">True label</th>` : ''}<th style="text-align:right">${esc(D.classes[i])}</th>${r.map(v => `<td class="cell" style="background:${col(v)};color:${v / mx > .25 && v / mx < .7 ? '#111' : '#fff'}">${v}</td>`).join('')}</tr>`; });
  $('#cm').innerHTML = h + '</table>';
  $('#tbl-report').innerHTML = `<thead><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th><th>Support</th></tr></thead><tbody>` + ev.per.map((r, k) => `<tr><td><b style="color:${colorOf(D.classes[k], k)}">${esc(D.classes[k])}</b></td><td>${fmt(r.precision, 3)}</td><td>${fmt(r.recall, 3)}</td><td>${fmt(r.f1, 3)}</td><td>${fmt(r.fpr, 3)}</td><td>${r.support}</td></tr>`).join('') + `<tr><td><b>macro avg</b></td><td>${fmt(ev.macro.precision, 3)}</td><td>${fmt(ev.macro.recall, 3)}</td><td>${fmt(ev.macro.f1, 3)}</td><td>${fmt(ev.fpr, 3)}</td><td></td></tr></tbody>`;
  const E = S.model.evals, ms = ['accuracy', 'precision', 'recall', 'f1'], val = (e, m) => (m === 'accuracy' ? e.accuracy : e.macro[m]) * 100;
  chart('chart-compare', { type: 'bar', data: { labels: ['Accuracy', 'Precision', 'Recall', 'F1-score'], datasets: [['Random Forest', 'rf', '#60a5fa'], ['XGBoost-style', 'gb', '#f59e0b'], ['Hybrid', 'hybrid', '#7c3aed']].map(([l, k, c]) => ({ label: l, data: ms.map(m => +fmt(val(E[k], m))), backgroundColor: c })) }, options: { scales: { y: { min: Math.max(0, Math.floor(Math.min(...ms.flatMap(m => ['rf', 'gb', 'hybrid'].map(k => val(E[k], m)))) / 10) * 10 - 10), max: 100 } } } });
  renderROC(key);
  const imp = S.model.rf.importance.map((v, i) => [D.feats[i], v]).sort((a, b) => b[1] - a[1]).slice(0, 10);
  chart('chart-imp', { type: 'bar', data: { labels: imp.map(x => x[0]), datasets: [{ label: 'importance', data: imp.map(x => +fmt(x[1], 4)), backgroundColor: '#2f5bea' }] }, options: { indexAxis: 'y', plugins: { legend: { display: false } } } });
}
$('#res-model').onchange = renderResults;
function rocCurve(scores, pos) {
  const idx = scores.map((s, i) => i).sort((a, b) => scores[b] - scores[a]);
  const P = pos.filter(Boolean).length, N = pos.length - P; let tp = 0, fp = 0, auc = 0, px = 0, py = 0; const pts = [{ x: 0, y: 0 }];
  idx.forEach((i, j) => { if (pos[i]) tp++; else fp++;
    if (j === idx.length - 1 || scores[idx[j + 1]] !== scores[i]) { const x = fp / (N || 1), y = tp / (P || 1); auc += (x - px) * (y + py) / 2; px = x; py = y; pts.push({ x: +x.toFixed(4), y: +y.toFixed(4) }); } });
  const step = Math.max(1, Math.floor(pts.length / 120)); return { auc, pts: pts.filter((_, i) => i % step === 0 || i === pts.length - 1) };
}
function renderROC(key) {
  const M = S.model, D = S.data, mdl = key === 'hybrid' ? M.hybrid : M[key];
  if (!M.roc[key]) { const probs = M.Bte.map(b => mdl.proba(b)); M.roc[key] = D.classes.map((_, k) => rocCurve(probs.map(p => p[k]), M.yte.map(y => y === k))); }
  const R = M.roc[key];
  chart('chart-roc', { type: 'scatter', data: { datasets: [...R.map((r, k) => ({ label: `${D.classes[k]} (AUC ${fmt(r.auc, 3)})`, data: r.pts, showLine: true, pointRadius: 0, borderColor: colorOf(D.classes[k], k), borderWidth: 2 })), { label: 'random', data: [{ x: 0, y: 0 }, { x: 1, y: 1 }], showLine: true, pointRadius: 0, borderColor: '#cbd5e1', borderDash: [5, 4] }] },
    options: { scales: { x: { min: 0, max: 1, title: { display: true, text: 'False-positive rate' } }, y: { min: 0, max: 1, title: { display: true, text: 'True-positive rate' } } } } });
  const macro = R.reduce((a, r) => a + r.auc, 0) / R.length;
  $('#tbl-auc').innerHTML = '<thead><tr><th>Class</th><th>AUC</th></tr></thead>' + R.map((r, k) => `<tr><td><b style="color:${colorOf(D.classes[k], k)}">${esc(D.classes[k])}</b></td><td>${fmt(r.auc, 4)}</td></tr>`).join('') + `<tr class="hl"><td>Macro average</td><td>${fmt(macro, 4)}</td></tr>`;
  M.evals[key].auc = macro;
}

/* ================= 4.21 LIVE DASHBOARD ================= */
const SEV = { Blackhole: 'Critical', Flooding: 'Critical', Grayhole: 'High', TDMA: 'Medium' };
function newStats() { return { evId: 0, flows: 0, detected: 0, correct: 0, fp: 0, fn: 0, blockedFlows: 0, sev: { Critical: 0, High: 0, Medium: 0, Low: 0 }, types: {}, off: {}, vic: {}, events: [], timeline: [], attackers: [], inferTot: 0, inferN: 0, tick: 0, flowsSec: 0 }; }
function startLive() {
  if (!S.model) { alert('Train the hybrid model first (Figure 4.19).'); return; }
  ensureTopo().then(() => {
    S.live = true; $('#btn-live').textContent = '■ Stop monitoring';
    if (!S.stats) S.stats = newStats();
    const hs = S.topo.hosts; S.stats.attackers = hs.slice().sort(() => Math.random() - .5).slice(0, Math.max(2, Math.round(hs.length / 4)));
    ctrlLog(`[IDS] real-time monitoring started – polling flow statistics every 1 s`);
    fillAttackSel(); S.liveTimer = setInterval(liveTick, 1000); liveTick();
  });
}
function stopLive() { if (!S.live) return; S.live = false; clearInterval(S.liveTimer); $('#btn-live').textContent = '▶ Start live monitoring'; }
$('#btn-live').onclick = () => S.live ? stopLive() : startLive();
$('#attack-rate').oninput = e => $('#attack-rate-v').textContent = e.target.value + '%';
let tickBusy = false;
const rawRecord = row => { const D = S.data, o = {}; D.feats.forEach((f, j) => o[f] = row[j] * (D.maxs[j] - D.mins[j]) + D.mins[j]); return o; };
async function liveTick() {
  if (tickBusy) return; tickBusy = true;
  try {
  const st = S.stats, T = S.topo, D = S.data, M = S.model, rate = +$('#attack-rate').value / 100;
  const normalK = D.classes.indexOf('Normal'), attackKs = D.classes.map((_, k) => k).filter(k => k !== normalK);
  const F = S.forced && S.forced.until > Date.now() ? S.forced : null;
  if (S.forced && !F) { $('#atk-status').textContent = 'attack finished'; S.forced = null; }
  else if (F) $('#atk-status').textContent = `${D.classes[F.k]} from ${F.src}: ${Math.ceil((F.until - Date.now()) / 1000)} s left`;
  const nF = F ? rint(8, 14) : 0, n = rint(6, 14) + nF; let evs = 0, nrm = 0; st.tick++; st.flowsSec = n;
  // 1) generate flows
  const flows = [];
  for (let i = 0; i < n; i++) {
    const forced = i < nF, isAtk = forced || (attackKs.length && (normalK < 0 || Math.random() < rate));
    const k = forced ? F.k : isAtk ? pick(attackKs) : normalK, pool = M.byClass[k]; if (!pool || !pool.length) continue;
    const row = D.X[pick(pool)], src = forced ? F.src : isAtk ? pick(st.attackers) : pick(T.hosts), dst = pick(T.hosts.filter(h => h !== src));
    st.flows++;
    if (S.blocked.has(src)) { st.blockedFlows++; deliver(src, dst, null, rint(5, 40)); continue; }
    deliver(src, dst, isAtk && D.classes[k] === 'Flooding' ? 'TCP' : pick(['MQTT', 'TCP', 'UDP']), rint(2, 30), rint(80, 900));
    flows.push({ isAtk, k, row, src, dst });
  }
  // 2) classify – Python backend (one batched API call) or in-browser hybrid model
  let preds = null;
  if (flows.length && $('#use-backend').checked && window.BE && BE.ready()) {
    try {
      const t0 = performance.now(), r = await BE.predict(flows.map(f => rawRecord(f.row)));
      st.inferTot += performance.now() - t0; st.inferN += flows.length; st.via = 'Python backend (round trip)';
      preds = r.labels.map((lab, i) => ({ pred: D.classes.indexOf(lab), conf: Math.max(...r.proba[i]) }));
    } catch (e) { st.beErrors = (st.beErrors || 0) + 1; preds = null; }
  }
  if (!preds) {
    st.via = 'browser model';
    preds = flows.map(f => { const t0 = performance.now(), p = M.hybrid.proba(M.binner.binRow(f.row)); st.inferTot += performance.now() - t0; st.inferN++; const pr = ML.argmax(p); return { pred: pr, conf: p[pr] }; });
  }
  // 3) act on the decisions
  flows.forEach(({ isAtk, k, row, src, dst }, i) => {
    let { pred, conf } = preds[i]; if (pred < 0) pred = normalK;
    if (pred === k) st.correct++;
    if (pred !== normalK && normalK >= 0) {
      if (!isAtk) st.fp++;
      const cls = D.classes[pred], sev = conf < .6 ? 'Low' : (SEV[cls] || 'High');
      st.detected++; evs++; st.sev[sev]++; st.types[cls] = (st.types[cls] || 0) + 1; st.off[src] = (st.off[src] || 0) + 1; st.vic[dst] = (st.vic[dst] || 0) + 1;
      let action = 'alert';
      const before = trustOf(src); setTrust(src, before - ({ Critical: 15, High: 10, Medium: 6, Low: 2 }[sev]));
      if (before >= 70 && trustOf(src) < 70) ledgerAdd('TRUST_ALERT', { host: src, ip: T.ipOf(src), trust: +fmt(trustOf(src), 1), cause: cls });
      if ($('#auto-mitigate').checked && trustOf(src) < 50 && sev !== 'Low' && !S.blocked.has(src)) {
        const sw = T.edgeSw(src); addFlow(sw, { priority: 100, match: `ip,nw_src=${T.ipOf(src)}`, actions: 'drop', hard_timeout: 300 });
        S.blocked.set(src, { cls, sw, t: new Date().toLocaleTimeString() }); action = 'BLOCKED';
        ctrlLog(`[IDS] ${cls} attack from ${src} (${T.ipOf(src)}) conf=${fmt(conf)} trust=${fmt(trustOf(src), 0)} → DROP rule installed on ${sw} (priority=100)`);
        ledgerAdd('BLOCK', { host: src, ip: T.ipOf(src), attack: cls, confidence: +fmt(conf, 3), trust: +fmt(trustOf(src), 1), switch: sw, rule: `priority=100,ip,nw_src=${T.ipOf(src)} actions=drop`, classifier: st.via });
        drawTopo();
      }
      st.events.unshift({ id: ++st.evId, t: new Date().toLocaleTimeString(), sev, cls, src, dst, sw: T.edgeSw(src), conf, action, row, pred, trueCls: D.classes[k] });
      if (S.capturing && cls === 'Flooding') for (let j = 0; j < 6; j++) addPkt(mkPkt('TCP', T, src, dst, `${rint(1024, 65000)} → 80 [SYN] Seq=0 Win=512 Len=0 (flood)`));
    } else { nrm++; if (isAtk) st.fn++; setTrust(src, trustOf(src) + 0.6); }
  });
  st.events = st.events.slice(0, 200);
  st.timeline.push({ t: new Date().toLocaleTimeString(), a: evs, n: nrm }); if (st.timeline.length > 60) st.timeline.shift();
  renderDash();
  } finally { tickBusy = false; }
}
function renderDash() {
  const st = S.stats; if (!st) return;
  const card = (k, v, s, cls = '') => `<div class="card ${cls}"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  $('#dash-kpis').innerHTML = card('Flows analysed', st.flows.toLocaleString(), `${st.flowsSec} flows/s`) + card('Attacks detected', st.detected, `${st.sev.Critical} critical · ${st.sev.High} high · ${st.sev.Medium} medium · ${st.sev.Low} low`, 'bad') + card('Blocked hosts', S.blocked.size, `${st.blockedFlows} flows dropped`, 'warn') + card('Live accuracy', st.flows - st.blockedFlows ? fmt(st.correct / (st.flows - st.blockedFlows) * 100, 1) + '%' : '–', `${st.fp} false alarms · ${st.fn} missed`, 'ok') + card('Detection latency', st.inferN ? fmt(st.inferTot / st.inferN, 3) + ' ms' : '–', 'per flow · ' + (st.via || 'measured') + (st.beErrors ? ` · ${st.beErrors} API errors` : ''));
  const tl = st.timeline;
  if (charts['chart-timeline']) { const ch = charts['chart-timeline']; ch.data.labels = tl.map(x => x.t); ch.data.datasets[0].data = tl.map(x => x.a); ch.data.datasets[1].data = tl.map(x => x.n); ch.update('none'); }
  else chart('chart-timeline', { type: 'line', data: { labels: tl.map(x => x.t), datasets: [{ label: 'attacks detected', data: tl.map(x => x.a), borderColor: '#dc2626', backgroundColor: 'rgba(220,38,38,.12)', fill: true, tension: .3, pointRadius: 2 }, { label: 'normal flows', data: tl.map(x => x.n), borderColor: '#16a34a', tension: .3, pointRadius: 0 }] }, options: { scales: { y: { beginAtZero: true } } } });
  const ty = Object.keys(st.types);
  if (charts['chart-types']) { const ch = charts['chart-types']; ch.data.labels = ty; ch.data.datasets[0].data = ty.map(k => st.types[k]); ch.data.datasets[0].backgroundColor = ty.map(colorOf); ch.update('none'); }
  else chart('chart-types', { type: 'doughnut', data: { labels: ty, datasets: [{ data: ty.map(k => st.types[k]), backgroundColor: ty.map(colorOf) }] } });
  const top = o => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, 8);
  $('#tbl-off').innerHTML = '<thead><tr><th>Host</th><th>IP</th><th>Events</th></tr></thead>' + top(st.off).map(([h, v]) => `<tr><td>${h}</td><td>${S.topo.ipOf(h)}</td><td>${v}</td></tr>`).join('');
  $('#tbl-vic').innerHTML = '<thead><tr><th>Host</th><th>IP</th><th>Events</th></tr></thead>' + top(st.vic).map(([h, v]) => `<tr><td>${h}</td><td>${S.topo.ipOf(h)}</td><td>${v}</td></tr>`).join('');
  $('#tbl-blocked').innerHTML = '<thead><tr><th>Host</th><th>Reason</th><th>Switch</th><th>At</th><th></th></tr></thead>' + [...S.blocked].map(([h, b]) => `<tr><td>${h}</td><td>${esc(b.cls)}</td><td>${b.sw}</td><td>${b.t}</td><td><button class="btn ghost" style="padding:2px 8px" data-unblock="${h}">unblock</button></td></tr>`).join('');
  renderTrust(); renderLedger();
  $('#tbl-events tbody').innerHTML = st.events.slice(0, 40).map(e => `<tr><td>${e.t}</td><td><span class="badge sev-${e.sev}">${e.sev}</span></td><td>${esc(e.cls)}</td><td>${e.src} (${S.topo.ipOf(e.src)})</td><td>${e.dst}</td><td>${e.sw}</td><td>${fmt(e.conf * 100, 1)}%</td><td>${e.action === 'BLOCKED' ? '<b style="color:#dc2626">DROP rule</b>' : 'alert'}</td><td><button class="btn ghost" style="padding:2px 8px" data-ex="${e.id}">Why?</button></td></tr>`).join('');
}
$('#tbl-blocked').onclick = e => { const h = e.target.dataset.unblock; if (!h) return; const b = S.blocked.get(h); S.blocked.delete(h); S.flows[b.sw] = S.flows[b.sw].filter(f => !(f.actions === 'drop' && f.match.includes(S.topo.ipOf(h) + ''))); if (S.stats) S.stats.off[h] = 0; setTrust(h, 60); ledgerAdd('UNBLOCK', { host: h, ip: S.topo.ipOf(h), switch: b.sw, by: 'administrator' }); ctrlLog(`[IDS] admin unblocked ${h} – DROP rule removed from ${b.sw}`); drawTopo(); renderDash(); };

/* ================= INNOVATION: TRUST + HASH-CHAINED LEDGER + ATTACK LAUNCHER ================= */
S.trust = {}; S.ledger = []; S.forced = null;
const trustOf = h => S.trust[h] ?? 100;
const setTrust = (h, v) => { S.trust[h] = Math.max(0, Math.min(100, v)); };
async function sha256(txt) {
  if (window.crypto && crypto.subtle) { const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(txt)); return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join(''); }
  let h1 = 0x811c9dc5, h2 = 0x1505; for (let i = 0; i < txt.length; i++) { h1 = Math.imul(h1 ^ txt.charCodeAt(i), 16777619); h2 = Math.imul(h2, 33) ^ txt.charCodeAt(i); }
  return ((h1 >>> 0).toString(16) + (h2 >>> 0).toString(16)).padStart(16, '0').repeat(4).slice(0, 64);
}
const blockBody = b => JSON.stringify({ i: b.i, ts: b.ts, type: b.type, data: b.data, prev: b.prev });
let ledgerQ = Promise.resolve();
function ledgerAdd(type, data) {
  ledgerQ = ledgerQ.then(async () => {
    const prev = S.ledger.length ? S.ledger[S.ledger.length - 1].hash : '0'.repeat(64);
    const b = { i: S.ledger.length, ts: new Date().toISOString(), type, data, prev }; b.hash = await sha256(blockBody(b));
    S.ledger.push(b); renderLedger();
  }); return ledgerQ;
}
async function verifyLedger() {
  for (let i = 0; i < S.ledger.length; i++) { const b = S.ledger[i];
    if (b.prev !== (i ? S.ledger[i - 1].hash : '0'.repeat(64)) || b.hash !== await sha256(blockBody(b))) return i; }
  return -1;
}
function renderLedger() {
  const el = $('#tbl-ledger'); if (!el) return;
  el.innerHTML = '<thead><tr><th>#</th><th>Time</th><th>Event</th><th>Details</th><th>Hash</th></tr></thead>' + S.ledger.slice().reverse().slice(0, 50).map(b => `<tr><td>${b.i}</td><td>${new Date(b.ts).toLocaleTimeString()}</td><td><b>${b.type}</b></td><td style="white-space:normal;max-width:260px">${esc(Object.entries(b.data).map(([k, v]) => k + '=' + v).join(', '))}</td><td class="hash" title="prev ${b.prev}">${b.hash.slice(0, 12)}…</td></tr>`).join('');
}
function renderTrust() {
  if (!S.topo) return;
  $('#trust-bars').innerHTML = S.topo.hosts.map(h => { const v = trustOf(h), col = v >= 70 ? '#16a34a' : v >= 50 ? '#ea8a0c' : '#dc2626';
    return `<div class="t">${h} <span class="muted">${S.topo.ipOf(h)}</span> <b style="float:right;color:${col}">${fmt(v, 0)}${S.blocked.has(h) ? ' ⛔' : ''}</b><div class="bar"><i style="width:${v}%;background:${col}"></i></div></div>`; }).join('');
}
function fillAttackSel() {
  if (S.data) $('#atk-type').innerHTML = S.data.classes.map((c, k) => c === 'Normal' ? '' : `<option value="${k}">${esc(c)}</option>`).join('');
  if (S.topo) $('#atk-src').innerHTML = S.topo.hosts.map(h => `<option>${h}</option>`).join('');
}
$('#btn-atk').onclick = async () => {
  if (!S.model) { alert('Train the hybrid model first (Figure 4.19).'); return; }
  if (!S.live) { startLive(); await sleep(400); }
  if (!$('#atk-type').options.length) fillAttackSel();
  const k = +$('#atk-type').value, src = $('#atk-src').value, dur = +$('#atk-dur').value;
  S.forced = { k, src, until: Date.now() + dur * 1000 };
  ctrlLog(`[SIM] ${S.data.classes[k]} attack launched from ${src} for ${dur} s`);
};
$('#btn-verify').onclick = async () => { const bad = await verifyLedger(); $('#ledger-status').innerHTML = !S.ledger.length ? 'Ledger is empty.' : bad < 0 ? `<b style="color:#16a34a">✔ Chain valid – ${S.ledger.length} blocks verified</b>` : `<b style="color:#dc2626">✘ Tampering detected at block #${bad}</b>`; };
$('#btn-tamper').onclick = () => { if (S.ledger.length < 2) { alert('Need at least 2 ledger blocks – run live monitoring first.'); return; } const b = S.ledger[1 + Math.floor(Math.random() * (S.ledger.length - 1))]; b.data = Object.assign({}, b.data, { tampered: 'yes' }); renderLedger(); $('#ledger-status').innerHTML = `Block #${b.i} edited without re-hashing – click <b>Verify chain</b>.`; };
$('#btn-ledger-dl').onclick = () => { const u = URL.createObjectURL(new Blob([JSON.stringify(S.ledger, null, 2)], { type: 'application/json' })); const l = document.createElement('a'); l.href = u; l.download = 'security_ledger.json'; l.click(); URL.revokeObjectURL(u); };

$('#tbl-events').onclick = e => { const id = +e.target.dataset.ex; if (!id) return; const ev = S.stats.events.find(x => x.id === id); if (ev) explain(ev); };
function explain(ev) {
  const M = S.model, D = S.data, bin = r => M.binner.binRow(r), base = M.hybrid.proba(bin(ev.row))[ev.pred];
  const contrib = D.feats.map((f, j) => { const r2 = ev.row.slice(); r2[j] = M.normalMedian[j]; return { f, j, d: base - M.hybrid.proba(bin(r2))[ev.pred] }; }).sort((a, b) => b.d - a.d);
  const top = contrib.slice(0, 8), raw = (j, v) => v * (D.maxs[j] - D.mins[j]) + D.mins[j];
  const lines = top.filter(c => c.d > 0.005).slice(0, 3).map(c => `<li><b>${esc(c.f)}</b> = ${fmt(raw(c.j, ev.row[c.j]), 2)} (typical normal: ${fmt(raw(c.j, M.normalMedian[c.j]), 2)}). Setting it to the normal value lowers confidence by <b>${fmt(c.d * 100, 1)}</b> points.</li>`);
  $('#xai-panel').style.display = '';
  $('#xai-text').innerHTML = `<p>Flow <b>${ev.src} → ${ev.dst}</b> at ${ev.t} was classified as <b style="color:${colorOf(ev.cls, 0)}">${esc(ev.cls)}</b> with <b>${fmt(ev.conf * 100, 1)}%</b> confidence (ground truth in the replayed record: ${esc(ev.trueCls)}${ev.trueCls === ev.cls ? ' ✔' : ' ✘ false alarm'}).</p>
    <p>Main reasons:</p><ul>${lines.join('') || '<li>No single feature dominates; the decision comes from several features together.</li>'}</ul>
    <p class="muted">Method: occlusion. Each feature is replaced in turn by its median value in normal traffic, and the drop in the model's confidence for the predicted class is measured.</p>`;
  chart('chart-xai', { type: 'bar', data: { labels: top.map(c => c.f), datasets: [{ label: 'confidence drop (points)', data: top.map(c => +fmt(c.d * 100, 2)), backgroundColor: top.map(c => c.d > 0 ? '#7c3aed' : '#cbd5e1') }] }, options: { indexAxis: 'y', maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { title: { display: true, text: 'confidence drop (percentage points)' } } } } });
  $('#xai-panel').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* ================= 4.22 RESOURCES ================= */
const R = { cpu: [], mem: [], rx: [], tx: [], lab: [] }; let netRx = 0, netTx = 0;
function resTick() {
  const live = S.live ? 1 : 0, cap = S.capturing ? 1 : 0, train = S.load.training;
  const nFlows = S.topo ? Object.values(S.flows).reduce((a, l) => a + l.length, 0) : 0;
  const cpuCtl = Math.min(100, 3 + (S.ctrl ? 4 : 0) + live * rnd(10, 22) + cap * rnd(4, 9) + rnd(0, 3));
  const cpuMl = Math.min(100, train * rnd(70, 98) + live * rnd(4, 10) + rnd(0, 2));
  const mem = Math.min(95, 28 + (S.topo ? S.topo.hosts.length * .25 : 0) + (S.data ? 6 : 0) + (S.model ? 5 : 0) + nFlows * .02 + rnd(-.5, .5));
  netRx = live * (S.stats ? S.stats.flowsSec : 0) * rnd(4, 9) + cap * rnd(5, 15) + rnd(.2, 1.5); netTx = netRx * rnd(.55, .9);
  const t = new Date().toLocaleTimeString();
  [['cpu', [cpuCtl, cpuMl]], ['mem', [mem]], ['rx', [netRx]], ['tx', [netTx]], ['lab', [t]]].forEach(([k, v]) => { R[k].push(v); if (R[k].length > 60) R[k].shift(); });
  if (!$('#tab-res').classList.contains('active')) return;
  const heap = performance.memory ? fmt(performance.memory.usedJSHeapSize / 1048576, 1) + ' MB' : 'n/a';
  const card = (k, v, s) => `<div class="card"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  $('#res-cards').innerHTML = card('Controller CPU', fmt(cpuCtl, 1) + '%', 'RYU process (modelled)') + card('ML engine CPU', fmt(cpuMl, 1) + '%', train ? 'training…' : 'inference') + card('Memory', fmt(mem, 1) + '%', 'testbed (modelled)') + card('Network', fmt(netRx, 1) + ' KB/s', 'received · sent ' + fmt(netTx, 1) + ' KB/s') + card('Flow entries', nFlows, 'all switches') + card('Inference latency', S.inferMs ? fmt(S.inferMs, 3) + ' ms' : '–', 'per flow (measured)') + card('JS heap', heap, 'browser (measured)');
  const line = (id, sets, max) => { if (charts[id]) { const ch = charts[id]; ch.data.labels = R.lab.slice(); sets.forEach((s, i) => ch.data.datasets[i].data = s.data); ch.update('none'); }
    else chart(id, { type: 'line', data: { labels: R.lab.slice(), datasets: sets.map(s => ({ label: s.label, data: s.data, borderColor: s.c, pointRadius: 0, tension: .35, borderWidth: 1.6 })) }, options: { scales: { x: { ticks: { maxTicksLimit: 6 } }, y: { beginAtZero: true, max } } } }); };
  line('chart-cpu', [{ label: 'controller', data: R.cpu.map(v => +fmt(v[0], 1)), c: '#ea580c' }, { label: 'ML engine', data: R.cpu.map(v => +fmt(v[1], 1)), c: '#7c3aed' }], 100);
  line('chart-mem', [{ label: 'memory', data: R.mem.map(v => +fmt(v[0], 1)), c: '#db2777' }], 100);
  line('chart-net', [{ label: 'receiving', data: R.rx.map(v => +fmt(v[0], 1)), c: '#2563eb' }, { label: 'sending', data: R.tx.map(v => +fmt(v[0], 1)), c: '#dc2626' }]);
}
setInterval(resTick, 1000);

/* ================= CHAPTER 5 RESULT ANALYSIS ================= */
const CMP = {
  approaches: ['Traditional SDN-IoT', 'Security-Focused SDN-IoT', 'Efficiency-Focused SDN-IoT', 'Proposed SDN-IoT Framework'],
  metrics: [
    { k: 'Latency (ms)', v: [120, 150, 95, 65], lower: true, fig: 'fig2' },
    { k: 'Throughput (Mbps)', v: [45, 38, 55, 72], lower: false, fig: 'fig3' },
    { k: 'Energy Consumption (J)', v: [210, 260, 180, 135], lower: true, fig: 'fig4' },
    { k: 'Attack Detection Accuracy (%)', v: [68, 88, 62, 96], lower: false, fig: 'fig5' },
    { k: 'Controller Overhead (%)', v: [42, 55, 35, 22], lower: true, fig: 'fig6' }
  ]
};
const APC = ['#94a3b8', '#f59e0b', '#38bdf8', '#7c3aed'];
function renderAnalysis() {
  const A = CMP.approaches, M = CMP.metrics;
  $('#tbl-compare').innerHTML = `<thead><tr><th>Approach</th>${M.map(m => `<th>${m.k}</th>`).join('')}</tr></thead><tbody>` + A.map((a, i) => `<tr${i === 3 ? ' style="font-weight:700;background:#f3efff"' : ''}><td>${a}</td>${M.map(m => { const best = m.lower ? Math.min(...m.v) : Math.max(...m.v); return `<td${m.v[i] === best ? ' style="color:#15803d"' : ''}>${m.v[i]}</td>`; }).join('')}</tr>`).join('') + '</tbody>';
  M.forEach(m => chart(m.fig, { type: 'bar', data: { labels: A.map(a => a.replace(' SDN-IoT', '').replace(' Framework', '')), datasets: [{ label: m.k, data: m.v, backgroundColor: APC }] }, options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } } }));
  $('#tbl-improve').innerHTML = '<thead><tr><th>Metric</th><th>Best baseline</th><th>Proposed</th><th>Gain</th></tr></thead>' + M.map(m => { const base = m.v.slice(0, 3), b = m.lower ? Math.min(...base) : Math.max(...base), p = m.v[3], g = m.lower ? (b - p) / b * 100 : (p - b) / b * 100;
    return `<tr><td>${m.k.replace(/ \(.*/, '')}</td><td>${b}</td><td><b>${p}</b></td><td style="color:#15803d">${m.lower ? '↓' : '↑'} ${fmt(g, 1)}%</td></tr>`; }).join('');
  chart('fig7', { type: 'bar', data: { labels: M.map(m => m.k), datasets: A.map((a, i) => ({ label: a, data: M.map(m => m.v[i]), backgroundColor: APC[i] })) }, options: { scales: { y: { beginAtZero: true } } } });
  const CH = [['Dataset imbalance', 'Oversampling / undersampling', 'Class balancing in 4.18 (undersampling per class)'], ['Controller bottleneck', 'Multi-controller deployment', 'Single controller here; multi-controller in python/ notes'], ['Flow table overflow', 'Adaptive flow aggregation', 'Idle low-priority flows evicted above 120 entries/switch'], ['DDoS traffic surge', 'ML-based filtering & blocking', 'Auto-mitigation DROP rules in 4.21'], ['Resource constraints', 'Lightweight protocols & algorithms', 'MQTT/CoAP traffic, histogram trees (4.22 latency)'], ['Network congestion', 'Dynamic routing & load balancing', 'Shortest-path flow installation per pair'], ['Synchronisation delay', 'East-West controller protocols', 'Not simulated (single controller)']];
  $('#tbl-challenges').innerHTML = '<thead><tr><th>Challenge</th><th>Solution (thesis)</th><th>In this module</th></tr></thead>' + CH.map(r => `<tr><td>${r[0]}</td><td style="white-space:normal">${r[1]}</td><td style="white-space:normal" class="muted">${r[2]}</td></tr>`).join('');
  $('#btn-csv').onclick = () => { const csv = ['Approach,' + M.map(m => `"${m.k}"`).join(','), ...A.map((a, i) => a + ',' + M.map(m => m.v[i]).join(','))].join('\n'); const u = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); const l = document.createElement('a'); l.href = u; l.download = 'Table_I_SDN_IoT_comparison.csv'; l.click(); URL.revokeObjectURL(u); };
}
function renderMeasured() {
  const card = (k, v, s) => `<div class="card"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  if (!S.model) { $('#measured-cards').innerHTML = ''; return; }
  const e = S.model.evals.hybrid, st = S.stats;
  $('#measured-cards').innerHTML = card('Detection accuracy', fmt(e.accuracy * 100, 2) + '%', 'hybrid, held-out test set') + card('Macro F1-score', fmt(e.macro.f1 * 100, 2) + '%', 'hybrid') + card('False-positive rate', fmt(e.fpr * 100, 2) + '%', 'macro avg') + card('Detection latency', fmt(S.inferMs, 3) + ' ms', 'per flow, in browser') + card('Live accuracy', st && st.flows - st.blockedFlows ? fmt(st.correct / (st.flows - st.blockedFlows) * 100, 1) + '%' : '–', st ? `${st.flows} flows monitored` : 'run 4.21') + card('Hosts blocked', S.blocked.size, 'auto-mitigation');
  $('#measured-note').textContent = `Measured on ${S.data.srcName} (${S.data.X.length} samples after preprocessing). Table I values are the thesis results and are not changed by this run.`;
}

/* ================= GUIDED DEMO ================= */
const demo = { on: false, paused: false };
const go = t => $(`#nav button[data-tab="${t}"]`).click();
async function wait(ms) { const end = Date.now() + ms; while (Date.now() < end || demo.paused) { if (!demo.on) throw 0; await sleep(150); } }
async function runDemo() {
  if (demo.on) return; demo.on = true; demo.paused = false; $('#demo-box').style.display = '';
  const steps = [
    ['home', 'Research overview: the problem, objectives, layered architecture and six novel contributions of the framework.', () => window.scrollTo({ top: 0 }), 6000],
    ['env', 'Fig 4.11: checking the Ubuntu 22.04 testbed (Mininet, Open vSwitch, RYU and the Python ML stack).', () => $('#btn-envcheck').click(), 5000],
    ['topo', 'Fig 4.12: a tree topology (depth 3, fanout 2) emulates 8 IoT devices behind 7 OpenFlow switches.', () => { $('#topo-type').value = 'tree'; $('#topo-depth').value = 3; $('#topo-fan').value = 2; $('#topo-type').dispatchEvent(new Event('input')); return createTopo('tree', 3, 2); }, 2500],
    ['ctrl', 'Fig 4.13–4.14: the RYU controller starts and every switch registers over OpenFlow 1.3 with a table-miss rule.', () => startCtrl(), 3000],
    ['conn', 'Fig 4.15: pingall checks that every IoT device can reach every other one.', () => cli('pingall'), 3000],
    ['flows', 'Fig 4.16: the controller has installed forwarding flows in Open vSwitch (match, priority, counters, actions).', () => { $('#flow-sw').value = S.topo.switches[2]; renderFlows(); }, 4000],
    ['pcap', 'Fig 4.17: live capture of MQTT, TCP, UDP and OpenFlow traffic, with Wireshark-style filters.', () => { if (!S.capturing) $('#btn-cap').click(); }, 4500],
    ['data', 'Fig 4.18: the traffic dataset is loaded, cleaned, class-balanced and normalised.', () => $('#btn-load-sample').click(), 4000],
    ['train', 'Fig 4.19: Random Forest, XGBoost-style boosting and the hybrid soft-voting model are trained in the browser.', async () => { $('#btn-train').click(); await sleep(300); while ($('#btn-train').disabled) await sleep(200); }, 2000],
    ['results', 'Fig 4.20: confusion matrix, per-class metrics and ROC/AUC on the held-out test set.', () => { $('#res-model').value = 'hybrid'; renderResults(); }, 6000],
    ['dash', 'Fig 4.21: live monitoring. A DDoS flooding attack is launched from h5. Watch its trust score fall, the DROP rule appear and the ledger record it.', async () => { if (!S.live) startLive(); await sleep(800); $('#atk-type').value = String(S.data.classes.indexOf('Flooding')); $('#atk-src').value = 'h5'; $('#atk-dur').value = '10'; $('#btn-atk').click(); }, 11000],
    ['dash', 'Each detection can be explained: "Why?" shows which traffic features drove the decision.', () => { const ev = S.stats && S.stats.events.find(e => e.action === 'BLOCKED') || (S.stats && S.stats.events[0]); if (ev) explain(ev); }, 6000],
    ['dash', 'The security ledger is SHA-256 hash-chained. Verification confirms that no mitigation record was altered.', () => { $('#btn-verify').click(); $('#tbl-ledger').scrollIntoView({ behavior: 'smooth', block: 'center' }); }, 4000],
    ['res', 'Fig 4.22: resource use while the IDS runs, including measured inference latency.', null, 4500],
    ['analysis', 'Chapter 5: Table I and Figures 2–7, the proposed framework against the three baseline approaches.', null, 5000],
    ['lab', 'Scenario Evaluation: any deployment condition or design choice can be changed and all four approaches are re-evaluated. Loading the DDoS stress-test scenario…', () => LAB.applyPreset('DDoS stress test'), 4500],
    ['lab', '…and checking statistical significance with 30 Monte-Carlo runs and Welch t-tests.', () => { LAB.runStats(); $('#lab-stats-out').scrollIntoView({ behavior: 'smooth', block: 'center' }); }, 6000],
    ...(window.BE && BE.online() ? [
      ['backend', 'Python backend: the IDS Engine trains Random Forest, XGBoost and the hybrid model with 5-fold cross-validation, MCC/κ/AUC and McNemar & paired significance tests.', async () => { await BE.train(); $('#be-results').scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 6000],
      ['backend', 'Packet-level discrete-event simulation of the same DDoS scenario: every packet goes through queues, OpenFlow controllers and the attack. The results are cross-checked against the analytical model.', async () => { await BE.simulate(); $('#be-sim-out').scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 8000]
    ] : []),
    [null, '✔ Demo complete. Use “📄 Review report” in the top bar to export the full results.', null, 0]
  ];
  try {
    for (let i = 0; i < steps.length; i++) {
      const [tab, text, act, ms] = steps[i];
      $('#demo-step').textContent = `Step ${i + 1} of ${steps.length}`; $('#demo-text').textContent = text;
      if (tab) { go(tab); window.scrollTo({ top: 0, behavior: 'smooth' }); }
      if (act) await act();
      await wait(ms);
    }
    await wait(4000);
  } catch (e) { /* stopped */ }
  demo.on = false; $('#demo-box').style.display = 'none';
}
$('#btn-demo').onclick = runDemo;
$('#demo-stop').onclick = () => { demo.on = false; $('#demo-box').style.display = 'none'; };
$('#demo-pause').onclick = () => { demo.paused = !demo.paused; $('#demo-pause').textContent = demo.paused ? '▶ Resume' : '⏸ Pause'; };

/* ================= REVIEW REPORT ================= */
async function buildReport() {
  const D = S.data, M = S.model, st = S.stats, T = S.topo;
  const img = (id, cap) => { const ch = charts[id]; if (!ch || !ch.canvas.width) return ''; return `<figure><img src="${ch.toBase64Image('image/png', 1)}"><figcaption>${cap}</figcaption></figure>`; };
  const tbl = (head, rows) => `<table><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  const bad = S.ledger.length ? await verifyLedger() : -1;
  let h = `<h1>Secure and Efficient Software Defined Networking Framework for IoT Applications</h1>
  <p class="sub">Implementation &amp; Results – Review Report · generated ${new Date().toLocaleString()}</p>
  <p class="edit">Researcher: ____________________ &nbsp; Guide: ____________________ &nbsp; Institute: ____________________ <i>(click any text in this report to edit it before printing)</i></p>`;
  h += `<h2>1. Experimental setup</h2>` + tbl(['Item', 'Value'], [['Platform', 'Ubuntu 22.04 · Mininet 2.3 · Open vSwitch 2.17 (OpenFlow 1.3) · RYU 4.34 · Python 3.10'], ['Topology', T ? `${T.name} – ${T.switches.length} switches, ${T.hosts.length} IoT hosts, ${T.links.length} links` : 'not created in this session'], ['Controller', S.ctrl ? 'RYU running (remote, 127.0.0.1:6653)' : 'stopped'], ['Installed flow entries', T ? Object.values(S.flows).reduce((a, l) => a + l.length, 0) : 0], ['Packets captured', S.packets.length]]);
  if (D) h += `<h2>2. Dataset and preprocessing</h2><p><b>${esc(D.srcName)}</b>: ${D.total.toLocaleString()} records → ${D.X.length.toLocaleString()} after preprocessing; ${D.feats.length} features; classes: ${D.classes.map(esc).join(', ')}.</p><ol>${D.steps.map(x => `<li>${x}</li>`).join('')}</ol>`;
  if (M) {
    if (!M.evals.hybrid.auc) ['rf', 'gb', 'hybrid'].forEach(k => { const cur = $('#res-model').value; $('#res-model').value = k; renderROC(k); $('#res-model').value = cur; });
    const E = M.evals, r = (n, e) => [n, fmt(e.accuracy * 100), fmt(e.macro.precision * 100), fmt(e.macro.recall * 100), fmt(e.macro.f1 * 100), fmt(e.fpr * 100), e.auc ? fmt(e.auc, 4) : '–'];
    h += `<h2>3. Intrusion detection performance (held-out test set)</h2>` + tbl(['Model', 'Accuracy %', 'Precision %', 'Recall %', 'F1 %', 'FPR %', 'Macro AUC'], [r('Random Forest', E.rf), r('XGBoost-style GB', E.gb), r('<b>Hybrid RF + XGBoost</b>', E.hybrid)]);
    h += `<p>Training time ${fmt(S.trainSec, 2)} s; mean inference latency ${fmt(S.inferMs, 3)} ms per flow (browser).</p><h3>Confusion matrix – hybrid</h3>` + tbl(['True \\ Predicted', ...D.classes], E.hybrid.cm.map((row, i) => [`<b>${D.classes[i]}</b>`, ...row]));
    h += tbl(['Class', 'Precision', 'Recall', 'F1', 'FPR', 'Support'], E.hybrid.per.map((p, k) => [D.classes[k], fmt(p.precision, 3), fmt(p.recall, 3), fmt(p.f1, 3), fmt(p.fpr, 3), p.support]));
    h += `<div class="figs">${img('chart-compare', 'Model comparison')}${img('chart-roc', 'ROC curves (one-vs-rest)')}${img('chart-imp', 'Feature importance')}</div>`;
  }
  if (st) h += `<h2>4. Real-time detection and mitigation</h2>` + tbl(['Measure', 'Value'], [['Flows analysed', st.flows], ['Attacks detected', `${st.detected} (critical ${st.sev.Critical}, high ${st.sev.High}, medium ${st.sev.Medium}, low ${st.sev.Low})`], ['Live accuracy', st.flows - st.blockedFlows ? fmt(st.correct / (st.flows - st.blockedFlows) * 100, 2) + '%' : '–'], ['False alarms / missed', `${st.fp} / ${st.fn}`], ['Hosts isolated (trust &lt; 50)', [...S.blocked.keys()].join(', ') || 'none'], ['Flows dropped by DROP rules', st.blockedFlows], ['Mean detection latency', st.inferN ? fmt(st.inferTot / st.inferN, 3) + ' ms/flow' : '–']]) + `<div class="figs">${img('chart-timeline', 'Detected events over time')}${img('chart-types', 'Events by attack type')}</div>`;
  h += `<h3>Security ledger</h3><p>${S.ledger.length} blocks, SHA-256 hash-chained. Integrity check: <b>${bad < 0 ? 'VALID ✔' : 'TAMPERING DETECTED at block #' + bad}</b>.</p>` + tbl(['#', 'Time', 'Event', 'Details', 'Hash'], S.ledger.slice(-10).map(b => [b.i, new Date(b.ts).toLocaleTimeString(), b.type, esc(Object.entries(b.data).map(([k, v]) => k + '=' + v).join(', ')), `<code>${b.hash.slice(0, 16)}…</code>`]));
  h += `<h2>5. Comparative analysis (Table I)</h2>` + document.getElementById('tbl-compare').outerHTML + `<div class="figs">${img('fig7', 'Figure 07 – Comparative analysis of existing and proposed approaches')}</div>`;
  const L = LAB.params, R = LAB.evaluate(L);
  h += `<h2>6. Scenario evaluation</h2><p>${Object.entries(L).map(([k, v]) => `<b>${k}</b>=${v}`).join(' · ')}</p>` + tbl(['Approach', ...LAB.METRICS.map(m => m.label)], LAB.A.map((a, i) => [a, ...LAB.METRICS.map(m => fmt(R[i][m.k], m.d))]));
  h += `<div class="figs">${img('lab-radar', 'Performance profile')}${img('lab-sweep', 'Parameter sweep')}${img('lab-abl', 'Ablation study')}</div>`;
  if (LAB.stats) h += `<h3>Statistical validation</h3>` + document.getElementById('lab-stats-out').innerHTML;
  const B = window.BE;
  if (B && B.trainRep) {
    const r = B.trainRep, P = v => fmt(v * 100, 2), row = (n, k) => [n, P(r.results[k].accuracy), P(r.results[k].macro_f1), fmt(r.results[k].mcc, 4), fmt(r.results[k].kappa, 4), fmt(r.results[k].macro_auc, 4), `${P(r.cv[k].accuracy_mean)} ± ${P(r.cv[k].accuracy_sd)}`];
    h += `<h2>7. Python backend – IDS Engine (scikit-learn + ${esc(r.params.boosting_library)})</h2><p>Dataset ${esc(r.dataset)}: ${r.n_train} training / ${r.n_test} test records, ${r.features.length} features, ${r.params.cv_folds}-fold stratified cross-validation, scaler fitted on training data only. Trained ${r.trained_at} on Python ${r.versions.python}, scikit-learn ${r.versions.scikit_learn}.</p>` +
      tbl(['Model', 'Accuracy %', 'Macro F1 %', 'MCC', "Cohen's κ", 'Macro AUC', 'CV accuracy % (mean ± SD)'], [row('Random Forest', 'rf'), row('XGBoost', 'xgb'), row('<b>Hybrid (soft voting)</b>', 'hybrid')]) +
      '<h3>Statistical tests</h3>' + document.getElementById('be-tests').outerHTML + `<div class="figs">${img('be-cv-chart', 'Cross-validation accuracy per fold')}${img('be-roc', 'ROC curves – hybrid (server)')}${img('be-imp', 'Permutation importance')}</div>`;
  }
  if (B && B.simRep) {
    const r = B.simRep;
    h += `<h2>8. Packet-level discrete-event simulation (Python backend)</h2><p>${r.seeds} independent seed(s) per approach; scenario: ${Object.entries(r.scenario).map(([k, v]) => `<b>${k}</b>=${v}`).join(' · ')}. IDS accuracy taken from the ${esc(r.ids_accuracy_source)}. Values are mean ± SD over seeds; Welch t-tests compare the proposed framework with each baseline.</p>` +
      document.getElementById('be-sim-table').outerHTML + '<h3>Agreement between the analytical model and the packet-level simulation</h3>' + document.getElementById('be-xval').outerHTML + `<div class="figs">${img('be-sim-chart', 'Measured metric (mean, with mean + SD marker)')}</div>`;
  }
  h += `<h2>${B && (B.trainRep || B.simRep) ? 9 : 7}. Notes on method</h2><ul><li>Sections 3–4 are computed in this session on the dataset named above; the sample dataset is synthetic (WSN-DS schema) and is for demonstration.</li><li>Table I values are the thesis results. Scenario evaluation values come from an analytical model calibrated to Table I at the reference scenario (equations in the module).</li><li>The packet-level testbed (Mininet + RYU + hybrid IDS) is provided in the <code>python/</code> folder of the repository.</li></ul>`;
  const css = `body{font-family:Georgia,'Times New Roman',serif;max-width:900px;margin:30px auto;padding:0 24px;color:#111;line-height:1.5}h1{font-size:22px;text-align:center;margin-bottom:4px}.sub{text-align:center;color:#555;margin-top:0}.edit{font-size:13px;color:#444;border:1px dashed #bbb;padding:8px}h2{font-size:17px;border-bottom:2px solid #333;padding-bottom:3px;margin-top:28px}h3{font-size:14px}table{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0;font-family:Arial,sans-serif}th,td{border:1px solid #999;padding:4px 6px;text-align:left}th{background:#eee}.figs{display:flex;flex-wrap:wrap;gap:10px}figure{flex:1 1 280px;margin:6px 0;text-align:center}figure img{max-width:100%;max-height:300px;border:1px solid #ddd}figcaption{font-size:12px;color:#444}.muted{color:#666;font-size:12px}.badge{font-weight:bold}tr.hl td{background:#f3efff;font-weight:bold}.toolbar{position:fixed;top:10px;right:10px}.toolbar button{padding:8px 14px;font-size:14px;cursor:pointer}@media print{.toolbar,.edit i{display:none}}`;
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Review Report – Secure and Efficient SDN Framework for IoT</title><style>${css}</style></head><body contenteditable="true"><div class="toolbar" contenteditable="false"><button onclick="window.print()">🖨 Print / Save as PDF</button></div>${h}</body></html>`;
  const w = window.open('', '_blank');
  if (w) { w.document.open(); w.document.write(html); w.document.close(); }
  else { const u = URL.createObjectURL(new Blob([html], { type: 'text/html' })); const a = document.createElement('a'); a.href = u; a.download = 'Review_Report_SDN_IoT.html'; a.click(); }
  return html;
}
$('#btn-report').onclick = () => buildReport();

/* ================= INIT ================= */
window.APP = { S, charts, chart, buildReport, runDemo, colorOf, esc, fmt, go };
/* ---- Research overview wiring ---- */
document.addEventListener('click', e => { const g = e.target.closest('[data-go]'); if (g) { go(g.dataset.go); window.scrollTo({ top: 0, behavior: 'smooth' }); } });
$('#home-demo').onclick = runDemo; $('#home-report').onclick = () => buildReport();
(() => {
  const K = [['Attack detection accuracy', '96%', '+8 pts', 'vs 88% (security-focused)'], ['End-to-end latency', '65 ms', '−31.6%', 'vs 95 ms (efficiency-focused)'], ['Throughput', '72 Mbps', '+30.9%', 'vs 55 Mbps (efficiency-focused)'], ['Energy consumption', '135 J', '−25.0%', 'vs 180 J (efficiency-focused)'], ['Controller overhead', '22%', '−37.1%', 'vs 35% (efficiency-focused)']];
  $('#home-kpis').innerHTML = K.map(k => `<div class="card"><div class="k">${k[0]}</div><div class="v">${k[1]}</div><div class="s"><b>${k[2]}</b> ${k[3]}</div></div>`).join('');
})();
renderAnalysis(); renderSwitches(); pills(); ledgerAdd('GENESIS', { framework: 'Secure and Efficient SDN Framework for IoT Applications' });
setInterval(() => { if ($('#tab-flows').classList.contains('active')) renderFlows(); if ($('#tab-dash').classList.contains('active') && S.stats) { /* refreshed by tick */ } }, 2000);
})();
