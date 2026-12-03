/* NetPilot Ops Center — frontend (vanilla JS, hash routing).
   All data comes from /api/* ; nothing on any page is hardcoded. */
'use strict';

const API = ''; // same origin — backend serves these static files
const TOKEN_KEY = 'netpilot_token';
const DEMO_EMAIL = 'demo@netpilot-ops.app';
const DEMO_PASS = 'demo1234';
const ROUTES = {
  dashboard: 'Dashboard', topology: 'Topology', probing: 'Probing', routing: 'Routing',
  flows: 'Flows', pcap: 'PCAP Analysis', configs: 'Configs', alerts: 'Alerts',
  changes: 'Changes', netpilot: 'NetPilot',
};
let charts = {};          // chart instances by key, destroyed on re-render
let ws = null, wsTimer = null;
let selectedTargetId = null, selectedNodeId = null, selectedLinkId = null;
let routingTab = 'ospf', routingCache = {};
let topoData = null;

/* ---------------- helpers ---------------- */
const $ = (s, el) => (el || document).querySelector(s);
const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtTime = (ts) => { try { return new Date(ts).toLocaleString(); } catch (e) { return String(ts); } };
const fmtNum = (n) => (n == null || isNaN(n) ? '—' : Number(n).toLocaleString());
const fmtBytes = (n) => { if (n == null) return '—'; const u = ['B','KB','MB','GB','TB']; let i = 0, v = +n; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return v.toFixed(v >= 100 ? 0 : 1) + ' ' + u[i]; };
const pct = (n) => (n == null || isNaN(n) ? '—' : Number(n).toFixed(1) + '%');

function getToken() { return localStorage.getItem(TOKEN_KEY); }
function setToken(t) { if (t) localStorage.setItem(TOKEN_KEY, t); else localStorage.removeItem(TOKEN_KEY); }

function toast(title, body, kind) {
  const box = $('#toasts'); if (!box) return;
  const d = document.createElement('div');
  d.className = 'toast' + (kind === 'alert' ? ' alert' : '');
  d.innerHTML = '<div class="toast-title">' + esc(title) + '</div><div>' + esc(body || '') + '</div>';
  box.appendChild(d);
  setTimeout(() => d.remove(), 6000);
}
function loadingHtml(msg) { return '<div class="loading">' + esc(msg || 'Loading…') + '</div>'; }
function errorHtml(msg, retry) {
  return '<div class="error-box" role="alert"><strong>Couldn’t load this page.</strong><br>' + esc(msg || 'Request failed.') +
    (retry ? '<br><button class="btn btn-sm" data-retry>Try again</button>' : '') + '</div>';
}
function destroyChart(key) { if (charts[key]) { try { charts[key].destroy(); } catch (e) {} delete charts[key]; } }
function destroyAllCharts() { Object.keys(charts).forEach(destroyChart); }
function baseChartOptions(extra) {
  return Object.assign({ responsive: true, maintainAspectRatio: false,
    plugins: { legend: { labels: { color: '#8b98a9', font: { family: 'monospace' } } } },
    scales: { x: { ticks: { color: '#8b98a9', maxTicksLimit: 8 }, grid: { color: '#1f2632' } },
              y: { ticks: { color: '#8b98a9' }, grid: { color: '#1f2632' } } } }, extra || {});
}

/* ---------------- API ---------------- */
async function api(path, opts) {
  opts = opts || {};
  const headers = Object.assign({}, opts.headers || {});
  const token = getToken();
  if (token) headers['Authorization'] = 'Bearer ' + token;
  let body = opts.body;
  if (body && typeof body === 'object' && !(body instanceof FormData)) {
    headers['Content-Type'] = 'application/json'; body = JSON.stringify(body);
  }
  const res = await fetch(API + path, Object.assign({}, opts, { headers, body }));
  if (res.status === 401) { logout(true); throw new Error('Session expired — please sign in again.'); }
  let data = null;
  const text = await res.text();
  try { data = text ? JSON.parse(text) : null; } catch (e) { data = { raw: text }; }
  if (!res.ok) {
    const msg = (data && (data.detail || data.message || data.error)) || ('HTTP ' + res.status);
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  return data;
}
async function apiNoAuth(path) {
  const res = await fetch(API + path);
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return data;
}

/* ---------------- auth / shell ---------------- */
function showLogin() {
  $('#login-screen').hidden = false; $('#app-shell').hidden = true;
  disconnectWs();
}
function showApp() {
  $('#login-screen').hidden = true; $('#app-shell').hidden = false;
  connectWs();
}
async function checkHealth() {
  const pill = $('#health-pill'); if (!pill) return;
  try {
    const h = await apiNoAuth('/api/health');
    pill.innerHTML = '<span class="dot dot-green"></span> ' + esc(h.status || 'ok');
    $('#conn-dot').className = 'dot dot-green'; $('#conn-label').textContent = 'API ok';
  } catch (e) {
    pill.innerHTML = '<span class="dot dot-red"></span> API unreachable';
    $('#conn-dot').className = 'dot dot-red'; $('#conn-label').textContent = 'API down';
  }
}
function logout(expired) {
  setToken(''); disconnectWs(); destroyAllCharts();
  if (expired) toast('Signed out', 'Your session expired. Please sign in again.');
  showLogin(); location.hash = '#/dashboard';
}
async function doLogin(email, password) {
  const err = $('#login-error'); err.hidden = true; err.textContent = '';
  $('#login-submit').disabled = true;
  try {
    const form = new URLSearchParams(); form.set('username', email); form.set('password', password);
    const res = await fetch(API + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || data.message || ('Login failed (HTTP ' + res.status + ')'));
    if (!data.access_token) throw new Error('Login succeeded but no token was returned.');
    setToken(data.access_token);
    try { const me = await api('/api/auth/me'); $('#user-email').textContent = me.email || email; }
    catch (e) { $('#user-email').textContent = email; }
    showApp(); checkHealth(); route();
  } catch (e) {
    err.textContent = e.message; err.hidden = false;
  } finally { $('#login-submit').disabled = false; }
}

/* ---------------- websocket ---------------- */
function connectWs() {
  const token = getToken(); if (!token) return;
  disconnectWs();
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  try { ws = new WebSocket(proto + '//' + location.host + '/ws/live?token=' + encodeURIComponent(token)); }
  catch (e) { setWsState(false); return; }
  ws.onopen = () => setWsState(true);
  ws.onclose = () => { setWsState(false); clearTimeout(wsTimer); wsTimer = setTimeout(() => { if (getToken()) connectWs(); }, 5000); };
  ws.onerror = () => setWsState(false);
  ws.onmessage = (ev) => {
    let msg = null; try { msg = JSON.parse(ev.data); } catch (e) { return; }
    if (!msg || !msg.type) return;
    if (msg.type === 'sample') {
      toast('Live sample', (msg.target || msg.name || 'target') + ': ' + (msg.rtt_ms != null ? msg.rtt_ms + ' ms' : 'probe update'));
      if (currentRoute() === 'dashboard') renderDashboard(true);
    } else if (msg.type === 'alert') {
      toast('New alert', msg.message || msg.rule || 'An alert fired', 'alert');
      refreshAlertBadge();
      if (currentRoute() === 'dashboard') renderDashboard(true);
      if (currentRoute() === 'alerts') renderAlerts();
    }
  };
}
function disconnectWs() { clearTimeout(wsTimer); if (ws) { try { ws.close(); } catch (e) {} ws = null; } setWsState(false); }
function setWsState(on) {
  const dot = $('#ws-dot'), label = $('#ws-label');
  if (dot) dot.className = 'dot ' + (on ? 'dot-green' : 'dot-red');
  if (label) label.textContent = 'Live feed: ' + (on ? 'connected' : 'off');
}
async function refreshAlertBadge() {
  try {
    const d = await api('/api/alerts?status=active');
    const n = (d.alerts || []).length, b = $('#nav-alert-badge');
    if (b) { b.hidden = n === 0; b.textContent = n; }
  } catch (e) { /* badge is best-effort */ }
}

/* ---------------- routing ---------------- */
function currentRoute() {
  const h = (location.hash || '#/dashboard').replace(/^#\//, '').split('?')[0];
  return ROUTES[h] ? h : 'dashboard';
}
function route() {
  if (!getToken()) { showLogin(); return; }
  destroyAllCharts();
  const r = currentRoute();
  $('#page-title').textContent = ROUTES[r];
  $$('#main-nav a').forEach(a => a.classList.toggle('active', a.dataset.route === r));
  const v = $('#view');
  if (r === 'dashboard') renderDashboard();
  else if (r === 'topology') renderTopology();
  else if (r === 'probing') renderProbing();
  else if (r === 'routing') renderRouting();
  else if (r === 'flows') renderFlows();
  else if (r === 'pcap') renderPcap();
  else if (r === 'configs') renderConfigs();
  else if (r === 'alerts') renderAlerts();
  else if (r === 'changes') renderChanges();
  else if (r === 'netpilot') renderNetpilot();
  refreshAlertBadge();
}
window.addEventListener('hashchange', () => { if (getToken()) route(); });

/* ================= DASHBOARD ================= */
async function renderDashboard(soft) {
  const v = $('#view');
  if (!soft) v.innerHTML = loadingHtml('Loading dashboard…');
  try {
    const [targets, alerts, topo, bgp, uptime] = await Promise.all([
      api('/api/probes/targets').catch(() => ({ targets: [] })),
      api('/api/alerts?status=active').catch(() => ({ alerts: [] })),
      api('/api/topology').catch(() => ({ nodes: [], links: [] })),
      api('/api/routing/bgp').catch(() => ({ routers: [] })),
      api('/api/probes/uptime').catch(() => ({ targets: [] })),
    ]);
    const tList = targets.targets || [], aList = alerts.alerts || [];
    const links = topo.links || [];
    const linksUp = links.filter(l => l.up !== false).length;
    let bgpEst = 0, bgpTotal = 0;
    (bgp.routers || []).forEach(r => (r.sessions || []).forEach(s => { bgpTotal++; if (String(s.state).toLowerCase() === 'established') bgpEst++; }));
    const upMap = {}; (uptime.targets || []).forEach(t => { upMap[t.id] = t; });
    const targetsUp = tList.filter(t => { const u = upMap[t.id]; return !u || u.uptime_pct == null || u.uptime_pct > 0; }).length;
    // first target's samples feed the chart
    let firstTarget = tList.find(t => t.enabled !== false) || tList[0] || null;
    let samples = [];
    if (firstTarget) { try { const s = await api('/api/probes/samples/' + firstTarget.id + '?hours=24'); samples = s.samples || []; } catch (e) { samples = []; } }
    v.innerHTML =
      '<div class="page-head"><div><h2>Network at a glance</h2><p class="muted">Live KPIs from the API — topology &amp; routing are the simulated digital twin.</p></div><span class="badge badge-sim">Digital twin — simulated lab</span></div>' +
      '<div class="grid grid-kpi">' +
      kpi('Targets up', targetsUp + ' / ' + tList.length, tList.length ? 'of ' + tList.length + ' probe targets' : 'no probe targets yet', targetsUp === tList.length ? 'green' : 'amber') +
      kpi('Active alerts', String(aList.length), aList.filter(a => String(a.severity).toLowerCase() === 'critical').length + ' critical', aList.length ? 'red' : 'green') +
      kpi('Links up', linksUp + ' / ' + links.length, (topo.simulated ? 'simulated topology' : 'topology'), linksUp === links.length ? 'green' : 'red') +
      kpi('BGP established', bgpEst + ' / ' + bgpTotal, 'sessions across routers', bgpEst === bgpTotal && bgpTotal ? 'green' : 'amber') +
      '</div>' +
      '<div class="grid grid-2">' +
      '<div class="card"><h2>Latency — ' + esc(firstTarget ? firstTarget.name : 'no target') + ' (24h)</h2>' +
        (firstTarget ? '<div class="chart-box"><canvas id="dash-chart"></canvas></div>' +
          (samples.length ? '' : '<p class="empty">No samples in the last 24h for this target yet.</p>')
          : '<p class="empty">Add a probe target on the Probing page to see latency here.</p>') +
      '</div>' +
      '<div class="card"><h2>Recent alerts</h2>' +
        (aList.length ? aList.slice(0, 6).map(alertRowHtml).join('') + '<p><a href="#/alerts">View all alerts →</a></p>'
          : '<p class="empty">No active alerts.</p>') +
      '</div></div>' +
      '<div class="card"><h2>Probe targets — uptime</h2>' +
        (tList.length ? '<div class="table-wrap"><table><thead><tr><th>Target</th><th>Host</th><th>Kind</th><th>Uptime</th><th>Samples</th></tr></thead><tbody>' +
          tList.map(t => { const u = upMap[t.id] || {}; return '<tr><td>' + esc(t.name) + '</td><td class="mono">' + esc(t.host) + '</td><td>' + esc(t.kind || '') + '</td><td>' + (u.uptime_pct != null ? pct(u.uptime_pct) : '—') + '</td><td>' + fmtNum(u.samples) + '</td></tr>'; }).join('') +
          '</tbody></table></div>' : '<p class="empty">No probe targets yet.</p>') +
      '</div>';
    if (firstTarget && samples.length) {
      const ctx = $('#dash-chart');
      charts.dash = new Chart(ctx, { type: 'line', data: { labels: samples.map(s => fmtTime(s.ts)), datasets: [{ label: 'RTT (ms)', data: samples.map(s => s.rtt_ms), borderColor: '#22d3ee', backgroundColor: 'rgba(34,211,238,.12)', fill: true, tension: .25, pointRadius: 0 }] }, options: baseChartOptions({ plugins: { legend: { display: false } } }) });
    }
  } catch (e) {
    v.innerHTML = errorHtml(e.message, true);
    bindRetry(() => renderDashboard());
  }
}
function kpi(label, value, sub, cls) {
  return '<div class="kpi"><div class="kpi-label">' + esc(label) + '</div><div class="kpi-value ' + (cls || '') + '">' + esc(value) + '</div><div class="kpi-sub">' + esc(sub || '') + '</div></div>';
}
function alertRowHtml(a) {
  const sev = String(a.severity || 'info').toLowerCase();
  return '<div class="alert-card sev-' + esc(sev) + '"><div class="alert-top"><span class="pill ' + sevPill(sev) + '">' + esc(a.severity) + '</span><strong>' + esc(a.rule || 'Alert') + '</strong><span class="alert-meta">' + esc(a.source || '') + ' · ' + esc(fmtTime(a.created_at)) + '</span></div><p class="msg">' + esc(a.message || '') + '</p></div>';
}
function sevPill(sev) { return sev === 'critical' ? 'pill-red' : sev === 'high' ? 'pill-amber' : sev === 'warning' ? 'pill-amber' : 'pill-cyan'; }
function bindRetry(fn) { const b = $('[data-retry]'); if (b) b.addEventListener('click', fn); }

/* ================= TOPOLOGY ================= */
async function renderTopology() {
  const v = $('#view');
  v.innerHTML = loadingHtml('Loading topology…');
  try {
    const data = await api('/api/topology');
    topoData = data;
    const nodes = data.nodes || [], links = data.links || [];
    const byId = {}; nodes.forEach(n => { byId[n.id] = n; });
    const linksUp = links.filter(l => l.up !== false).length;
    let svg = '<svg class="topo-svg" viewBox="0 0 1000 620" role="img" aria-label="Network topology">';
    links.forEach(l => {
      const a = byId[l.a], b = byId[l.b]; if (!a || !b) return;
      const cls = 'topo-link' + (l.up === false ? ' down' : '') + (String(l.kind).toLowerCase().includes('ebgp') || String(l.kind).toLowerCase().includes('bgp') ? ' ebgp' : '');
      svg += '<line class="' + cls + '" x1="' + a.x + '" y1="' + a.y + '" x2="' + b.x + '" y2="' + b.y + '" data-link="' + esc(l.id) + '"><title>' + esc(l.id + ' · ' + l.network + ' · cost ' + l.cost + ' · ' + (l.up === false ? 'DOWN' : 'up')) + '</title></line>';
    });
    nodes.forEach(n => { svg += nodeSvg(n); });
    svg += '</svg>';
    v.innerHTML =
      '<div class="page-head"><div><h2>Topology</h2><p class="muted">' + nodes.length + ' nodes · ' + linksUp + '/' + links.length + ' links up' + (data.simulated ? ' · simulated digital twin' : '') + '</p></div><span class="badge badge-sim">Digital twin — simulated lab</span></div>' +
      '<div class="legend"><span><i></i> link up</span><span><i class="down"></i> link down</span><span><i class="ebgp"></i> eBGP link</span><span>Click a node or link for details.</span></div>' +
      '<div class="topo-wrap"><div class="topo-svg-wrap">' + svg + '</div>' +
      '<div class="detail-panel" id="topo-detail"><h2>Details</h2><p class="muted">Click a node to see its interfaces, AS and OSPF areas — or a link to toggle it up/down.</p></div></div>' +
      '<p class="foot-note">Digital twin — simulated lab. Toggling a link changes the simulated topology and re-runs the routing engine.</p>';
    $$('.topo-node', v).forEach(el => el.addEventListener('click', () => showNodeDetail(el.dataset.node)));
    $$('.topo-link', v).forEach(el => el.addEventListener('click', () => showLinkDetail(el.dataset.link)));
    if (selectedNodeId) showNodeDetail(selectedNodeId);
    if (selectedLinkId) showLinkDetail(selectedLinkId);
  } catch (e) {
    v.innerHTML = errorHtml(e.message, true); bindRetry(renderTopology);
  }
}
function nodeSvg(n) {
  const x = n.x, y = n.y, label = esc(n.name || n.id), sub = esc((n.type || '') + (n.as ? ' · AS' + n.as : ''));
  const g = '<g class="topo-node" data-node="' + esc(n.id) + '"><title>' + label + ' (' + esc(n.type || '') + ')</title>';
  if (n.type === 'router') return g + '<rect x="' + (x - 42) + '" y="' + (y - 20) + '" width="84" height="40" rx="8" fill="#123524" /><circle cx="' + x + '" cy="' + y + '" r="7" fill="#22c55e" /><text class="topo-label" x="' + x + '" y="' + (y + 34) + '">' + label + '</text><text class="topo-sub" x="' + x + '" y="' + (y + 48) + '">' + sub + '</text></g>';
  if (n.type === 'switch') return g + '<rect x="' + (x - 38) + '" y="' + (y - 14) + '" width="76" height="28" rx="4" fill="#0e2a3a" /><text class="topo-label" x="' + x + '" y="' + (y + 4) + '">⇄ ' + label + '</text><text class="topo-sub" x="' + x + '" y="' + (y + 30) + '">' + sub + '</text></g>';
  if (n.type === 'firewall') return g + '<rect x="' + (x - 34) + '" y="' + (y - 20) + '" width="68" height="40" rx="4" fill="#3a1414" /><text class="topo-label" x="' + x + '" y="' + (y + 4) + '">▣ ' + label + '</text><text class="topo-sub" x="' + x + '" y="' + (y + 34) + '">' + sub + '</text></g>';
  return g + '<circle cx="' + x + '" cy="' + y + '" r="16" fill="#1e293b" /><text class="topo-label" x="' + x + '" y="' + (y + 4) + '">●</text><text class="topo-label" x="' + x + '" y="' + (y + 32) + '">' + label + '</text><text class="topo-sub" x="' + x + '" y="' + (y + 46) + '">' + sub + '</text></g>';
}
function showNodeDetail(id) {
  selectedNodeId = id; selectedLinkId = null;
  const n = (topoData.nodes || []).find(x => x.id === id); if (!n) return;
  const p = $('#topo-detail'); if (!p) return;
  const ifaces = (n.interfaces || []).map(i => esc(i.name) + (i.ip ? ' — ' + esc(i.ip) : '')).join('<br>') || '—';
  p.innerHTML = '<h2>' + esc(n.name || n.id) + '</h2><span class="badge badge-cyan">' + esc(n.type || '') + '</span> ' +
    '<dl><dt>ID</dt><dd>' + esc(n.id) + '</dd><dt>Vendor</dt><dd>' + esc(n.vendor || '—') + '</dd><dt>Model</dt><dd>' + esc(n.model || '—') + '</dd>' +
    '<dt>AS</dt><dd>' + (n.as != null ? 'AS' + esc(n.as) : '—') + '</dd><dt>OSPF areas</dt><dd>' + esc((n.ospf_areas || []).join(', ') || '—') + '</dd>' +
    '<dt>Router ID</dt><dd>' + esc(n.router_id || '—') + '</dd><dt>Loopback</dt><dd>' + esc(n.loopback || '—') + '</dd><dt>Mgmt IP</dt><dd>' + esc(n.mgmt_ip || '—') + '</dd>' +
    '<dt>Interfaces</dt><dd>' + ifaces + '</dd></dl>';
}
function showLinkDetail(id) {
  selectedLinkId = id; selectedNodeId = null;
  const l = (topoData.links || []).find(x => x.id === id); if (!l) return;
  const p = $('#topo-detail'); if (!p) return;
  const up = l.up !== false;
  p.innerHTML = '<h2>Link ' + esc(l.id) + '</h2><span class="badge ' + (up ? 'badge-green' : 'badge-red') + '">' + (up ? 'UP' : 'DOWN') + '</span> ' +
    '<dl><dt>Endpoints</dt><dd>' + esc(l.a) + ' ↔ ' + esc(l.b) + '</dd><dt>Network</dt><dd>' + esc(l.network || '—') + '</dd>' +
    '<dt>Cost</dt><dd>' + esc(l.cost) + '</dd><dt>Kind</dt><dd>' + esc(l.kind || '—') + '</dd></dl>' +
    '<button class="btn ' + (up ? 'btn-danger' : 'btn-primary') + '" id="link-toggle">Bring link ' + (up ? 'down' : 'up') + '</button>' +
    '<p class="small muted">Toggling re-runs OSPF/BGP on the simulated twin.</p>';
  $('#link-toggle').addEventListener('click', async (ev) => {
    ev.target.disabled = true;
    try { await api('/api/topology/links/' + encodeURIComponent(id) + '/toggle', { method: 'POST', body: { up: !up } }); toast('Link updated', id + ' is now ' + (!up ? 'up' : 'down') + '.'); renderTopology(); }
    catch (e) { toast('Toggle failed', e.message, 'alert'); ev.target.disabled = false; }
  });
}

/* ================= PROBING ================= */
async function renderProbing() {
  const v = $('#view');
  v.innerHTML = loadingHtml('Loading probe targets…');
  try {
    const [t, uptime] = await Promise.all([api('/api/probes/targets'), api('/api/probes/uptime').catch(() => ({ targets: [] }))]);
    const targets = t.targets || [];
    const upMap = {}; (uptime.targets || []).forEach(x => { upMap[x.id] = x; });
    let lastRtt = {};
    // last RTT per target is not in the uptime payload; fetch samples lazily only for the selected target (chart below)
    v.innerHTML =
      '<div class="page-head"><div><h2>Probing</h2><p class="muted">Live ping / TCP / DNS / HTTP probes against real hosts. Select a target to see its 24h latency.</p></div></div>' +
      '<div class="card"><h2>Targets</h2>' +
      (targets.length ? '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Host</th><th>Kind</th><th>Uptime</th><th></th></tr></thead><tbody>' +
        targets.map(x => { const u = upMap[x.id] || {}; return '<tr><td><a href="javascript:void(0)" data-select-target="' + x.id + '">' + esc(x.name) + '</a>' + (selectedTargetId === x.id ? ' <span class="pill pill-cyan">selected</span>' : '') + '</td><td class="mono">' + esc(x.host) + (x.port ? ':' + esc(x.port) : '') + '</td><td>' + esc(x.kind || '') + '</td><td>' + (u.uptime_pct != null ? pct(u.uptime_pct) : '—') + '</td><td><button class="btn btn-sm" data-run="' + x.id + '">Run now</button> <button class="btn btn-sm btn-danger" data-del="' + x.id + '">Delete</button></td></tr>'; }).join('') +
        '</tbody></table></div>' : '<p class="empty">No probe targets yet — add one below.</p>') +
      '<div id="probe-result" class="small" style="margin-top:.6rem"></div></div>' +
      '<div class="card" id="probe-chart-card"><h2>Latency — 24h</h2><div id="probe-chart-wrap">' + (selectedTargetId ? loadingHtml('Loading samples…') : '<p class="empty">Select a target above to chart its latency.</p>') + '</div></div>' +
      '<div class="card"><h2>Add target</h2><form id="add-target-form"><div class="form-row">' +
      '<div><label for="pt-name">Name</label><input id="pt-name" required placeholder="e.g. google-dns"></div>' +
      '<div><label for="pt-host">Host</label><input id="pt-host" required placeholder="8.8.8.8 or example.com"></div>' +
      '<div><label for="pt-kind">Kind</label><select id="pt-kind"><option value="ping">ping</option><option value="tcp">tcp</option><option value="dns">dns</option><option value="http">http</option></select></div>' +
      '<div><label for="pt-port">Port (TCP/HTTP)</label><input id="pt-port" type="number" min="1" max="65535" placeholder="80 / 443"></div>' +
      '</div><button class="btn btn-primary" type="submit" style="margin-top:.8rem">Add target</button><span id="add-target-msg" class="small muted" style="margin-left:.6rem"></span></form></div>';
    $$('[data-select-target]', v).forEach(a => a.addEventListener('click', () => { selectedTargetId = +a.dataset.selectTarget; renderProbing(); }));
    $$('[data-run]', v).forEach(b => b.addEventListener('click', async () => {
      b.disabled = true; const out = $('#probe-result');
      try { const r = await api('/api/probes/run', { method: 'POST', body: { target_id: +b.dataset.run } }); out.innerHTML = 'Result: ' + (r.ok ? '<span class="pill pill-green">OK</span>' : '<span class="pill pill-red">FAIL</span>') + ' RTT ' + esc(r.rtt_ms != null ? r.rtt_ms + ' ms' : '—') + ' · loss ' + esc(r.loss_pct != null ? r.loss_pct + '%' : '—') + (r.detail ? ' · ' + esc(r.detail) : ''); }
      catch (e) { out.innerHTML = '<span style="color:#fca5a5">Probe failed: ' + esc(e.message) + '</span>'; }
      b.disabled = false;
    }));
    $$('[data-del]', v).forEach(b => b.addEventListener('click', async () => {
      if (!confirm('Delete this probe target?')) return;
      try { await api('/api/probes/targets/' + b.dataset.del, { method: 'DELETE' }); if (selectedTargetId === +b.dataset.del) selectedTargetId = null; renderProbing(); }
      catch (e) { toast('Delete failed', e.message, 'alert'); }
    }));
    $('#add-target-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const body = { name: $('#pt-name').value.trim(), host: $('#pt-host').value.trim(), kind: $('#pt-kind').value, port: $('#pt-port').value ? +$('#pt-port').value : undefined };
      if (body.port == null) delete body.port;
      const msg = $('#add-target-msg'); msg.textContent = 'Adding…';
      try { const created = await api('/api/probes/targets', { method: 'POST', body }); msg.textContent = 'Added.'; selectedTargetId = created.id || created.target?.id || selectedTargetId; renderProbing(); }
      catch (e) { msg.textContent = 'Failed: ' + e.message; }
    });
    if (selectedTargetId) loadProbeChart(selectedTargetId);
  } catch (e) {
    v.innerHTML = errorHtml(e.message, true); bindRetry(renderProbing);
  }
}
async function loadProbeChart(id) {
  const wrap = $('#probe-chart-wrap'); if (!wrap) return;
  try {
    const s = await api('/api/probes/samples/' + id + '?hours=24');
    const samples = s.samples || [];
    if (!samples.length) { wrap.innerHTML = '<p class="empty">No samples in the last 24h for this target yet. Use “Run now” to take a sample.</p>'; return; }
    wrap.innerHTML = '<div class="chart-box"><canvas id="probe-chart"></canvas></div><p class="small muted">' + samples.length + ' samples · last: ' + esc(fmtTime(samples[samples.length - 1].ts)) + '</p>';
    charts.probe = new Chart($('#probe-chart'), { type: 'line', data: { labels: samples.map(x => fmtTime(x.ts)), datasets: [
      { label: 'RTT (ms)', data: samples.map(x => x.rtt_ms), borderColor: '#22d3ee', backgroundColor: 'rgba(34,211,238,.12)', fill: true, tension: .25, pointRadius: 0, yAxisID: 'y' },
      { label: 'Loss (%)', data: samples.map(x => x.loss_pct), borderColor: '#f59e0b', tension: .25, pointRadius: 0, yAxisID: 'y1' }] },
      options: baseChartOptions({ scales: { y: { type: 'linear', position: 'left', title: { display: true, text: 'RTT ms', color: '#8b98a9' } }, y1: { type: 'linear', position: 'right', min: 0, max: 100, title: { display: true, text: 'Loss %', color: '#8b98a9' }, grid: { drawOnChartArea: false } } } }) });
  } catch (e) { wrap.innerHTML = errorHtml(e.message, true); bindRetry(() => loadProbeChart(id)); }
}

/* ================= ROUTING ================= */
async function renderRouting() {
  const v = $('#view');
  v.innerHTML =
    '<div class="page-head"><div><h2>Routing</h2><p class="muted">OSPF LSDB, BGP sessions &amp; best-path selection, RIB, lookup, traceroute and router CLI — all computed by the routing engine on the simulated twin.</p></div><span class="badge badge-sim">Digital twin — simulated lab</span></div>' +
    '<div class="tabs" role="tablist">' +
    ['ospf|OSPF', 'bgp|BGP', 'rib|RIB', 'lookup|Lookup', 'trace|Trace', 'cli|CLI'].map(x => { const [k, l] = x.split('|'); return '<button class="tab-btn' + (routingTab === k ? ' active' : '') + '" data-tab="' + k + '">' + l + '</button>'; }).join('') + '</div>' +
    '<div id="routing-body">' + loadingHtml('Loading routing data…') + '</div>';
  $$('[data-tab]', v).forEach(b => b.addEventListener('click', () => { routingTab = b.dataset.tab; renderRouting(); }));
  const body = $('#routing-body');
  try {
    if (routingTab === 'ospf') {
      const d = await api('/api/routing/ospf');
      const areas = d.areas || {};
      body.innerHTML =
        '<div class="card"><h2>OSPF summary</h2><pre>' + esc(JSON.stringify(d.summary || {}, null, 2)) + '</pre></div>' +
        Object.keys(areas).map(a => '<div class="card"><h2>Area ' + esc(a) + '</h2>' +
          (Array.isArray(areas[a]) ? areas[a].length ? '<div class="table-wrap"><table><thead><tr><th>Router</th><th>Link</th><th>Network</th><th>Cost</th></tr></thead><tbody>' +
            areas[a].map(r => '<tr><td class="mono">' + esc(r.router || r.router_id || '') + '</td><td>' + esc(r.link || r.id || '') + '</td><td class="mono">' + esc(r.network || r.prefix || '') + '</td><td>' + esc(r.cost != null ? r.cost : '') + '</td></tr>').join('') + '</tbody></table></div>'
            : '<p class="empty">No LSAs in this area.</p>'
          : '<pre>' + esc(JSON.stringify(areas[a], null, 2)) + '</pre>') + '</div>').join('') +
        ((d.routers || []).length ? '<div class="card"><h2>OSPF neighbours</h2><div class="table-wrap"><table><thead><tr><th>Router</th><th>Neighbour</th><th>State</th><th>Area</th></tr></thead><tbody>' +
          d.routers.flatMap(r => (r.neighbors || r.neighbours || []).map(n => '<tr><td class="mono">' + esc(r.router || r.id || '') + '</td><td class="mono">' + esc(n.neighbor || n.router || n.id || '') + '</td><td>' + esc(n.state || '') + '</td><td>' + esc(n.area != null ? n.area : '') + '</td></tr>')).join('') + '</tbody></table></div></div>' : '') +
        ((d.links || []).length ? '<div class="card"><h2>OSPF links</h2><div class="table-wrap"><table><thead><tr><th>Link</th><th>Endpoints</th><th>Cost</th><th>Up</th></tr></thead><tbody>' +
          d.links.map(l => '<tr><td>' + esc(l.id || '') + '</td><td class="mono">' + esc(l.a || '') + ' ↔ ' + esc(l.b || '') + '</td><td>' + esc(l.cost) + '</td><td>' + (l.up === false ? '<span class="pill pill-red">down</span>' : '<span class="pill pill-green">up</span>') + '</td></tr>').join('') + '</tbody></table></div></div>' : '');
    } else if (routingTab === 'bgp') {
      const d = await api('/api/routing/bgp');
      body.innerHTML = (d.routers || []).length ? (d.routers || []).map(r =>
        '<div class="card"><h2>' + esc(r.router) + '</h2><h3>Sessions</h3>' +
        ((r.sessions || []).length ? '<div class="table-wrap"><table><thead><tr><th>Neighbour</th><th>Kind</th><th>AS</th><th>State</th></tr></thead><tbody>' +
          r.sessions.map(s => '<tr><td class="mono">' + esc(s.neighbor) + '</td><td>' + esc(s.kind || '') + '</td><td>' + esc(s.as) + '</td><td>' + (String(s.state).toLowerCase() === 'established' ? '<span class="pill pill-green">Established</span>' : '<span class="pill pill-amber">' + esc(s.state) + '</span>') + '</td></tr>').join('') + '</tbody></table></div>' : '<p class="empty">No BGP sessions.</p>') +
        '<h3 style="margin-top:1rem">Routes</h3>' +
        ((r.routes || []).length ? '<div class="table-wrap"><table><thead><tr><th>Prefix</th><th>Next hop</th><th>AS path</th><th>LocalPref</th><th>Weight</th><th>Origin</th><th>MED</th><th>Best</th></tr></thead><tbody>' +
          r.routes.map(rt => '<tr' + (rt.best ? ' class="best"' : '') + '><td class="mono">' + esc(rt.prefix) + '</td><td class="mono">' + esc(rt.next_hop) + '</td><td class="mono">' + esc(Array.isArray(rt.as_path) ? rt.as_path.join(' ') : rt.as_path || '') + '</td><td>' + esc(rt.local_pref) + '</td><td>' + esc(rt.weight) + '</td><td>' + esc(rt.origin || '') + '</td><td>' + esc(rt.med) + '</td><td>' + (rt.best ? '<span class="pill pill-green">best</span>' : (rt.ebgp ? '<span class="pill pill-cyan">eBGP</span>' : '')) + '</td></tr>').join('') + '</tbody></table></div>' : '<p class="empty">No BGP routes.</p>') +
        '</div>').join('') : '<p class="empty">No BGP routers returned.</p>';
    } else if (routingTab === 'rib') {
      const topo = await api('/api/topology');
      const routers = (topo.nodes || []).filter(n => n.type === 'router');
      const sel = routingCache.ribRouter || (routers[0] && routers[0].id) || '';
      body.innerHTML = '<div class="card"><label for="rib-router">Router</label><select id="rib-router">' +
        routers.map(r => '<option value="' + esc(r.id) + '"' + (r.id === sel ? ' selected' : '') + '>' + esc(r.name + ' (' + r.id + ')') + '</option>').join('') +
        '</select><div id="rib-out" style="margin-top:1rem">' + loadingHtml('Loading RIB…') + '</div></div>';
      $('#rib-router').addEventListener('change', (e) => { routingCache.ribRouter = e.target.value; loadRib(e.target.value); });
      loadRib(sel);
    } else if (routingTab === 'lookup') {
      const topo = await api('/api/topology');
      const routers = (topo.nodes || []).filter(n => n.type === 'router');
      body.innerHTML = '<div class="card"><h2>Route lookup</h2><form id="lookup-form"><div class="form-row">' +
        '<div><label for="lk-router">Router</label><select id="lk-router">' + routers.map(r => '<option value="' + esc(r.id) + '">' + esc(r.name + ' (' + r.id + ')') + '</option>').join('') + '</select></div>' +
        '<div><label for="lk-dest">Destination IP</label><input id="lk-dest" required placeholder="192.168.20.10"></div></div>' +
        '<button class="btn btn-primary" type="submit" style="margin-top:.8rem">Look up</button></form><div id="lookup-out" style="margin-top:1rem"></div></div>';
      $('#lookup-form').addEventListener('submit', async (ev) => {
        ev.preventDefault(); const out = $('#lookup-out'); out.innerHTML = loadingHtml('Looking up…');
        try {
          const d = await api('/api/routing/lookup', { method: 'POST', body: { router: $('#lk-router').value, dest: $('#lk-dest').value.trim() } });
          out.innerHTML = d.route ? '<p><span class="pill pill-green">Match</span> matched prefix <code>' + esc(d.matched_prefix || '') + '</code></p><pre>' + esc(JSON.stringify(d.route, null, 2)) + '</pre>' : '<p class="empty">No route to ' + esc($('#lk-dest').value) + ' from this router.</p>';
        } catch (e) { out.innerHTML = errorHtml(e.message); }
      });
    } else if (routingTab === 'trace') {
      const topo = await api('/api/topology');
      const hosts = (topo.nodes || []).filter(n => n.type === 'host' || n.type === 'router');
      const opts = hosts.map(n => '<option value="' + esc(n.id) + '">' + esc(n.name + ' (' + (n.mgmt_ip || n.id) + ')') + '</option>').join('');
      body.innerHTML = '<div class="card"><h2>Traceroute (simulated twin)</h2><form id="trace-form"><div class="form-row">' +
        '<div><label for="tr-src">Source</label><select id="tr-src">' + opts + '</select></div>' +
        '<div><label for="tr-dst">Destination</label><select id="tr-dst">' + opts + '</select></div></div>' +
        '<button class="btn btn-primary" type="submit" style="margin-top:.8rem">Trace</button></form><div id="trace-out" style="margin-top:1rem"></div></div>';
      $('#trace-form').addEventListener('submit', async (ev) => {
        ev.preventDefault(); const out = $('#trace-out'); out.innerHTML = loadingHtml('Tracing…');
        try {
          const d = await api('/api/routing/trace', { method: 'POST', body: { src: $('#tr-src').value, dst: $('#tr-dst').value } });
          out.innerHTML = '<p>' + (d.reachable ? '<span class="pill pill-green">Reachable</span>' : '<span class="pill pill-red">Unreachable</span>') + ' ' + esc(d.reason || '') + '</p>' +
            ((d.hops || []).length ? '<ol class="mono">' + d.hops.map(h => '<li>' + esc(h) + '</li>').join('') + '</ol>' : '<p class="empty">No hops.</p>');
        } catch (e) { out.innerHTML = errorHtml(e.message); }
      });
    } else if (routingTab === 'cli') {
      const topo = await api('/api/topology');
      const routers = (topo.nodes || []).filter(n => n.type === 'router');
      body.innerHTML = '<div class="card"><h2>Router CLI (read-only, simulated)</h2><form id="cli-form"><div class="form-row">' +
        '<div><label for="cli-router">Router</label><select id="cli-router">' + routers.map(r => '<option value="' + esc(r.id) + '">' + esc(r.name + ' (' + r.id + ')') + '</option>').join('') + '</select></div>' +
        '<div><label for="cli-cmd">Command</label><select id="cli-cmd"><option>show ip route</option><option>show ip ospf neighbor</option><option>show ip bgp summary</option></select></div></div>' +
        '<button class="btn btn-primary" type="submit" style="margin-top:.8rem">Run</button></form><pre id="cli-out" style="margin-top:1rem">Output will appear here.</pre></div>';
      $('#cli-form').addEventListener('submit', async (ev) => {
        ev.preventDefault(); const out = $('#cli-out'); out.textContent = 'Running…';
        try { const d = await api('/api/routing/cli/' + encodeURIComponent($('#cli-router').value) + '?cmd=' + encodeURIComponent($('#cli-cmd').value)); out.textContent = d.output || '(no output)'; }
        catch (e) { out.textContent = 'Error: ' + e.message; }
      });
    }
  } catch (e) {
    body.innerHTML = errorHtml(e.message, true); bindRetry(renderRouting);
  }
}
async function loadRib(router) {
  const out = $('#rib-out'); if (!out) return;
  out.innerHTML = loadingHtml('Loading RIB…');
  try {
    const d = await api('/api/routing/rib/' + encodeURIComponent(router));
    const routes = d.routes || [];
    out.innerHTML = routes.length ? '<div class="table-wrap"><table><thead><tr><th>Prefix</th><th>Next hop</th><th>Cost</th><th>Protocol</th><th>Area</th><th>Via</th><th>Admin dist.</th></tr></thead><tbody>' +
      routes.map(r => '<tr><td class="mono">' + esc(r.prefix) + '</td><td class="mono">' + esc(r.next_hop) + '</td><td>' + esc(r.cost) + '</td><td>' + esc(r.protocol || '') + '</td><td>' + esc(r.area != null ? r.area : '') + '</td><td class="mono">' + esc(r.via || '') + '</td><td>' + esc(r.admin_distance) + '</td></tr>').join('') + '</tbody></table></div>' : '<p class="empty">RIB is empty for this router.</p>';
  } catch (e) { out.innerHTML = errorHtml(e.message); }
}

/* ================= FLOWS ================= */
async function renderFlows() {
  const v = $('#view');
  v.innerHTML = loadingHtml('Loading flows…');
  try {
    const d = await api('/api/flows');
    const flows = d.flows || [], talkers = d.top_talkers || [], protos = d.protocols || [], bw = d.bandwidth || [];
    v.innerHTML =
      '<div class="page-head"><div><h2>Flows</h2><p class="muted">Total traffic: <strong>' + fmtBytes(d.total_bytes) + '</strong> · ' + flows.length + ' flows recorded.</p></div><span class="badge badge-sim">SIMULATED</span></div>' +
      '<div class="grid grid-2">' +
      '<div class="card"><h2>Bandwidth over time</h2>' + (bw.length ? '<div class="chart-box"><canvas id="bw-chart"></canvas></div>' : '<p class="empty">No bandwidth series returned.</p>') + '</div>' +
      '<div class="card"><h2>Protocol breakdown</h2>' + (protos.length ? '<div class="chart-box"><canvas id="proto-chart"></canvas></div>' : '<p class="empty">No protocol data returned.</p>') + '</div></div>' +
      '<div class="card"><h2>Top talkers</h2>' + (talkers.length ? '<div class="table-wrap"><table><thead><tr><th>Source</th><th>Destination</th><th>Bytes</th><th>Packets</th><th>Protocol</th></tr></thead><tbody>' +
        talkers.map(t => '<tr><td class="mono">' + esc(t.src || t.source || '') + '</td><td class="mono">' + esc(t.dst || t.destination || '') + '</td><td>' + fmtBytes(t.bytes) + '</td><td>' + fmtNum(t.packets) + '</td><td>' + esc(t.protocol || t.proto || '') + '</td></tr>').join('') + '</tbody></table></div>' : '<p class="empty">No top talkers returned.</p>') + '</div>' +
      '<div class="card"><h2>Flows</h2>' + (flows.length ? '<div class="table-wrap"><table><thead><tr><th>Source</th><th>Destination</th><th>Src port</th><th>Dst port</th><th>Protocol</th><th>Bytes</th></tr></thead><tbody>' +
        flows.slice(0, 50).map(f => '<tr><td class="mono">' + esc(f.src || f.source || '') + '</td><td class="mono">' + esc(f.dst || f.destination || '') + '</td><td>' + esc(f.src_port || '') + '</td><td>' + esc(f.dst_port || '') + '</td><td>' + esc(f.protocol || f.proto || '') + '</td><td>' + fmtBytes(f.bytes) + '</td></tr>').join('') + '</tbody></table></div>' + (flows.length > 50 ? '<p class="small muted">Showing 50 of ' + flows.length + ' flows.</p>' : '') : '<p class="empty">No flows returned.</p>') + '</div>' +
      '<p class="foot-note">Flows are simulated — generated by the digital twin, not captured from a real network.</p>';
    if (bw.length) {
      charts.bw = new Chart($('#bw-chart'), { type: 'line', data: { labels: bw.map(b => fmtTime(b.ts || b.time)), datasets: [{ label: 'Bytes/s', data: bw.map(b => b.bytes_per_sec != null ? b.bytes_per_sec : b.bytes), borderColor: '#22c55e', backgroundColor: 'rgba(34,197,94,.12)', fill: true, tension: .25, pointRadius: 0 }] }, options: baseChartOptions({ plugins: { legend: { display: false } } }) });
    }
    if (protos.length) {
      charts.proto = new Chart($('#proto-chart'), { type: 'doughnut', data: { labels: protos.map(p => p.protocol || p.name), datasets: [{ data: protos.map(p => p.bytes != null ? p.bytes : p.count), backgroundColor: ['#22c55e', '#22d3ee', '#a78bfa', '#f59e0b', '#ef4444', '#38bdf8', '#f472b6'] }] }, options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: '#8b98a9' } } } } });
    }
  } catch (e) {
    v.innerHTML = errorHtml(e.message, true); bindRetry(renderFlows);
  }
}

/* ================= PCAP ================= */
async function renderPcap() {
  const v = $('#view');
  v.innerHTML =
    '<div class="page-head"><div><h2>PCAP Analysis</h2><p class="muted">Upload a capture file — the backend parses it and returns a protocol, talker and error report.</p></div></div>' +
    '<div class="card"><h2>Upload capture</h2><form id="pcap-form"><label for="pcap-file">Capture file (.pcap / .pcapng)</label>' +
    '<input id="pcap-file" type="file" accept=".pcap,.pcapng" required>' +
    '<button class="btn btn-primary" type="submit" style="margin-top:.8rem">Analyse</button> ' +
    '<a class="btn" href="/api/pcap/sample" download>Download sample pcap</a></form>' +
    '<div id="pcap-out" style="margin-top:1rem"><p class="muted small">No report yet — upload a file, or download the sample capture and upload it back.</p></div></div>';
  $('#pcap-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const file = $('#pcap-file').files[0]; if (!file) return;
    const out = $('#pcap-out'); out.innerHTML = loadingHtml('Analysing ' + file.name + '…');
    try {
      const fd = new FormData(); fd.append('file', file);
      const res = await fetch(API + '/api/pcap/upload', { method: 'POST', headers: { 'Authorization': 'Bearer ' + getToken() }, body: fd });
      if (res.status === 401) { logout(true); return; }
      const d = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(d.detail || d.message || ('Upload failed (HTTP ' + res.status + ')'));
      out.innerHTML = pcapReportHtml(d);
    } catch (e) { out.innerHTML = errorHtml(e.message); }
  });
}
function pcapReportHtml(d) {
  const protos = d.protocols || {};
  const protoRows = Object.keys(protos).map(k => '<tr><td>' + esc(k) + '</td><td>' + fmtNum(typeof protos[k] === 'object' ? protos[k].count || protos[k].packets : protos[k]) + '</td></tr>').join('');
  const kv = (obj) => obj ? Object.keys(obj).map(k => '<tr><td class="mono">' + esc(k) + '</td><td>' + fmtNum(obj[k]) + '</td></tr>').join('') : '';
  const list = (arr) => (arr || []).length ? '<ul class="mono small">' + arr.map(x => '<li>' + esc(typeof x === 'string' ? x : JSON.stringify(x)) + '</li>').join('') + '</ul>' : '<p class="empty">None.</p>';
  return '<div class="grid grid-kpi">' +
    kpi('Packets', fmtNum(d.packets), '', 'cyan') +
    kpi('Duration', (d.duration_s != null ? Number(d.duration_s).toFixed(2) + ' s' : '—'), '', '') +
    kpi('TCP retransmissions', fmtNum(d.tcp_retransmissions), '', (d.tcp_retransmissions ? 'amber' : 'green')) +
    kpi('DNS queries', fmtNum(Array.isArray(d.dns_queries) ? d.dns_queries.length : d.dns_queries), '', '') +
    '</div>' +
    '<div class="grid grid-2"><div class="card"><h2>Protocols</h2>' + (protoRows ? '<div class="table-wrap"><table><thead><tr><th>Protocol</th><th>Packets</th></tr></thead><tbody>' + protoRows + '</tbody></table></div>' : '<p class="empty">No protocol breakdown returned.</p>') + '</div>' +
    '<div class="card"><h2>Top talkers</h2>' + (d.top_talkers ? (Array.isArray(d.top_talkers) ? '<div class="table-wrap"><table><thead><tr><th>Host</th><th>Packets / Bytes</th></tr></thead><tbody>' + d.top_talkers.map(t => '<tr><td class="mono">' + esc(typeof t === 'string' ? t : (t.host || t.src || JSON.stringify(t))) + '</td><td>' + esc(typeof t === 'object' ? fmtNum(t.packets || t.bytes || '') : '') + '</td></tr>').join('') + '</tbody></table></div>' : '<div class="table-wrap"><table><tbody>' + kv(d.top_talkers) + '</tbody></table></div>') : '<p class="empty">None.</p>') + '</div></div>' +
    '<div class="grid grid-2"><div class="card"><h2>DNS queries</h2>' + list(d.dns_queries) + '</div>' +
    '<div class="card"><h2>HTTP hosts</h2>' + list(d.http_hosts) + '</div></div>' +
    ((d.errors && (Array.isArray(d.errors) ? d.errors.length : Object.keys(d.errors).length)) ? '<div class="card"><h2>Errors</h2>' + list(Array.isArray(d.errors) ? d.errors : Object.keys(d.errors).map(k => k + ': ' + d.errors[k])) + '</div>' : '');
}

/* ================= CONFIGS ================= */
async function renderConfigs() {
  const v = $('#view');
  v.innerHTML = loadingHtml('Loading devices…');
  try {
    const d = await api('/api/configs/devices');
    const devices = d.devices || [];
    v.innerHTML =
      '<div class="page-head"><div><h2>Configs</h2><p class="muted">Multi-vendor device configuration generated from the twin topology.</p></div></div>' +
      '<div class="card"><div class="form-row">' +
      '<div><label for="cfg-device">Device</label><select id="cfg-device">' + devices.map(x => '<option value="' + esc(x.id) + '">' + esc(x.name) + (x.vendor ? ' (' + esc(x.vendor) + ')' : '') + '</option>').join('') + '</select></div>' +
      '<div><label for="cfg-vendor">Vendor / NOS</label><select id="cfg-vendor"><option value="cisco">Cisco IOS</option><option value="arista">Arista EOS</option><option value="juniper">Juniper Junos</option><option value="nokia">Nokia SR Linux</option></select></div>' +
      '</div><div class="toolbar" style="margin-top:.8rem"><button class="btn btn-primary" id="cfg-load">Generate config</button><button class="btn" id="cfg-copy" disabled>Copy</button><button class="btn" id="cfg-download" disabled>Download</button></div>' +
      '<pre id="cfg-out">Select a device and vendor, then generate.</pre></div>';
    let current = { text: '', device: '', vendor: '' };
    async function loadCfg() {
      const out = $('#cfg-out'); out.textContent = 'Generating…';
      $('#cfg-copy').disabled = true; $('#cfg-download').disabled = true;
      try {
        const dev = $('#cfg-device').value, ven = $('#cfg-vendor').value;
        const r = await api('/api/configs/' + encodeURIComponent(dev) + '?vendor=' + encodeURIComponent(ven));
        current = { text: r.config || '', device: dev, vendor: ven };
        out.textContent = r.config || '(empty config returned)';
        $('#cfg-copy').disabled = !r.config; $('#cfg-download').disabled = !r.config;
      } catch (e) { out.textContent = 'Error: ' + e.message; }
    }
    $('#cfg-load').addEventListener('click', loadCfg);
    $('#cfg-device').addEventListener('change', loadCfg);
    $('#cfg-vendor').addEventListener('change', loadCfg);
    $('#cfg-copy').addEventListener('click', async () => { try { await navigator.clipboard.writeText(current.text); toast('Copied', 'Config copied to clipboard.'); } catch (e) { toast('Copy failed', e.message, 'alert'); } });
    $('#cfg-download').addEventListener('click', () => {
      const blob = new Blob([current.text], { type: 'text/plain' });
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = current.device + '-' + current.vendor + '.txt'; a.click(); URL.revokeObjectURL(a.href);
    });
    if (devices.length) loadCfg();
    else $('#cfg-out').textContent = 'No devices returned by the API.';
  } catch (e) {
    v.innerHTML = errorHtml(e.message, true); bindRetry(renderConfigs);
  }
}

/* ================= ALERTS ================= */
async function renderAlerts() {
  const v = $('#view');
  const status = (renderAlerts._status || 'active');
  v.innerHTML =
    '<div class="page-head"><div><h2>Alerts</h2><p class="muted">Alerting rules fire from probe failures and topology changes.</p></div></div>' +
    '<div class="toolbar"><label for="alert-filter" style="margin:0">Status</label><select id="alert-filter"><option value="active"' + (status === 'active' ? ' selected' : '') + '>active</option><option value="acknowledged"' + (status === 'acknowledged' ? ' selected' : '') + '>acknowledged</option><option value="resolved"' + (status === 'resolved' ? ' selected' : '') + '>resolved</option><option value=""' + (status === '' ? ' selected' : '') + '>all</option></select><button class="btn" id="alert-refresh">Refresh</button></div>' +
    '<div id="alerts-list">' + loadingHtml('Loading alerts…') + '</div>' +
    '<div class="card"><h2>Alert rules</h2><div id="alert-rules">' + loadingHtml('Loading rules…') + '</div></div>';
  $('#alert-filter').addEventListener('change', (e) => { renderAlerts._status = e.target.value; renderAlerts(); });
  $('#alert-refresh').addEventListener('click', renderAlerts);
  loadAlertsList(status);
  try {
    const r = await api('/api/alerts/rules');
    const rules = r.rules || {};
    $('#alert-rules').innerHTML = Object.keys(rules).length
      ? '<div class="table-wrap"><table><thead><tr><th>Rule</th><th>Definition</th></tr></thead><tbody>' + Object.keys(rules).map(k => '<tr><td class="mono">' + esc(k) + '</td><td><pre style="margin:0">' + esc(typeof rules[k] === 'string' ? rules[k] : JSON.stringify(rules[k], null, 2)) + '</pre></td></tr>').join('') + '</tbody></table></div>'
      : '<p class="empty">No rules returned.</p>';
  } catch (e) { const el = $('#alert-rules'); if (el) el.innerHTML = errorHtml(e.message); }
}
async function loadAlertsList(status) {
  const list = $('#alerts-list'); if (!list) return;
  try {
    const d = await api('/api/alerts' + (status ? '?status=' + encodeURIComponent(status) : ''));
    const alerts = d.alerts || [];
    if (!alerts.length) { list.innerHTML = '<p class="empty">No ' + (status || '') + ' alerts.</p>'; return; }
    list.innerHTML = alerts.map(a => {
      const sev = String(a.severity || 'info').toLowerCase();
      return '<div class="alert-card sev-' + esc(sev) + '"><div class="alert-top"><span class="pill ' + sevPill(sev) + '">' + esc(a.severity) + '</span><strong>' + esc(a.rule || 'Alert') + '</strong><span class="pill pill-grey">' + esc(a.status || '') + '</span><span class="alert-meta">' + esc(a.source || '') + ' · ' + esc(fmtTime(a.created_at)) + '</span></div><p class="msg">' + esc(a.message || '') + '</p>' +
        '<div class="alert-actions"><button class="btn btn-sm" data-ack="' + a.id + '"' + (a.status === 'acknowledged' || a.status === 'resolved' ? ' disabled' : '') + '>Acknowledge</button><button class="btn btn-sm btn-primary" data-res="' + a.id + '"' + (a.status === 'resolved' ? ' disabled' : '') + '>Resolve</button></div></div>';
    }).join('');
    $$('[data-ack]', list).forEach(b => b.addEventListener('click', async () => { try { await api('/api/alerts/' + b.dataset.ack + '/ack', { method: 'POST' }); toast('Acknowledged', 'Alert ' + b.dataset.ack + ' acknowledged.'); renderAlerts(); } catch (e) { toast('Failed', e.message, 'alert'); } }));
    $$('[data-res]', list).forEach(b => b.addEventListener('click', async () => { try { await api('/api/alerts/' + b.dataset.res + '/resolve', { method: 'POST' }); toast('Resolved', 'Alert ' + b.dataset.res + ' resolved.'); renderAlerts(); } catch (e) { toast('Failed', e.message, 'alert'); } }));
  } catch (e) { list.innerHTML = errorHtml(e.message, true); bindRetry(renderAlerts); }
}

/* ================= CHANGES ================= */
async function renderChanges() {
  const v = $('#view');
  v.innerHTML = loadingHtml('Loading change templates…');
  try {
    const [tpl, hist] = await Promise.all([api('/api/changes/templates'), api('/api/changes').catch(() => ({ reports: [] }))]);
    const templates = tpl.templates || [];
    v.innerHTML =
      '<div class="page-head"><div><h2>Changes</h2><p class="muted">Validated changes: pre-checks, apply (simulated), post-checks and a RIB diff — nothing is applied without a PASS verdict.</p></div></div>' +
      '<div class="card"><h2>Run a change</h2>' +
      (templates.length ? '<label for="chg-template">Template</label><select id="chg-template">' + templates.map(t => '<option value="' + esc(t.id) + '">' + esc(t.name) + '</option>').join('') + '</select>' +
        '<p class="muted small" id="chg-desc"></p><form id="chg-form"><div id="chg-params" class="form-row"></div>' +
        '<button class="btn btn-primary" type="submit" style="margin-top:.8rem">Run change</button></form><div id="chg-out" style="margin-top:1rem"></div>'
        : '<p class="empty">No change templates returned.</p>') + '</div>' +
      '<div class="card"><h2>History</h2>' + ((hist.reports || []).length ? '<div class="table-wrap"><table><thead><tr><th>ID</th><th>Change</th><th>Verdict</th><th>When</th></tr></thead><tbody>' +
        hist.reports.map(r => '<tr><td>' + esc(r.id) + '</td><td>' + esc(r.change_type || r.type || '') + '</td><td>' + (r.verdict === 'PASS' ? '<span class="pill pill-green">PASS</span>' : '<span class="pill pill-red">' + esc(r.verdict || '') + '</span>') + '</td><td>' + esc(fmtTime(r.created_at)) + '</td></tr>').join('') + '</tbody></table></div>' : '<p class="empty">No changes run yet.</p>') + '</div>';
    if (!templates.length) return;
    const sel = $('#chg-template');
    function fillParams() {
      const t = templates.find(x => String(x.id) === sel.value) || templates[0];
      $('#chg-desc').textContent = t.description || '';
      $('#chg-params').innerHTML = (t.params || []).map(p => {
        if (p.type === 'select' && p.options) return '<div><label for="chg-p-' + esc(p.name) + '">' + esc(p.label || p.name) + '</label><select id="chg-p-' + esc(p.name) + '" name="' + esc(p.name) + '">' + p.options.map(o => '<option value="' + esc(typeof o === 'string' ? o : o.value) + '">' + esc(typeof o === 'string' ? o : (o.label || o.value)) + '</option>').join('') + '</select></div>';
        if (p.type === 'boolean' || p.type === 'checkbox') return '<div><label for="chg-p-' + esc(p.name) + '">' + esc(p.label || p.name) + '</label><select id="chg-p-' + esc(p.name) + '" name="' + esc(p.name) + '"><option value="true">true</option><option value="false">false</option></select></div>';
        return '<div><label for="chg-p-' + esc(p.name) + '">' + esc(p.label || p.name) + '</label><input id="chg-p-' + esc(p.name) + '" name="' + esc(p.name) + '" type="' + (p.type === 'number' ? 'number' : 'text') + '" placeholder="' + esc(p.label || p.name) + '"></div>';
      }).join('') || '<p class="empty">This template takes no parameters.</p>';
    }
    sel.addEventListener('change', fillParams); fillParams();
    $('#chg-form').addEventListener('submit', async (ev) => {
      ev.preventDefault(); const out = $('#chg-out'); out.innerHTML = loadingHtml('Running pre-checks, applying and validating…');
      const params = {};
      $$('#chg-params [name]').forEach(el => { params[el.name] = el.tagName === 'SELECT' && (el.value === 'true' || el.value === 'false') ? el.value === 'true' : (el.type === 'number' && el.value !== '' ? +el.value : el.value); });
      try {
        const d = await api('/api/changes/run', { method: 'POST', body: { type: sel.value, params } });
        const rep = d.report || {};
        out.innerHTML = '<div class="verdict ' + (d.verdict === 'PASS' ? 'pass' : 'fail') + '">Verdict: ' + esc(d.verdict || '—') + '</div>' +
          (rep.pre_checks || rep.preChecks ? '<h3>Pre-checks</h3><pre>' + esc(JSON.stringify(rep.pre_checks || rep.preChecks, null, 2)) + '</pre>' : '') +
          (rep.post_checks || rep.postChecks ? '<h3>Post-checks</h3><pre>' + esc(JSON.stringify(rep.post_checks || rep.postChecks, null, 2)) + '</pre>' : '') +
          (rep.rib_diff || rep.diff ? '<h3>RIB diff</h3><pre>' + esc(JSON.stringify(rep.rib_diff || rep.diff, null, 2)) + '</pre>' : '') +
          '<h3>Full report</h3><pre>' + esc(JSON.stringify(rep, null, 2)) + '</pre>';
        renderChanges._refreshHist = true;
      } catch (e) { out.innerHTML = errorHtml(e.message); }
    });
  } catch (e) {
    v.innerHTML = errorHtml(e.message, true); bindRetry(renderChanges);
  }
}

/* ================= NETPILOT ================= */
async function renderNetpilot() {
  const v = $('#view');
  v.innerHTML = loadingHtml('Checking NetPilot…');
  try {
    const [status, labs] = await Promise.all([api('/api/netpilot/status'), api('/api/netpilot/labs').catch(() => ({ labs: [] }))]);
    const selfTest = status.self_test || {};
    const mcpOk = !!selfTest.ok;
    const steps = (status.steps || []).map((s, i) => '<li>' + esc(s) + '</li>').join('');
    v.innerHTML =
      '<div class="page-head"><div><h2>NetPilot</h2><p class="muted">NetPilot connects to this app — not the other way round. Status below is live and never faked.</p></div><span class="badge ' + (mcpOk ? 'badge-green' : 'badge-red') + '">' + (mcpOk ? 'MCP live' : 'MCP not responding') + '</span></div>' +
      '<div class="card"><h2>How the integration works</h2>' +
      '<p class="muted">' + esc(status.note || '') + '</p>' +
      '<ol class="muted small" style="margin:.6rem 0 .2rem;padding-left:1.2rem">' + steps + '</ol></div>' +
      '<div class="card"><h2>Connector details — paste into NetPilot</h2>' +
      '<dl style="display:grid;grid-template-columns:auto 1fr;gap:.4rem .8rem;align-items:center"><dt class="muted">Server URL</dt><dd><span class="mono" id="np-mcp-url">' + esc(status.mcp_url || '—') + '</span> <button class="btn btn-sm" id="np-copy-url">Copy</button></dd>' +
      '<dt class="muted">API token</dt><dd><span class="mono" id="np-token">' + esc(status.token_preview || '—') + '</span> <button class="btn btn-sm" id="np-reveal-token">Reveal</button> <button class="btn btn-sm" id="np-copy-token">Copy</button></dd>' +
      '<dt class="muted">Token set in env</dt><dd>' + (status.token_configured ? '<span class="pill pill-green">yes</span>' : '<span class="pill pill-amber">no — generated token in use</span>') + '</dd></dl></div>' +
      '<div class="card"><h2>Our MCP server — self-test</h2>' +
      '<dl style="display:grid;grid-template-columns:auto 1fr;gap:.3rem .8rem"><dt class="muted">Responding</dt><dd>' + (mcpOk ? '<span class="pill pill-green">yes</span>' : '<span class="pill pill-red">no</span>') + '</dd>' +
      '<dt class="muted">Tools exposed</dt><dd class="mono">' + (selfTest.tools != null ? selfTest.tools : '—') + '</dd>' +
      '<dt class="muted">Server</dt><dd class="mono">' + esc(selfTest.server ? (typeof selfTest.server === 'string' ? selfTest.server : JSON.stringify(selfTest.server)) : '—') + '</dd></dl>' +
      (selfTest.error ? '<div class="error-box" style="margin-top:.7rem">' + esc(selfTest.error) + '</div>' : '') +
      '<button class="btn btn-primary" id="np-test">Test connection</button> <span id="np-test-msg" class="small muted"></span></div>' +
      '<div class="card"><h2>Call a tool on our MCP server</h2><form id="np-tool-form"><div class="form-row">' +
      '<div><label for="np-tool">Tool name</label><input id="np-tool" required placeholder="e.g. list_topology"></div>' +
      '<div><label for="np-args">Arguments (JSON)</label><input id="np-args" placeholder="{}"></div></div>' +
      '<button class="btn btn-primary" type="submit" style="margin-top:.8rem">Call tool</button></form><pre id="np-tool-out" style="margin-top:1rem">Result will appear here.</pre></div>' +
      '<div class="card"><h2>Export for NetPilot</h2><p class="muted small">Generates a prompt + the twin topology to paste into NetPilot.</p>' +
      '<button class="btn" id="np-export">Generate export</button> <button class="btn" id="np-export-copy" disabled>Copy prompt</button> <button class="btn" id="np-export-dl" disabled>Download topology JSON</button>' +
      '<pre id="np-export-out" style="margin-top:1rem">Not generated yet.</pre></div>' +
      '<div class="card"><h2>Labs</h2><p class="muted small">Record labs you build in NetPilot here — only labs you add yourself are listed.</p>' +
      ((labs.labs || []).length ? '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Vendor</th><th>Status</th><th>SSH endpoint</th><th></th></tr></thead><tbody>' +
        labs.labs.map(l => '<tr><td>' + esc(l.name) + '</td><td>' + esc(l.vendor || '') + '</td><td>' + esc(l.status || '') + '</td><td class="mono">' + esc(l.ssh_endpoint || '') + '</td><td><button class="btn btn-sm btn-danger" data-lab-del="' + l.id + '">Delete</button></td></tr>').join('') + '</tbody></table></div>' : '<p class="empty">No labs recorded yet.</p>') +
      '<form id="np-lab-form" style="margin-top:1rem"><div class="form-row">' +
      '<div><label for="np-lab-name">Name</label><input id="np-lab-name" required></div>' +
      '<div><label for="np-lab-vendor">Vendor</label><input id="np-lab-vendor" placeholder="cisco / arista / juniper"></div>' +
      '<div><label for="np-lab-status">Status</label><input id="np-lab-status" placeholder="running"></div>' +
      '<div><label for="np-lab-ssh">SSH endpoint</label><input id="np-lab-ssh" placeholder="ssh://…"></div></div>' +
      '<button class="btn btn-primary" type="submit" style="margin-top:.8rem">Add lab</button></form></div>';
    $('#np-copy-url').addEventListener('click', async () => { try { await navigator.clipboard.writeText(status.mcp_url || ''); toast('Copied', 'MCP URL copied.'); } catch (e) { toast('Copy failed', e.message, 'alert'); } });
    let fullToken = null;
    $('#np-reveal-token').addEventListener('click', async (ev) => {
      if (fullToken) { $('#np-token').textContent = fullToken; ev.target.disabled = true; return; }
      try { const d = await api('/api/netpilot/token'); fullToken = d.token; $('#np-token').textContent = fullToken; ev.target.disabled = true; }
      catch (e) { toast('Reveal failed', e.message, 'alert'); }
    });
    $('#np-copy-token').addEventListener('click', async () => {
      try { if (!fullToken) { const d = await api('/api/netpilot/token'); fullToken = d.token; } await navigator.clipboard.writeText(fullToken); toast('Copied', 'API token copied.'); }
      catch (e) { toast('Copy failed', e.message, 'alert'); }
    });
    $('#np-test').addEventListener('click', async (ev) => {
      ev.target.disabled = true; const m = $('#np-test-msg'); m.textContent = 'Testing…';
      try { const s = await api('/api/netpilot/test', { method: 'POST' }); const ok = !!(s.self_test && s.self_test.ok); m.textContent = ok ? 'MCP server responding (' + (s.self_test.tools || 0) + ' tools).' : ('Not responding' + (s.self_test && s.self_test.error ? ': ' + s.self_test.error : '')); if (ok) renderNetpilot(); }
      catch (e) { m.textContent = 'Failed: ' + e.message; }
      ev.target.disabled = false;
    });
    $('#np-tool-form').addEventListener('submit', async (ev) => {
      ev.preventDefault(); const out = $('#np-tool-out'); out.textContent = 'Calling…';
      let args = {}; try { args = $('#np-args').value.trim() ? JSON.parse($('#np-args').value) : {}; } catch (e) { out.textContent = 'Invalid JSON arguments: ' + e.message; return; }
      try { const d = await api('/api/netpilot/tools/call', { method: 'POST', body: { tool: $('#np-tool').value.trim(), arguments: args } }); out.textContent = JSON.stringify(d.result != null ? d.result : d, null, 2); }
      catch (e) { out.textContent = 'Error: ' + e.message; }
    });
    let exportData = null;
    $('#np-export').addEventListener('click', async (ev) => {
      ev.target.disabled = true; const out = $('#np-export-out'); out.textContent = 'Generating…';
      try { exportData = await api('/api/netpilot/export', { method: 'POST' }); out.textContent = exportData.prompt || JSON.stringify(exportData, null, 2); $('#np-export-copy').disabled = !exportData.prompt; $('#np-export-dl').disabled = !exportData.topology; }
      catch (e) { out.textContent = 'Error: ' + e.message; }
      ev.target.disabled = false;
    });
    $('#np-export-copy').addEventListener('click', async () => { if (exportData && exportData.prompt) { try { await navigator.clipboard.writeText(exportData.prompt); toast('Copied', 'Export prompt copied.'); } catch (e) { toast('Copy failed', e.message, 'alert'); } } });
    $('#np-export-dl').addEventListener('click', () => { if (!exportData || !exportData.topology) return; const blob = new Blob([JSON.stringify(exportData.topology, null, 2)], { type: 'application/json' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'netpilot-topology.json'; a.click(); URL.revokeObjectURL(a.href); });
    $$('[data-lab-del]').forEach(b => b.addEventListener('click', async () => { if (!confirm('Delete this lab record?')) return; try { await api('/api/netpilot/labs/' + b.dataset.labDel, { method: 'DELETE' }); renderNetpilot(); } catch (e) { toast('Delete failed', e.message, 'alert'); } }));
    $('#np-lab-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try { await api('/api/netpilot/labs', { method: 'POST', body: { name: $('#np-lab-name').value.trim(), vendor: $('#np-lab-vendor').value.trim(), status: $('#np-lab-status').value.trim(), ssh_endpoint: $('#np-lab-ssh').value.trim() } }); renderNetpilot(); }
      catch (e) { toast('Add lab failed', e.message, 'alert'); }
    });
  } catch (e) {
    v.innerHTML = errorHtml(e.message, true); bindRetry(renderNetpilot);
  }
}

/* ---------------- boot ---------------- */
function tickClock() {
  const el = $('#live-clock'); if (el) el.textContent = new Date().toLocaleTimeString();
}
document.addEventListener('DOMContentLoaded', () => {
  tickClock(); setInterval(tickClock, 1000);
  $('#demo-fill').addEventListener('click', () => { $('#login-email').value = DEMO_EMAIL; $('#login-password').value = DEMO_PASS; $('#login-email').focus(); });
  $('#login-form').addEventListener('submit', (ev) => { ev.preventDefault(); doLogin($('#login-email').value.trim(), $('#login-password').value); });
  $('#logout-btn').addEventListener('click', () => logout(false));
  if (getToken()) {
    showApp();
    api('/api/auth/me').then(me => { $('#user-email').textContent = me.email || ''; }).catch(() => { /* token may be stale; route() will 401 -> login */ });
    checkHealth(); route();
  } else { showLogin(); }
});
