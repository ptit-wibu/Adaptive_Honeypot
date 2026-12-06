"""Read-only SOC web dashboard for Adaptive Honeypot telemetry."""

from flask import Flask, jsonify
from storage.database import Database

DASHBOARD_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <title>Adaptive Honeypot - SOC Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
    h1 { margin: 0 0 6px; font-size: 22px; color: #38bdf8; }
    .sub { color: #94a3b8; font-size: 13px; margin-bottom: 16px; }
    .filters { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 18px; align-items: center; }
    .filters input, .filters select, .filters button {
      background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 7px 10px; font-size: 13px;
    }
    .filters button { cursor: pointer; background: #334155; }
    .filters button:hover { background: #475569; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 20px; }
    .card { background: #1e293b; border-radius: 10px; padding: 16px; border: 1px solid #334155; }
    .kpi-label { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
    .kpi-val { font-size: 28px; font-weight: 700; margin-top: 6px; color: #f8fafc; }
    .charts { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 20px; }
    .bar-row { margin: 8px 0; font-size: 13px; }
    .bar-head { display: flex; justify-content: space-between; margin-bottom: 3px; }
    .bar-bg { background: #0f172a; border-radius: 4px; height: 8px; overflow: hidden; }
    .bar-fill { background: #38bdf8; height: 100%; }
    .tables { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; font-weight: 600; }
    .ip-link { color: #38bdf8; cursor: pointer; text-decoration: underline; }
    .badge { padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; background: #334155; }
    .badge.crit { background: #991b1b; color: #fecaca; }
    .badge.high { background: #9a3412; color: #fed7aa; }
  </style>
</head>
<body>
  <h1>Adaptive Honeypot — SOC Dashboard</h1>
  <div class="sub">Read-only telemetry monitor (tự động cập nhật mỗi 5 giây)</div>

  <div class="filters">
    <input id="f-ip" type="text" placeholder="Lọc theo IP (vd: 192.168...)" />
    <select id="f-rule"><option value="">-- Tất cả Rule --</option></select>
    <select id="f-sev">
      <option value="">-- Tất cả Mức độ --</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="LOW">LOW</option>
    </select>
    <select id="f-ht">
      <option value="">-- Honeytoken: Tất cả --</option>
      <option value="YES">Đã kích hoạt Honeytoken</option>
      <option value="NO">Chưa kích hoạt</option>
    </select>
    <button id="f-reset" type="button">Xóa lọc</button>
  </div>

  <div class="grid">
    <div class="card"><div class="kpi-label">Tổng sự kiện</div><div class="kpi-val" id="k-events">0</div></div>
    <div class="card"><div class="kpi-label">Cảnh báo phát hiện</div><div class="kpi-val" id="k-det">0</div></div>
    <div class="card"><div class="kpi-label">Số IP tấn công</div><div class="kpi-val" id="k-ips">0</div></div>
    <div class="card"><div class="kpi-label">Kích hoạt Honeytoken</div><div class="kpi-val" id="k-ht">0</div></div>
  </div>

  <div class="charts">
    <div class="card"><b>Loại tấn công (Rules)</b><div id="c-rules"></div></div>
    <div class="card"><b>Top cổng bị nhắm tới</b><div id="c-ports"></div></div>
    <div class="card"><b>Phản hồi (Adaptive Actions)</b><div id="c-actions"></div></div>
  </div>

  <div class="tables">
    <div class="card">
      <b>Top Attacker IPs</b>
      <table><thead><tr><th>IP</th><th>Kết nối</th><th>Honeytoken</th><th>Hành vi</th></tr></thead><tbody id="t-att"></tbody></table>
    </div>
    <div class="card">
      <b>Cảnh báo gần nhất</b>
      <table><thead><tr><th>IP</th><th>Rule</th><th>Mức độ</th><th>Thời gian</th></tr></thead><tbody id="t-det"></tbody></table>
    </div>
  </div>

  <script>
    let latestData = null;

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    function renderBars(elId, items) {
      const el = document.getElementById(elId);
      if (!items.length) { el.innerHTML = '<div class="sub">Chưa có dữ liệu</div>'; return; }
      const max = Math.max(...items.map(i => i.count), 1);
      el.innerHTML = items.map(i => `
        <div class="bar-row">
          <div class="bar-head"><span>${esc(i.label)}</span><b>${i.count}</b></div>
          <div class="bar-bg"><div class="bar-fill" style="width:${(i.count / max) * 100}%"></div></div>
        </div>`).join('');
    }
    function updateRuleOptions(rules) {
      const sel = document.getElementById('f-rule');
      const cur = sel.value;
      const opts = ['<option value="">-- Tất cả Rule --</option>']
        .concat(rules.map(r => `<option value="${esc(r.label)}">${esc(r.label)}</option>`));
      sel.innerHTML = opts.join('');
      sel.value = cur;
    }
    function filterByIp(ip) {
      document.getElementById('f-ip').value = ip;
      renderTables();
    }
    function renderTables() {
      if (!latestData) return;
      const ipQ = document.getElementById('f-ip').value.trim().toLowerCase();
      const ruleQ = document.getElementById('f-rule').value;
      const sevQ = document.getElementById('f-sev').value;
      const htQ = document.getElementById('f-ht').value;

      const attRows = latestData.attackers.filter(a => {
        if (ipQ && !a.attacker_id.toLowerCase().includes(ipQ)) return false;
        if (ruleQ && !a.behaviors.includes(ruleQ)) return false;
        if (htQ === 'YES' && !a.honeytoken_triggered) return false;
        if (htQ === 'NO' && a.honeytoken_triggered) return false;
        return true;
      });
      document.getElementById('t-att').innerHTML = attRows.map(a => `
        <tr><td><span class="ip-link" onclick="filterByIp('${esc(a.attacker_id)}')">${esc(a.attacker_id)}</span></td>
        <td>${a.connection_count}</td>
        <td>${a.honeytoken_triggered ? '<span class="badge crit">YES</span>' : 'NO'}</td>
        <td>${esc(a.behaviors.join(', '))}</td></tr>`).join('') || '<tr><td colspan="4" class="sub">Không có kết quả</td></tr>';

      const detRows = latestData.recent_detections.filter(x => {
        if (ipQ && !x.source_ip.toLowerCase().includes(ipQ)) return false;
        if (ruleQ && x.rule_name !== ruleQ) return false;
        if (sevQ && x.severity !== sevQ) return false;
        return true;
      });
      document.getElementById('t-det').innerHTML = detRows.map(x => `
        <tr><td><span class="ip-link" onclick="filterByIp('${esc(x.source_ip)}')">${esc(x.source_ip)}</span></td>
        <td>${esc(x.rule_name)}</td>
        <td><span class="badge ${x.severity === 'CRITICAL' ? 'crit' : 'high'}">${esc(x.severity)}</span></td>
        <td>${esc((x.timestamp || '').slice(0, 19).replace('T', ' '))}</td></tr>`).join('') || '<tr><td colspan="4" class="sub">Không có kết quả</td></tr>';
    }
    async function refresh() {
      const res = await fetch('/api/stats');
      latestData = await res.json();
      document.getElementById('k-events').textContent = latestData.kpis.total_events;
      document.getElementById('k-det').textContent = latestData.kpis.total_detections;
      document.getElementById('k-ips').textContent = latestData.kpis.unique_attackers;
      document.getElementById('k-ht').textContent = latestData.kpis.honeytoken_hits;
      renderBars('c-rules', latestData.rules);
      renderBars('c-ports', latestData.ports);
      renderBars('c-actions', latestData.actions);
      updateRuleOptions(latestData.rules);
      renderTables();
    }
    ['f-ip', 'f-rule', 'f-sev', 'f-ht'].forEach(id =>
      document.getElementById(id).addEventListener('input', renderTables)
    );
    document.getElementById('f-reset').addEventListener('click', () => {
      ['f-ip', 'f-rule', 'f-sev', 'f-ht'].forEach(id => document.getElementById(id).value = '');
      renderTables();
    });
    refresh();
    setInterval(refresh, 5000);
  </script>
</body>
</html>"""


def create_dashboard_app(database: Database) -> Flask:
    """Create a read-only Flask app exposing the SOC dashboard and JSON stats."""
    app = Flask(__name__, static_folder=None)

    @app.get("/")
    def index():
        return DASHBOARD_HTML, 200, {"Content-Type": "text/html; charset=utf-8"}

    @app.get("/api/stats")
    def api_stats():
        return jsonify(database.fetch_dashboard_stats())

    return app
