#!/usr/bin/env python3
"""Minimal local dashboard for AutoSentinel reports."""

from __future__ import annotations

import argparse
import html
import json
import os
import re
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


DEFAULT_LOG_DIR = Path(os.environ.get("AUTOSENTINEL_LOG_DIR", Path(__file__).resolve().parent.parent / "logs"))


def _load_json(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _load_jsonl(path: Path, limit: int = 200) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    continue
    except Exception:
        return []
    return events[-limit:]


def _find_latest_report(log_dir: Path) -> Optional[Path]:
    candidates = sorted(log_dir.glob("sentinela_rede_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0] if candidates else None


def _summarize_report(report: Dict[str, Any]) -> Dict[str, Any]:
    host_rows: List[Dict[str, Any]] = []
    hosts_lan = report.get("hosts_lan", [])
    ip_stats = report.get("ip_stats", {})
    if isinstance(hosts_lan, list):
        for host in hosts_lan:
            if isinstance(host, str):
                stat = ip_stats.get(host, {}) if isinstance(ip_stats, dict) else {}
                host_rows.append({
                    "ip": host,
                    "hostname": stat.get("rdns") or "",
                    "unique_ports": stat.get("unique_ports", 0),
                    "samples": stat.get("connections_samples", 0),
                    "unique_estimate": stat.get("connections_unique_estimate", 0),
                })
    alerts = report.get("alerts", [])
    if not isinstance(alerts, list):
        alerts = []
    traffic = report.get("traffic_enrichment", {})
    top_hosts = []
    if isinstance(traffic, dict):
        top_hosts = traffic.get("top_hosts", []) or []
    return {
        "session_id": report.get("session_id") or report.get("id") or "",
        "start_time": report.get("start_time") or "",
        "end_time": report.get("end_time") or "",
        "duration_seconds": report.get("duration_seconds") or 0,
        "network": report.get("network") or {},
        "host_count": len(host_rows),
        "hosts": host_rows,
        "alerts": alerts,
        "top_hosts": top_hosts[:20],
    }


def build_snapshot(log_dir: Path) -> Dict[str, Any]:
    latest_report_path = _find_latest_report(log_dir)
    latest_report = _load_json(latest_report_path) if latest_report_path else {}
    summary = _summarize_report(latest_report) if latest_report else {}

    recent_reports = []
    for path in sorted(log_dir.glob("sentinela_rede_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:12]:
        recent_reports.append({
            "name": path.name,
            "mtime": path.stat().st_mtime,
            "size": path.stat().st_size,
        })

    alert_log = log_dir / "monitor_continuo_alertas.jsonl"
    state_log = log_dir / "monitor_continuo_state.json"
    monitor_alerts = _load_jsonl(alert_log, limit=100)
    monitor_state = _load_json(state_log)

    return {
        "log_dir": str(log_dir),
        "latest_report": summary,
        "latest_report_file": str(latest_report_path) if latest_report_path else "",
        "recent_reports": recent_reports,
        "monitor_state": monitor_state,
        "monitor_alerts": monitor_alerts[-50:],
        "report_meta": {
            "intensive_mode": latest_report.get("intensive_mode") if latest_report else False,
            "lan_vulnerability_scan": latest_report.get("lan_vulnerability_scan") if latest_report else {},
        },
    }


INDEX_HTML = """<!doctype html>
<html lang="pt-br">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AutoSentinel Dashboard</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0d1117;
      --panel: #111827;
      --panel-2: #0f172a;
      --text: #e5e7eb;
      --muted: #94a3b8;
      --accent: #22c55e;
      --accent-2: #38bdf8;
      --border: #243041;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: radial-gradient(circle at top, #14213d 0, #0d1117 40%, #070b12 100%);
      color: var(--text);
    }
    header {
      padding: 24px 20px 12px;
      border-bottom: 1px solid var(--border);
      background: linear-gradient(180deg, rgba(15,23,42,.95), rgba(13,17,23,.88));
      position: sticky;
      top: 0;
      backdrop-filter: blur(10px);
    }
    h1 { margin: 0 0 6px; font-size: 24px; }
    .muted { color: var(--muted); }
    main { display: grid; gap: 16px; padding: 16px; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); }
    section {
      background: rgba(17,24,39,.9);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 16px;
      box-shadow: 0 12px 30px rgba(0,0,0,.24);
    }
    h2 { margin-top: 0; font-size: 16px; }
    ul { padding-left: 20px; margin: 10px 0 0; }
    li { margin-bottom: 6px; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    code { color: #bef264; }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 999px;
      background: rgba(56,189,248,.12);
      border: 1px solid rgba(56,189,248,.3);
      color: #7dd3fc;
      font-size: 12px;
      margin-right: 6px;
    }
    .alerts { white-space: pre-wrap; }
  </style>
</head>
<body>
  <header>
    <h1>AutoSentinel Dashboard</h1>
    <div class="muted" id="status">Carregando...</div>
  </header>
  <main>
    <section>
      <h2>Ultima sessao</h2>
      <div id="latest"></div>
    </section>
    <section>
      <h2>Hosts</h2>
      <div id="hosts"></div>
    </section>
    <section>
      <h2>Top destinos / domínios</h2>
      <div id="top-hosts"></div>
    </section>
    <section>
      <h2>Alertas recentes</h2>
      <div id="alerts" class="alerts"></div>
    </section>
    <section>
      <h2>Relatorios recentes</h2>
      <div id="reports"></div>
    </section>
  </main>
  <script>
    async function loadJSON(url) {
      const res = await fetch(url, {cache: 'no-store'});
      return await res.json();
    }
    function esc(v) { return String(v ?? '').replace(/[&<>"]/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[s])); }
    function renderLatest(data) {
      const latest = data.latest_report || {};
      document.getElementById('status').textContent = `Pasta: ${data.log_dir} | Reporte: ${latest.session_id || 'n/a'} | Hosts: ${latest.host_count || 0}`;
      document.getElementById('latest').innerHTML = `
        <div><span class="badge">Sessao</span> ${esc(latest.session_id || 'n/a')}</div>
        <div><span class="badge">Inicio</span> ${esc(latest.start_time || 'n/a')}</div>
        <div><span class="badge">Fim</span> ${esc(latest.end_time || 'n/a')}</div>
        <div><span class="badge">Duracao</span> ${esc(latest.duration_seconds || 0)} s</div>
        <div><span class="badge">Interface</span> ${esc((latest.network || {}).interface || 'n/a')}</div>
        <div><span class="badge">IP</span> ${esc((latest.network || {}).ip || 'n/a')}</div>
        <div><span class="badge">Sub-rede</span> ${esc((latest.network || {}).subnet || 'n/a')}</div>
        <div><span class="badge">Arquivo</span> ${esc(data.latest_report_file || 'n/a')}</div>
      `;
      const hosts = latest.hosts || [];
      if (!hosts.length) {
        document.getElementById('hosts').innerHTML = '<div class="muted">Sem hosts no ultimo relatorio.</div>';
      } else {
        document.getElementById('hosts').innerHTML = `
          <table>
            <thead><tr><th>IP</th><th>Nome</th><th>Portas</th><th>Amostras</th></tr></thead>
            <tbody>
              ${hosts.map(h => `<tr><td>${esc(h.ip)}</td><td>${esc(h.hostname || 'n/a')}</td><td>${esc(h.unique_ports || 0)}</td><td>${esc(h.samples || 0)}</td></tr>`).join('')}
            </tbody>
          </table>`;
      }
      const topHosts = latest.top_hosts || [];
      document.getElementById('top-hosts').innerHTML = topHosts.length ? `
        <table>
          <thead><tr><th>Destino</th><th>Qtd</th></tr></thead>
          <tbody>
            ${topHosts.map(item => `<tr><td>${esc(item[0])}</td><td>${esc(item[1])}</td></tr>`).join('')}
          </tbody>
        </table>` : '<div class="muted">Sem dados de top destinos.</div>';
      const alerts = (latest.alerts || []).concat(data.monitor_alerts || []);
      document.getElementById('alerts').textContent = alerts.length ? alerts.map(a => typeof a === 'string' ? a : JSON.stringify(a, null, 2)).join('\n\n') : 'Sem alertas recentes.';
      const reports = data.recent_reports || [];
      document.getElementById('reports').innerHTML = reports.length ? `
        <ul>${reports.map(r => `<li>${esc(r.name)} <span class="muted">(${Math.round(r.size/1024)} KiB)</span></li>`).join('')}</ul>
      ` : '<div class="muted">Sem relatorios recentes.</div>';
    }
    loadJSON('/api/status').then(renderLatest).catch(err => {
      document.getElementById('status').textContent = 'Falha ao carregar dashboard: ' + err;
    });
  </script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "AutoSentinelDashboard/0.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

    @property
    def snapshot(self) -> Dict[str, Any]:
        return getattr(self.server, "snapshot", {})  # type: ignore[attr-defined]

    def _send_json(self, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            data = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/api/status":
            self._send_json(self.snapshot)
            return
        if parsed.path == "/api/report/latest":
            self._send_json(self.snapshot.get("latest_report", {}))
            return
        if parsed.path == "/api/reports":
            self._send_json({"reports": self.snapshot.get("recent_reports", [])})
            return
        if parsed.path == "/api/hosts":
            latest = self.snapshot.get("latest_report", {})
            self._send_json({"hosts": latest.get("hosts", [])})
            return
        if parsed.path == "/api/alerts":
            self._send_json({"alerts": self.snapshot.get("monitor_alerts", [])})
            return
        self.send_error(404, "Not Found")


def run_dashboard(host: str = "127.0.0.1", port: int = 8765, log_dir: str | None = None) -> None:
    resolved_log_dir = Path(log_dir).expanduser().resolve() if log_dir else DEFAULT_LOG_DIR.resolve()
    snapshot = build_snapshot(resolved_log_dir)
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    server.snapshot = snapshot  # type: ignore[attr-defined]
    print(f"[dashboard] serving on http://{host}:{port}")
    print(f"[dashboard] log dir: {resolved_log_dir}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AutoSentinel dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--log-dir", default=None)
    args = parser.parse_args(argv)
    run_dashboard(host=args.host, port=args.port, log_dir=args.log_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
