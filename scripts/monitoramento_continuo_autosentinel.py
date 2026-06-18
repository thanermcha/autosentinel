#!/usr/bin/env python3
"""
Wrapper de monitoramento continuo para o AutoSentinel.

Executa o AutoSentinel em janelas de tempo fixas, analisa o JSON gerado em
cada sessao e registra alertas simples de mudanca na LAN.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple


BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"
DEFAULT_STATE_FILE = LOG_DIR / "monitor_continuo_state.json"
DEFAULT_ALERT_LOG = LOG_DIR / "monitor_continuo_alertas.jsonl"
SEVERITY_ORDER = {"ok": 0, "info": 1, "warning": 2, "critical": 3}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def resolve_python() -> str:
    venv_python = BASE_DIR / ".venv" / "bin" / "python"
    if venv_python.exists():
        return str(venv_python)
    return sys.executable


def load_json(path: Path) -> Optional[Dict]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_json(path: Path, data: Dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def append_jsonl(path: Path, data: Dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(data, ensure_ascii=False) + "\n")


def latest_report_path() -> Optional[Path]:
    reports = sorted(LOG_DIR.glob("sentinela_rede_*.json"), key=lambda p: p.stat().st_mtime)
    return reports[-1] if reports else None


def normalize_services(meta: Dict) -> List[str]:
    services = meta.get("services") or []
    return sorted({str(service) for service in services if str(service).strip()})


def build_state_from_report(report_path: Path, report: Dict) -> Dict:
    lan_scan = report.get("lan_vulnerability_scan") or {}
    known_hosts = {}
    for ip, meta in lan_scan.items():
        if not isinstance(meta, dict):
            continue
        known_hosts[str(ip)] = {
            "hostname": str(meta.get("hostname") or ""),
            "vendor": str(meta.get("vendor") or ""),
            "services": normalize_services(meta),
        }

    return {
        "created_at": now_iso(),
        "last_report": str(report_path),
        "last_session_id": report.get("session_id"),
        "known_hosts": known_hosts,
        "history": [],
    }


def load_or_bootstrap_state(state_path: Path) -> Tuple[Dict, Optional[str]]:
    existing = load_json(state_path)
    if existing:
        existing.setdefault("known_hosts", {})
        existing.setdefault("history", [])
        return existing, None

    last_report = latest_report_path()
    if not last_report:
        state = {
            "created_at": now_iso(),
            "last_report": None,
            "last_session_id": None,
            "known_hosts": {},
            "history": [],
        }
        save_json(state_path, state)
        return state, "Estado inicial criado sem relatorio anterior."

    report = load_json(last_report)
    if not report:
        state = {
            "created_at": now_iso(),
            "last_report": None,
            "last_session_id": None,
            "known_hosts": {},
            "history": [],
        }
        save_json(state_path, state)
        return state, "Estado inicial criado, mas o ultimo relatorio JSON nao pode ser lido."

    state = build_state_from_report(last_report, report)
    save_json(state_path, state)
    return state, f"Estado inicial carregado de {last_report.name}."


def choose_report(before: List[Path], run_started_at: float) -> Optional[Path]:
    after = sorted(LOG_DIR.glob("sentinela_rede_*.json"), key=lambda p: p.stat().st_mtime)
    before_set = {str(path.resolve()) for path in before}
    fresh = [path for path in after if str(path.resolve()) not in before_set]
    if fresh:
        return fresh[-1]

    recent = [path for path in after if path.stat().st_mtime >= run_started_at - 2]
    return recent[-1] if recent else None


def effective_severity(current: str, incoming: str) -> str:
    if SEVERITY_ORDER[incoming] > SEVERITY_ORDER[current]:
        return incoming
    return current


def classify_service_risk(service: str) -> str:
    lowered = service.lower()
    if "telnet" in lowered:
        return "critical"
    if "ms-wbt-server" in lowered or "rdp" in lowered or "vnc" in lowered:
        return "warning"
    return "info"


def analyze_report(report_path: Path, report: Dict, state: Dict, args: argparse.Namespace) -> Dict:
    severity = "ok"
    findings: List[Dict[str, str]] = []

    lan_scan = report.get("lan_vulnerability_scan") or {}
    known_hosts = state.get("known_hosts") or {}

    current_hosts = set(str(ip) for ip in lan_scan.keys())
    previous_hosts = set(str(ip) for ip in known_hosts.keys())
    new_hosts = sorted(current_hosts - previous_hosts)
    missing_hosts = sorted(previous_hosts - current_hosts)

    if new_hosts:
        severity = effective_severity(severity, "warning")
        findings.append(
            {
                "level": "warning",
                "kind": "new_lan_hosts",
                "message": f"Novo(s) host(s) LAN detectado(s): {', '.join(new_hosts)}",
            }
        )

    for ip in sorted(current_hosts):
        meta = lan_scan.get(ip) or {}
        current_services = set(normalize_services(meta))
        previous_services = set(known_hosts.get(ip, {}).get("services") or [])
        added = sorted(current_services - previous_services)
        if not added:
            continue

        host_level = "warning"
        for service in added:
            host_level = effective_severity(host_level, classify_service_risk(service))

        severity = effective_severity(severity, host_level)
        findings.append(
            {
                "level": host_level,
                "kind": "new_services",
                "message": f"Novos servicos em {ip}: {', '.join(added)}",
            }
        )

    alerts = report.get("alerts") or []
    if alerts:
        severity = effective_severity(severity, "critical")
        findings.append(
            {
                "level": "critical",
                "kind": "ids_alerts",
                "message": f"AutoSentinel registrou {len(alerts)} alerta(s) heuristico(s).",
            }
        )

    process_top = report.get("traffic_enrichment", {}).get("process_top") or []
    process_counts = {}
    for item in process_top:
        if not isinstance(item, list) or len(item) != 2:
            continue
        name = str(item[0])
        try:
            count = int(item[1])
        except (TypeError, ValueError):
            continue
        process_counts[name] = count

    unknown_count = process_counts.get("desconhecido", 0)
    total_top = sum(process_counts.values())
    if total_top > 0:
        unknown_ratio = unknown_count / total_top
        if unknown_count >= args.unknown_process_threshold and unknown_ratio >= args.unknown_process_ratio:
            severity = effective_severity(severity, "warning")
            findings.append(
                {
                    "level": "warning",
                    "kind": "unknown_process_dominance",
                    "message": (
                        "Processo 'desconhecido' domina a amostragem local: "
                        f"{unknown_count} eventos ({unknown_ratio:.1%} do top observado)."
                    ),
                }
            )

    top_exposed_hosts = []
    for ip, meta in lan_scan.items():
        services = normalize_services(meta or {})
        if services:
            top_exposed_hosts.append(
                {
                    "ip": str(ip),
                    "hostname": str((meta or {}).get("hostname") or ""),
                    "service_count": len(services),
                }
            )
    top_exposed_hosts.sort(key=lambda item: item["service_count"], reverse=True)

    summary = {
        "report_path": str(report_path),
        "session_id": report.get("session_id"),
        "time": report.get("end_time") or report.get("start_time") or now_iso(),
        "severity": severity,
        "alerts_count": len(alerts),
        "lan_hosts_count": len(current_hosts),
        "new_hosts": new_hosts,
        "missing_hosts": missing_hosts,
        "top_exposed_hosts": top_exposed_hosts[:5],
        "findings": findings,
    }
    return summary


def update_state_from_report(state: Dict, report_path: Path, report: Dict, summary: Dict) -> Dict:
    new_state = build_state_from_report(report_path, report)
    history = list(state.get("history") or [])
    history.append(
        {
            "time": summary.get("time"),
            "session_id": summary.get("session_id"),
            "report_path": summary.get("report_path"),
            "severity": summary.get("severity"),
            "alerts_count": summary.get("alerts_count"),
            "lan_hosts_count": summary.get("lan_hosts_count"),
        }
    )
    new_state["history"] = history[-100:]
    return new_state


def build_autosentinel_command(args: argparse.Namespace) -> List[str]:
    cmd = [
        args.python,
        args.autosentinel,
        "--no-open",
        "--max-seconds",
        str(args.session_seconds),
        "--baseline",
        args.baseline,
    ]

    if not args.live:
        cmd.append("--dry-run")
    if args.intensive:
        cmd.append("--intensive")
    if args.extra_subnets:
        cmd.extend(["--extra-subnets", *args.extra_subnets])
    if args.target:
        cmd.extend(["--target", *args.target])

    passthrough = list(args.autosentinel_args or [])
    if passthrough[:1] == ["--"]:
        passthrough = passthrough[1:]
    cmd.extend(passthrough)
    return cmd


def run_autosentinel_once(args: argparse.Namespace) -> Tuple[int, Optional[Path]]:
    before = sorted(LOG_DIR.glob("sentinela_rede_*.json"), key=lambda p: p.stat().st_mtime)
    run_started_at = time.time()
    cmd = build_autosentinel_command(args)

    print(f"[{now_iso()}] Iniciando AutoSentinel: {shlex.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(BASE_DIR))
    report_path = choose_report(before, run_started_at)
    return proc.returncode, report_path


def print_summary(summary: Dict) -> None:
    print(
        f"[{summary['time']}] status={summary['severity']} "
        f"hosts_lan={summary['lan_hosts_count']} alerts={summary['alerts_count']} "
        f"relatorio={Path(summary['report_path']).name}"
    )

    findings = summary.get("findings") or []
    if findings:
        for finding in findings:
            print(f"  - [{finding['level']}] {finding['message']}")
    else:
        exposed = summary.get("top_exposed_hosts") or []
        if exposed:
            compact = ", ".join(
                f"{item['ip']}:{item['service_count']}" for item in exposed
            )
            print(f"  - Sem mudancas relevantes. Hosts expostos conhecidos: {compact}")
        else:
            print("  - Sem mudancas relevantes e sem hosts LAN com servicos expostos.")


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Executa o AutoSentinel em loop e registra mudancas relevantes entre sessoes."
    )
    ap.add_argument("--python", default=resolve_python(), help="Interpretador Python para chamar o AutoSentinel")
    ap.add_argument("--autosentinel", default=str(BASE_DIR / "AutoSentinel.py"), help="Caminho do AutoSentinel.py")
    ap.add_argument("--session-seconds", type=int, default=1800, help="Duracao de cada sessao do AutoSentinel")
    ap.add_argument("--pause-seconds", type=int, default=60, help="Intervalo entre uma sessao e outra")
    ap.add_argument("--baseline", default=str(LOG_DIR / "baseline.json"), help="Caminho do baseline usado pelo AutoSentinel")
    ap.add_argument("--state-file", default=str(DEFAULT_STATE_FILE), help="Arquivo JSON com o estado do monitor continuo")
    ap.add_argument("--alert-log", default=str(DEFAULT_ALERT_LOG), help="Arquivo JSONL para historico de alertas")
    ap.add_argument("--live", action="store_true",
                    help="Nao adiciona --dry-run ao AutoSentinel. Use apenas se a policy estiver revisada.")
    ap.add_argument("--once", action="store_true", help="Executa apenas um ciclo")
    ap.add_argument("--intensive", action="store_true", help="Repasse para o AutoSentinel no modo intensivo")
    ap.add_argument("--extra-subnets", nargs="*", default=[], help="Sub-redes adicionais para repassar ao AutoSentinel")
    ap.add_argument("--target", nargs="*", default=[], help="Alvo(s) customizados para repassar ao AutoSentinel")
    ap.add_argument("--unknown-process-threshold", type=int, default=500,
                    help="Minimo de eventos para alertar quando 'desconhecido' domina o trafego local")
    ap.add_argument("--unknown-process-ratio", type=float, default=0.25,
                    help="Percentual minimo do top de processos para disparar alerta de 'desconhecido'")
    ap.add_argument("autosentinel_args", nargs=argparse.REMAINDER,
                    help="Argumentos extras para o AutoSentinel. Use -- para separar.")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    LOG_DIR.mkdir(exist_ok=True)

    if os.geteuid() != 0:
        print("[!] Aviso: execute com sudo para obter nmap/tshark completos. Sem isso, o AutoSentinel pode falhar.")

    state_path = Path(args.state_file).expanduser().resolve()
    alert_log = Path(args.alert_log).expanduser().resolve()

    state, bootstrap_message = load_or_bootstrap_state(state_path)
    if bootstrap_message:
        print(f"[{now_iso()}] {bootstrap_message}")

    try:
        while True:
            returncode, report_path = run_autosentinel_once(args)
            if returncode != 0:
                print(f"[{now_iso()}] AutoSentinel terminou com codigo {returncode}.")

            if not report_path:
                entry = {
                    "time": now_iso(),
                    "severity": "critical",
                    "kind": "missing_report",
                    "message": "Nenhum relatorio JSON novo foi encontrado apos a execucao.",
                }
                append_jsonl(alert_log, entry)
                print(f"[{entry['time']}] status=critical relatorio=ausente")
                print(f"  - [critical] {entry['message']}")
            else:
                report = load_json(report_path)
                if not report:
                    entry = {
                        "time": now_iso(),
                        "severity": "critical",
                        "kind": "invalid_report",
                        "message": f"Nao foi possivel ler o relatorio {report_path.name}.",
                    }
                    append_jsonl(alert_log, entry)
                    print(f"[{entry['time']}] status=critical relatorio={report_path.name}")
                    print(f"  - [critical] {entry['message']}")
                else:
                    summary = analyze_report(report_path, report, state, args)
                    append_jsonl(alert_log, summary)
                    print_summary(summary)
                    state = update_state_from_report(state, report_path, report, summary)
                    save_json(state_path, state)

            if args.once:
                break

            print(f"[{now_iso()}] Aguardando {args.pause_seconds}s para a proxima sessao...")
            time.sleep(args.pause_seconds)
    except KeyboardInterrupt:
        print(f"\n[{now_iso()}] Monitoramento continuo interrompido pelo usuario.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
