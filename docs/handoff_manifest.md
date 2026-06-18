# Handoff Manifest - AutoSentinel + MemorySentinel

Data: 2026-06-17

## Objetivo

Listar de forma curta o que deve ser mantido, o que ja foi transferido para o `Moore/Laptop-63` e o que nao deve ser reenviado por ser pesado, redundante ou gerado em runtime.

## Destino

- `Moore / Laptop-63`
- Caminhos sugeridos:
  - `/home/moore/laptop-63/AutoSentinel`
  - `/home/moore/laptop-63/MemorySentinel`

## Projetos

### AutoSentinel

- Caminho local: `/home/thaner/Projects/AutoSentinel`
- Caminho no Moore: `/home/moore/laptop-63/AutoSentinel`
- Finalidade: analise de rede, monitoramento continuo, relatorios, integracao remota Hermes

### MemorySentinel

- Caminho local: `/home/thaner/Projects/MemorySentinel`
- Caminho no Moore: `/home/moore/laptop-63/MemorySentinel`
- Finalidade: monitoramento de memoria, dashboard leve, utilitarios de saude do sistema

## O que manter no handoff

- codigo fonte
- scripts operacionais
- documentos de arquitetura e operacao
- arquivos de configuracao de exemplo
- manifests e checklists
- imagens, capturas de tela, audio e gravacoes de tela relevantes para analise

## O que nao reenviar

- `logs/`
- `*.pcap`
- `*.pcapng`
- caches pesados e temporarios nao relacionados ao handoff
- `.venv/`
- `__pycache__/`
- caches de Python
- historicos grandes ja espelhados
- saidas geradas em execucao anterior

## AutoSentinel - arquivos principais

- `AutoSentinel.py`
- `pyproject.toml`
- `autosentinel/`
- `profiles/proactive.json`
- `README.md`
- `CHANGELOG.md`
- `INSTALL.md`
- `INTRO.md`
- `USAGE.md`
- `requirements.txt`
- `policy.json`
- `docs/plano_evolucao_minimal_packaging_dashboard.md`
- `docs/relatorio_consolidado_seguranca_autosentinel.md`
- `docs/relatorio_incidente.md`
- `docs/handoff_moore_laptop63.md`
- `docs/handoff_manifest.md`
- `docs/pcap_triage.md`
- `docs/pcap_archive_analysis.md`
- `docs/laptop63_space_cleanup.md`
- `docs/laptop62_session_handoff.md`
- `docs/laptop62_transfer_inventory.md`
- `docs/fan_diagnostic_diff.md`
- `docs/dev_session_archive_checklist.md`
- `docs/moore_laptop62_operation_readme.md`
- `docs/proactive_scan_profile.md`
- `packaging/README.md`
- `packaging/debian/`
- `packaging/flatpak/`
- `packaging/systemd/`
- `scripts/monitoramento_continuo_autosentinel.py`
- `scripts/analyze_pcap_archive.py`
- `scripts/moore_pull_laptop62_sessions.sh`
- `scripts/hermes_remote_probe.sh`
- `scripts/all_night_autosentinel.sh`
- `scripts/nightly_full_supervisor.sh`
- `scripts/remote_probe_loop.sh`
- `scripts/run_standard_night_report.sh`
- `scripts/sync_to_moore.sh`

## MemorySentinel - arquivos principais

- `README.md`
- `HANDOFF_OTIMIZACAO.md`
- `dashboard_server.py`
- `dashboard/index.html`
- `docs/README.md`
- `config/memory-sentinel.env.example`
- `config/system-health-watch.env.example`
- `run-daily-dashboard.sh`
- `run-vps-report.sh`
- `system-health-watch.sh`
- `system-memory-reclaim.sh`
- `system-health-safe-cleanup.sh`
- `connect-vps-manual.sh`
- `restore-vscode-memory-tuning.sh`

## Estrutura de manutencao recomendada

1. manter apenas os fontes e scripts que continuam ativos
2. arquivar logs e capturas fora do repositorio
3. manter um `manifest` curto para cada transferencia
4. documentar a origem de cada pasta antes de mover
5. evitar duplicar grandes artefatos entre `Laptop-62` e `Laptop-63`

## Como analisar capturas `.pcap`

### Ferramentas base

- `Wireshark` para inspecao visual
- `tshark` para linha de comando
- `capinfos` para metadados do arquivo
- `tcpdump` se for necessario filtrar ao vivo

### Sequencia pratica

1. verificar metadados do arquivo
2. identificar quem falou com quem
3. localizar DNS, HTTP, TLS e SMB
4. procurar portas fora do comum
5. correlacionar com horarios e alertas do AutoSentinel

### Comandos uteis

```bash
capinfos arquivo.pcap
tshark -r arquivo.pcap -q -z io,phs
tshark -r arquivo.pcap -Y dns
tshark -r arquivo.pcap -Y http
tshark -r arquivo.pcap -Y tls
tshark -r arquivo.pcap -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0"
```

### Filtros de leitura rapida

- DNS: `dns`
- HTTP: `http`
- TLS/SNI: `tls.handshake.extensions_server_name`
- TCP SYN: `tcp.flags.syn == 1 and tcp.flags.ack == 0`
- Conversas: `tshark -r arquivo.pcap -q -z conv,ip`

### O que procurar

- picos de conexao
- scans de porta
- resolucao DNS estranha
- SNI inesperado
- conexoes curtas e repetidas
- hosts internos falando com destinos novos

## Observacao final

Este manifest existe para que o ambiente local possa descansar e a continuidade ocorra no `Moore/Laptop-63` com foco em evolucao de produto, nao em retrabalho de transferencia.
