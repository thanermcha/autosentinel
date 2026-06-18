# Handoff para Moore / Laptop-63

Data: 2026-06-17

## Objetivo

Consolidar os projetos que precisam continuar no host `Moore` identificado como `Laptop-63`, sem reenviar arquivos pesados que ja foram transferidos e espelhados no Dropbox com `rclone`.

Escopo:

- manter apenas o necessario para continuidade de desenvolvimento
- evitar reenviar `logs/`, caches, ambientes virtuais e artefatos gerados
- registrar caminhos sugeridos para manutencao posterior

## Resumo executivo

Os dois projetos relevantes nesta maquina sao:

1. `AutoSentinel`
2. `MemorySentinel`

Os dois ja foram copiados para o `Moore` em:

- `/home/moore/laptop-63/AutoSentinel`
- `/home/moore/laptop-63/MemorySentinel`

Os dados volumosos ja nao precisam ser reenviados:

- `logs/`
- `.venv/`
- `__pycache__/`
- historicos e backups locais
- capturas e relatrios grandes

## Inventario da maquina local

### Projetos presentes em `/home/thaner/Projects`

- `/home/thaner/Projects/AutoSentinel`
- `/home/thaner/Projects/MemorySentinel`

Nao ha outros repositorios de produto relevantes neste nivel.

## Projeto 1: AutoSentinel

### Caminho local

- `/home/thaner/Projects/AutoSentinel`

### Caminho sugerido no Moore

- `/home/moore/laptop-63/AutoSentinel`

### Finalidade

Coleta e analise de rede com:

- descoberta ativa com `nmap`
- observacao passiva com `psutil` e `tshark`
- relatorios Markdown/JSON
- scripts de monitoramento continuo
- integracao com o agente Hermes via SSH

### Diretorio raiz: inventario resumido

```text
AutoSentinel/
  .agents/
  .git/
  .venv/
  __pycache__/
  docs/
  logs/
  scripts/
  .codex
  .gitignore
  Analysing_Network_activity
  AutoSentinel.py
  CHANGELOG.md
  INSTALL.md
  INTRO.md
  MemorySentinel.code-workspace
  README.md
  USAGE.md
  codex-AutoSentinel.py
  policy.json
  python3 dashboard_server.md
  requirements.txt
  scripts.code-workspace
```

### Documentos principais

- `/home/thaner/Projects/AutoSentinel/README.md`
- `/home/thaner/Projects/AutoSentinel/CHANGELOG.md`
- `/home/thaner/Projects/AutoSentinel/INSTALL.md`
- `/home/thaner/Projects/AutoSentinel/INTRO.md`
- `/home/thaner/Projects/AutoSentinel/USAGE.md`
- `/home/thaner/Projects/AutoSentinel/docs/plano_evolucao_minimal_packaging_dashboard.md`
- `/home/thaner/Projects/AutoSentinel/docs/relatorio_consolidado_seguranca_autosentinel.md`
- `/home/thaner/Projects/AutoSentinel/docs/relatorio_incidente.md`
- `/home/thaner/Projects/AutoSentinel/docs/handoff_moore_laptop63.md`

### Scripts principais

```text
scripts/all_night_autosentinel.sh
scripts/atualizar_plugins_wp_seguro.sh
scripts/backup_servidor.sh
scripts/comandos_ufw_servidor.sh
scripts/comparar_regras_ufw.sh
scripts/configurar_sudo_ufw.sh
scripts/corrigir_ssh_ufw.sh
scripts/corrigir_wp_filesystem.sh
scripts/diagnostico_bloqueio_ssh.sh
scripts/healthcheck_servidor.sh
scripts/hermes_remote_probe.sh
scripts/init-autosentinel.sh
scripts/investigar_ufw.sh
scripts/limpar_logs_disco.sh
scripts/manter_tunel_ssh.sh
scripts/migrar_pm2_usuario.sh
scripts/monitor_disco.sh
scripts/monitoramento_continuo_autosentinel.py
scripts/nightly_autosentinel_supervisor.sh
scripts/nightly_full_supervisor.sh
scripts/remote_probe_loop.sh
scripts/run_standard_night_report.sh
scripts/seguranca_phpmyadmin.sh
scripts/tm_verificar_ip_bloqueado.sh
scripts/verificar_ip_bloqueado.sh
```

### Pontos de manutencao

- `AutoSentinel.py` ainda e o entrypoint principal.
- `scripts/monitoramento_continuo_autosentinel.py` e o loop de vigilancia.
- `scripts/hermes_remote_probe.sh` faz o probe remoto interativo.
- `scripts/all_night_autosentinel.sh` e o supervisor noturno mais completo.
- `logs/` deve ficar fora da copia cotidiana, por volume.
- `scripts/*.sh` estao ignorados pelo `.gitignore`; se quiser versionar esses scripts depois, sera preciso revisar essa regra.

### Itens que nao devem ser reenviados

- `logs/`
- `.venv/`
- `__pycache__/`
- relatrios `.pcap`
- saidas de execucao antiga

## Projeto 2: MemorySentinel

### Caminho local

- `/home/thaner/Projects/MemorySentinel`

### Caminho sugerido no Moore

- `/home/moore/laptop-63/MemorySentinel`

### Finalidade

Ferramentas de monitoramento de memoria, dashboard local e utilitarios de saneamento/recuperacao de estado.

### Diretorio raiz: inventario resumido

```text
MemorySentinel/
  .git/
  .memory-sentinel-state/
  __pycache__/
  actions/
  archive/
  config/
  dashboard/
  docs/
  history/
  scripts/
  systemd/
  .gitignore
  HANDOFF_OTIMIZACAO.md
  README.md
  connect-vps-manual.sh
  dashboard_server.py
  restore-vscode-memory-tuning.sh
  run-daily-dashboard.sh
  run-vps-report.sh
  system-health-action-example.sh
  system-health-safe-cleanup.sh
  system-health-watch.sh
  system-memory-reclaim.sh
```

### Documentos e configs principais

- `/home/thaner/Projects/MemorySentinel/README.md`
- `/home/thaner/Projects/MemorySentinel/HANDOFF_OTIMIZACAO.md`
- `/home/thaner/Projects/MemorySentinel/docs/README.md`
- `/home/thaner/Projects/MemorySentinel/config/memory-sentinel.env.example`
- `/home/thaner/Projects/MemorySentinel/config/system-health-watch.env.example`
- `/home/thaner/Projects/MemorySentinel/dashboard/index.html`
- `/home/thaner/Projects/MemorySentinel/dashboard_server.py`

### Scripts principais

```text
connect-vps-manual.sh
restore-vscode-memory-tuning.sh
run-daily-dashboard.sh
run-vps-report.sh
scripts/init-memorysentinel.sh
scripts/install-user-units.sh
scripts/network-analytics.md
system-health-action-example.sh
system-health-safe-cleanup.sh
system-health-watch.sh
system-memory-reclaim.sh
```

### Pontos de manutencao

- o estado local usa `.memory-sentinel-state/` e deve ser preservado apenas se estiver ativo no Moore
- `history/` e `docs/history` tendem a crescer e podem ser tratados como arquivo historico
- `dashboard_server.py` parece ser o caminho direto para evolucao do dashboard
- `systemd/` e o caminho natural para servicos futuros

### Itens que nao devem ser reenviados

- `.memory-sentinel-state/`
- `history/` se ja estiver espelhado
- `__pycache__/`
- ambientes virtuais

## Repositorios

### AutoSentinel

- repositorio local: `/home/thaner/Projects/AutoSentinel`
- repositorio no Moore: `/home/moore/laptop-63/AutoSentinel`
- objetivo: evoluir para pacote minimalista com dashboard e distribuicao posterior

### MemorySentinel

- repositorio local: `/home/thaner/Projects/MemorySentinel`
- repositorio no Moore: `/home/moore/laptop-63/MemorySentinel`
- objetivo: manter o stack de memoria/health checks e dashboard leve

## Caminho recomendado para manutencao posterior

### No Moore

Use estes pontos de entrada:

- `/home/moore/laptop-63/AutoSentinel`
- `/home/moore/laptop-63/MemorySentinel`

### Convencao para atualizacoes futuras

Atualize apenas:

- codigo fonte
- scripts operacionais que mudaram
- docs de operacao
- configuracoes de exemplo

Nao reenviar:

- logs
- pacotes
- caches
- ambientes virtuais
- capturas grandes

### Se for versionar depois

1. criar branch por feature
2. manter `main`/`master` como referencia estavel
3. separar pacote, dashboard e integracao remota
4. evitar commitar saida gerada

## Observacao final

O host local pode ficar em descanso apos esse handoff. A continuidade deve ocorrer no `Moore/Laptop-63`, com os dois projetos ja copiados e os artefatos pesados mantidos fora do fluxo cotidiano.
