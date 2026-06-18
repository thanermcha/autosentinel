# Plano de evolucao minimalista - AutoSentinel

Data: 2026-06-17

## Diagnostico atual

O AutoSentinel ja entrega valor real em tres frentes: descoberta ativa com `nmap`, observacao passiva com `psutil`/`tshark`, e relatorios Markdown/JSON em `logs/`. O wrapper `scripts/monitoramento_continuo_autosentinel.py` tambem ja oferece uma base boa para execucao continua e deteccao de mudancas entre sessoes.

O maior gargalo hoje nao e falta de funcionalidades. E organizacao de produto:

- `AutoSentinel.py` concentra rede, captura, remoto, mitigacao, relatorio e CLI em um unico arquivo.
- Os relatorios e `.pcap` ocupam muito espaco; `logs/` esta com aproximadamente 13 GB.
- `requirements.txt` tem `psutil` duplicado.
- Nao ha `pyproject.toml`, `setup.py`, manifesto `.desktop`, unidade `systemd` ou estrutura Debian.
- O arquivo `python3 dashboard_server.md` parece rascunho quebrado; nao existe dashboard funcional.
- `.gitignore` ignora `scripts/*.sh`, o que dificulta versionar scripts operacionais que agora fazem parte do produto.
- O parse do `nmap` e feito por texto livre; para produto, XML (`-oX`) e mais estavel.

## Direcao recomendada

Construir primeiro um produto Debian/Ubuntu minimalista e funcional. Depois, evoluir para Flatpak apenas para o dashboard/viewer.

Motivo: o coletor precisa de privilegios de rede, `nmap`, `tshark`, acesso a interfaces e possivelmente `systemd`. Isso combina com pacote `.deb` e servico de sistema. Flatpak e melhor como UI isolada lendo arquivos/export da engine, nao como coletor principal.

## Arquitetura alvo

Estrutura proposta:

```text
autosentinel/
  __init__.py
  cli.py
  config.py
  network.py
  scanner.py
  capture.py
  monitor.py
  remote.py
  reports.py
  dashboard.py
packaging/
  debian/
  systemd/
  desktop/
scripts/
tests/
docs/
```

Comandos CLI alvo:

```bash
autosentinel scan --once
autosentinel monitor --session-seconds 1800
autosentinel dashboard --host 127.0.0.1 --port 8765
autosentinel report latest
```

## Padrao de sistema Linux

Para pacote `.deb`:

```text
/etc/autosentinel/policy.json
/var/lib/autosentinel/baseline.json
/var/log/autosentinel/sentinela_rede_*.json
/var/log/autosentinel/sentinela_rede_*.md
/var/log/autosentinel/*.pcap
/usr/bin/autosentinel
/usr/lib/python3/dist-packages/autosentinel/
```

Unidades `systemd`:

```text
autosentinel-monitor.service
autosentinel-dashboard.service
autosentinel-monitor.timer
```

Dependencias Debian iniciais:

```text
python3
python3-psutil
nmap
tshark
iproute2
```

## Dashboard minimalista

Implementar primeiro com biblioteca padrao do Python (`http.server`) para nao inflar dependencias. O dashboard deve ler os JSONs gerados e servir uma UI estatica simples.

Endpoints iniciais:

```text
GET /api/status
GET /api/reports
GET /api/report/latest
GET /api/hosts
GET /api/alerts
```

Primeira tela:

- status da ultima sessao
- hosts descobertos
- servicos por host
- alertas
- top destinos/processos
- links para Markdown/JSON/PCAP

Sem login na primeira versao se o bind for `127.0.0.1`. Para rede local, adicionar token.

## Otimizacoes tecnicas prioritarias

1. Trocar parse textual do `nmap` por XML com `-oX -`.
2. Criar rotacao/retencao de logs: manter JSON/MD, comprimir ou expirar `.pcap`.
3. Separar relatorio em modulo proprio para remover duplicacao no Markdown inicial/final.
4. Remover duplicidade de `requirements.txt`.
5. Tirar logs gerados do caminho de desenvolvimento e padronizar `--log-dir`.
6. Criar perfis de scan: `light`, `standard`, `intensive`.
7. Preferir SSH por chave para hosts remotos; nao pedir senha em scripts de longa duracao.
8. Criar testes unitarios para parser de relatorios, analise de estado e dashboard API.

## Flatpak

Flatpak deve ser fase 2 e limitado ao dashboard:

- app grafico/local para visualizar relatorios
- permissao de leitura para uma pasta exportada
- sem captura direta de pacotes
- sem `nmap` privilegiado dentro do sandbox

Modelo recomendado:

```text
autosentinel-core: pacote .deb, servico, coleta e relatorios
autosentinel-dashboard: web local no .deb
autosentinel-viewer: Flatpak opcional para visualizar/exportar relatorios
```

## Roadmap curto

### Fase 1 - arrumar base

- criar `pyproject.toml`
- mover codigo para pacote `autosentinel/`
- manter `AutoSentinel.py` como wrapper de compatibilidade
- normalizar `requirements.txt`
- adicionar `--log-dir`, `--config`, `--profile`

### Fase 2 - dashboard

- criar `autosentinel/dashboard.py`
- criar UI estatica minimalista
- ler `monitor_continuo_state.json`, `monitor_continuo_alertas.jsonl` e ultimo `sentinela_rede_*.json`
- adicionar comando `autosentinel dashboard`

### Fase 3 - Debian

- criar `packaging/systemd/*.service`
- criar estrutura Debian minima
- instalar config em `/etc/autosentinel`
- instalar logs em `/var/log/autosentinel`
- documentar instalacao local com `dpkg-buildpackage`

### Fase 4 - multiplataforma

- Ubuntu: mesmo pacote, ajustes de dependencias.
- Windows 10/11: agente remoto via SSH/PowerShell, sem captura local inicialmente.
- macOS 10.13+: agente remoto basico via SSH com `netstat`, `lsof` e `ps`.
- Flatpak: viewer/dashboard, nao coletor privilegiado.

## Proxima tarefa recomendada

Criar uma branch `feature/minimal-dashboard-packaging` e implementar somente:

- `pyproject.toml`
- pacote `autosentinel/` com CLI minima
- dashboard local stdlib lendo relatorios existentes
- ajuste de `requirements.txt`
- documentacao de `.deb` futuro

Esse escopo e pequeno, testavel e prepara o produto sem quebrar o scanner atual.
