# Manager — AutoSentinel + MemorySentinel (procedimento unificado)

Este documento descreve o papel do `AutoSentinel` dentro do fluxo unificado com o `MemorySentinel`.

## O que o AutoSentinel entrega

- **Visibilidade de LAN**: hosts ativos, portas/serviços abertos (nmap)
- **Monitoramento passivo**: conexões e atribuição por processo (psutil)
- **Evidências**:
  - `logs/sentinela_rede_<ts>.md` (leitura humana)
  - `logs/sentinela_rede_<ts>.json` (estrutura para integração/dashboards)
  - `logs/sentinela_rede_<ts>_meta.jsonl` (metadados DNS/SNI/HTTP Host)
  - `logs/*.pcap` (quando habilitado e disponível)
- **Política conservadora**: `policy.json` (dry-run por padrão, sem mitigação automática)

## O que fica no MemorySentinel

- Dashboard local (host health) + ingest do último `sentinela_rede_*.json` para sumarização.
- Monitor de sobrecarga e ações leves de estabilização do host.

## Fluxo recomendado

### Rotina “normal”

1) Subir o dashboard do `MemorySentinel`.
2) Rodar o AutoSentinel sob demanda (ou em janelas curtas) e deixar os relatórios em `logs/`.
3) O dashboard passa a exibir o **resumo** (última sessão + histórico recente) automaticamente.

### Rotina em incidente

1) Estabilizar o host (MemorySentinel).
2) Rodar AutoSentinel com forense e, se necessário, baseline/diff.
3) Se decidir por mitigação automática, começar em `--dry-run`.

## Script de inicialização

Use:

- `scripts/init-autosentinel.sh`

Ele prepara um `.venv`, instala dependências Python e imprime os próximos passos (incluindo como rodar com `sudo` quando necessário).

