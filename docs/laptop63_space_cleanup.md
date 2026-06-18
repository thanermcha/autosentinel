# Laptop-63 - Analise de limpeza imediata

Data: 2026-06-17

## Resumo

O maior consumo de espaco esta em `AutoSentinel/logs`. Os maiores candidatos a exclusao sao artefatos gerados:

- capturas `.pcap`
- metadados `.jsonl`
- relatorios antigos `.md`/`.json`
- pastas de incidentes geradas automaticamente

Os demais itens relevantes (`.venv`, `MemorySentinel/history`, `.memory-sentinel-state`) sao pequenos e nao resolvem o problema de forma material.

## Maiores arquivos candidatos a exclusao

### 1. Capturas `.pcap` muito grandes

Principais candidatos:

- `logs/sentinela_rede_20251221_181928.pcap` - 5.0 GiB
- `logs/sentinela_rede_20260128_163905.pcap` - 3.2 GiB
- `logs/sentinela_rede_20251231_173319.pcap` - 3.0 GiB
- `logs/sentinela_rede_20260120_033720.pcap` - 267 MiB
- `logs/sentinela_rede_20260424_191840.pcap` - 163 MiB
- `logs/sentinela_rede_20260312_122642.pcap` - 143 MiB
- `logs/sentinela_rede_20251231_043002.pcap` - 97 MiB
- `logs/sentinela_rede_20251231_114446.pcap` - 63 MiB
- `logs/sentinela_rede_20251215_101641.pcap` - 50 MiB

Impacto estimado: altissimo. So os tres primeiros passam de 11 GiB somados.

### 2. Metadados extensos de captura

Arquivos grandes, mas menores que `.pcap`:

- `logs/sentinela_rede_20260421_083931_meta.jsonl` - 48 MiB
- `logs/sentinela_rede_20260617_005459_meta.jsonl` - 3.8 MiB
- `logs/sentinela_rede_20260128_163905_meta.jsonl` - 3.7 MiB
- `logs/sentinela_rede_20260120_033720_meta.jsonl` - 3.1 MiB
- `logs/sentinela_rede_20260324_194013_meta.jsonl` - 3.0 MiB
- `logs/sentinela_rede_20260430_124813_meta.jsonl` - 3.0 MiB

Impacto estimado: medio. Ajuda, mas nao substitui a remocao das capturas.

### 3. Incidentes gerados automaticamente

Exemplos:

- `logs/incidents/*/incident.json`
- varias pastas com 240-275 KiB por incidente

Impacto estimado: baixo a medio. Bom para limpeza complementar, mas nao principal.

### 4. Relatorios antigos `.md`/`.json`

Grande volume de arquivos, mas cada um e pequeno. So vale limpar em lote depois das capturas.

Impacto estimado: baixo individualmente, medio em massa.

## Itens que nao resolvem o problema de espaco

- `/home/thaner/Projects/AutoSentinel/.venv` - cerca de 14 MiB
- `/home/thaner/Projects/MemorySentinel/.memory-sentinel-state` - cerca de 152 KiB
- `/home/thaner/Projects/MemorySentinel/history` - cerca de 8 KiB

Esses itens podem ser mantidos sem impacto relevante no espaco.

## Ordem recomendada de limpeza

1. remover `.pcap` antigos muito grandes
2. remover `*_meta.jsonl` antigos e nao essenciais
3. remover `logs/incidents/` antigos
4. remover relatorios antigos `*.md` e `*.json`
5. opcionalmente compactar ou arquivar o que precisa ficar historico

## Corte rapido sugerido

Se a meta for liberar espaco imediato sem risco, priorizar:

- manter apenas o ultimo ou os dois ultimos `.pcap`
- manter os ultimos relatórios tecnicos
- remover o resto do histórico bruto

## Observacao

Em um host de trabalho como o `Laptop-63`, faz mais sentido manter os fontes em `AutoSentinel/` e `MemorySentinel/` e mover toda a massa de captura para fora da arvore ativa, idealmente para um arquivo externo ou armazenamento sincronizado.
