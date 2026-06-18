# Proactive Scan Profile

Data: 2026-06-18

## Objetivo

Rodar monitoramento proativo moderado da rede local, detectando:

- novos hosts
- hosts desaparecidos
- novas portas e servicos
- alertas IDS do AutoSentinel
- dominancia anormal de processos desconhecidos
- mudancas relevantes para revisar no dashboard

## Perfil

Arquivo principal:

- `profiles/proactive.json`

Copia empacotavel:

- `autosentinel/profile_data/proactive.json`

Parametros padrao:

- sessao: `1800s`
- pausa: `300s`
- sub-rede extra: `10.0.0.0/24`
- modo intensivo: desativado
- mitigacao real: desativada

## Comandos

### Monitoramento continuo

```bash
sudo autosentinel proactive
```

### Validacao curta

```bash
sudo autosentinel proactive --once --session-seconds 60
```

### Dashboard

```bash
autosentinel dashboard --host 127.0.0.1 --port 8765
```

## Quando usar intensivo

Use `--intensive` somente em janela curta e manual:

```bash
sudo autosentinel scan -- --intensive --extra-subnets 10.0.0.0/24 --max-seconds 1800 --no-open
```

Nao use scan intensivo em loop noturno.

## Saidas

- `logs/sentinela_rede_<timestamp>.json`
- `logs/sentinela_rede_<timestamp>.md`
- `logs/sentinela_rede_<timestamp>_meta.jsonl`
- `logs/monitor_continuo_state.json`
- `logs/monitor_continuo_alertas.jsonl`

## Politica

O perfil assume:

- `dry_run: true`
- `auto_mitigate: false`
- LAN em allowlist
- coleta forense habilitada para alertas

## Criterios de investigacao

Investigar quando aparecer:

- novo host desconhecido
- nova porta em gateway
- SSH/RDP/SMB em host que nao tinha
- servico `telnet`
- novo IoT com portas abertas
- alertas IDS que nao coincidam com scan proprio

