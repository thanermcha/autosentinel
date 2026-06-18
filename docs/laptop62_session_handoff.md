# Laptop-62 Session Handoff

Data: 2026-06-17

## Objetivo

Preservar e mover para o `Moore` o historico de trabalho desta maquina, tratada daqui para frente como `Laptop-62`, para evitar confusao com `Laptop-63`.

## O que entra no handoff

### Codex

- `~/.codex`
  - historico
  - indice de sessoes
  - logs
  - shell snapshots
  - config local
  - state databases

### Cursor

- `~/.cursor`
- `~/.cursor-server`
- `~/.config/Cursor`
- `~/.config/Code`
- `~/.local/share/cursor-agent`
- `~/.vscode-server`
- `~/cursor`
- `~/cursor-cli-config`
- `~/cursor-clio`
- `~/cursor-new.sh`
- `~/update-cursor.sh`
- workspaces e projetos Cursor espalhados em:
  - `~/.cursor/projects`
  - `~/.config/Cursor/Workspaces`
  - `~/.config/Code/Workspaces`

### Antigravity

- `~/.antigravity`
- `~/.config/Antigravity`
- `~/.gemini`
- `~/.config/warp-terminal`
- `~/.local/state/warp-terminal`

### Ollama / OpenClaw

- `~/.ollama`
- `~/.openclaw`

### Copilot / Profiles

- `~/.vscode/extensions/github.copilot-chat-0.37.9`
- `~/.config/Code/CachedExtensionVSIXs/github.copilot-1.388.0`
- `~/.config/Code/CachedExtensionVSIXs/github.copilot-chat-0.37.9`
- `~/.config/Code/User`
- `~/.config/Cursor/User`
- `~/.config/Antigravity/CachedProfilesData`
- `~/.config/Code/CachedProfilesData`
- `~/.config/Cursor/CachedProfilesData`
- `~/.cursor-server/data/CachedProfilesData`
- `~/.vscode-server/data/CachedProfilesData`
- `~/.config/google-chrome`
- `~/.mozilla/firefox`
- `~/.config/wireshark/profiles`

### Waydroid / apptv

- `~/.config/apptv`
- `~/.local/share/waydroid`
- `~/Waydroid`
- `~/apptv`
- `~/apptv-artifacts`

### Projetos principais

- `~/Projects/AutoSentinel`
- `~/Projects/MemorySentinel`

### Documentos e notas de sessao

- arquivos `cursor*` em `~/Documentos`, `~/Downloads` e `~/Público` quando forem notas de operacao ou handoff

## O que nao precisa virar peso no Moore

- caches temporarios
- `__pycache__/`
- `node_modules/`
- `dist/`
- `build/`
- `logs/`
- `*.pcap`
- `*.pcapng`
- artefatos gerados de execucao

## Checklist de execucao a partir do Moore

1. entrar no `Moore`
2. abrir uma shell limpa
3. preparar o destino local:

```bash
mkdir -p "$HOME/laptop-62"
```

4. rodar o pull das sessoes e workspaces:

```bash
cd ~/Projects/AutoSentinel
./scripts/moore_pull_laptop62_sessions.sh
```

> Importante: este comando deve ser executado no `Moore`, porque o snapshot e gravado no `HOME` do host que roda o script.

5. revisar o snapshot criado em:

```text
$HOME/laptop-62/_laptop62_handoff_<timestamp>/
```

6. validar os arquivos copiados:

```bash
find "$HOME/laptop-62"/_laptop62_handoff_* -maxdepth 3 -type f | sort | sed -n '1,200p'
```

7. opcionalmente consolidar em um repositorio Git local no Moore:

```bash
cd "$HOME/laptop-62/_laptop62_handoff_<timestamp>"
git init
git config user.name "Thaner Maia"
git config user.email "thaner@localhost"
git add -A
git commit -m "Handoff Laptop-62 session state"
```

8. deixar o laptop em repouso depois da validacao.

## SSH a partir do Moore

Use o nome da maquina:

```bash
ssh thaner@192.168.15.6
```

Se precisar copiar primeiro o script ou confirmar conectividade:

```bash
ssh thaner@192.168.15.6 'hostname; pwd'
```

Se preferir rodar a copia em uma etapa unica:

```bash
ssh thaner@192.168.15.6 'cd ~/Projects/AutoSentinel && ./scripts/moore_pull_laptop62_sessions.sh'
```

## Observacao sobre `jules`

Nao foi encontrado um diretorio local claramente identificado como `jules` neste host. Se existir outro caminho fora do inventario atual, ele deve ser acrescentado manualmente ao snapshot.

## Saida esperada

Ao final, o Moore deve ter:

- um snapshot com os historicos de sessao
- os workspaces e configs de IDE/agents
- os projetos `AutoSentinel` e `MemorySentinel`
- um ponto unico de referencia para continuidade

Depois disso, este notebook pode ficar em modo repouso com o minimo de atividade.
