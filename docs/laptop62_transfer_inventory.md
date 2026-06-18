# Laptop-62 Transfer Inventory

Data: 2026-06-17

## Objetivo

Consolidar:

- o que deve ser preservado no `Moore`
- quais origens desta maquina ja foram transferidas e para onde
- quais copias remotas parecem redundantes e podem virar candidatas a exclusao da nuvem

## Preservacao adicional recomendada no Moore

### Sessao e agente

- `~/.codex`
- `~/.cursor`
- `~/.cursor-server`
- `~/.config/Cursor`
- `~/.config/Code`
- `~/.config/Antigravity`
- `~/.antigravity`
- `~/.gemini`
- `~/.ollama`
- `~/.openclaw`
- `~/.config/warp-terminal`
- `~/.local/state/warp-terminal`
- `~/.local/share/cursor-agent`
- `~/.vscode-server`

### Credenciais e identidade local

- `~/.ssh`
- `~/.gnupg`
- `~/.pki`
- `~/.config/rclone`
- `~/.mcp-auth`
- `~/.docker`
- `~/.anydesk`

### Dotfiles e contexto de shell

- `~/.bashrc`
- `~/.bash_logout`
- `~/.profile`
- `~/.gitconfig`
- `~/.npmrc`
- `~/.bash_history` como referencia historica, se nao houver restricao de privacidade

### Perfis e UI

- `~/.config/google-chrome`
- `~/.mozilla/firefox`
- `~/.config/wireshark/profiles`
- `~/.config/apptv`

### Waydroid / AppTV

- `~/.local/share/waydroid`
- `~/Waydroid`
- `~/apptv`
- `~/apptv-artifacts`

### Projetos principais

- `~/Projects/AutoSentinel`
- `~/Projects/MemorySentinel`

### Volumosos mas uteis

- `~/.npm`
- `~/.npm-global`
- `~/.vscode-server`
- `~/.local/share/cursor-agent`

Esses diretórios são bons candidatos se a meta for evitar reconstrução de tooling, mas não são obrigatórios para preservar a continuidade mínima do ambiente.

## Inventario de origem -> destino

| Origem | Destino | Status |
|---|---|---|
| `~/Projects/AutoSentinel` | `/home/moore/laptop-63/AutoSentinel` | Ja espelhado / manter |
| `~/Projects/MemorySentinel` | `/home/moore/laptop-63/MemorySentinel` | Ja espelhado / manter |
| `~/.codex` | `/home/moore/laptop-62/_laptop62_handoff_<timestamp>/home/thaner/.codex` | Em handoff |
| `~/.cursor`, `~/.cursor-server`, `~/.config/Cursor`, `~/.config/Code` | `/home/moore/laptop-62/_laptop62_handoff_<timestamp>/home/thaner/...` | Em handoff |
| `~/.config/Antigravity`, `~/.antigravity`, `~/.gemini`, `~/.ollama`, `~/.openclaw` | `/home/moore/laptop-62/_laptop62_handoff_<timestamp>/home/thaner/...` | Em handoff |
| `~/.config/warp-terminal`, `~/.local/state/warp-terminal` | `/home/moore/laptop-62/_laptop62_handoff_<timestamp>/home/thaner/...` | Em handoff |
| `~/.ssh`, `~/.gnupg`, `~/.pki`, `~/.config/rclone`, `~/.mcp-auth`, `~/.docker`, `~/.anydesk` | `/home/moore/laptop-62/_laptop62_handoff_<timestamp>/home/thaner/...` | Em handoff / sensivel |
| `~/cursor*`, `~/update-cursor.sh` | `/home/moore/laptop-62/_laptop62_handoff_<timestamp>/home/thaner/...` | Em handoff |
| `~/apptv`, `~/apptv-artifacts`, `~/Waydroid`, `~/.config/apptv`, `~/.local/share/waydroid` | `/home/moore/laptop-62/_laptop62_handoff_<timestamp>/home/thaner/...` | Em handoff |
| `~/labs/` | `chagas-labs:labs-from-laptop/` | Transferido anteriormente |
| `~/labs/` | `maia-lan:labs-from-laptop-62/` | Transferido anteriormente |
| `~/Projects/` | `maia-lan:backup-from-laptop-62/Projects/` | Transferido anteriormente |
| `~/email-approval/` | `maia-lan:backup-from-laptop-62/email-approval/` | Transferido anteriormente |
| `~/Gcloud/` | `maia-lan:backup-from-laptop-62/Gcloud/` | Transferido anteriormente |
| `~/Smart-Content-PHP/` | `maia-lan:backup-from-laptop-62/Smart-Content-PHP/` | Transferido anteriormente |

## Candidatos a limpeza na nuvem

### Mais provaveis

1. `maia-lan:backup-from-laptop-62/Projects/`
2. `maia-lan:backup-from-laptop-62/email-approval/`
3. `maia-lan:backup-from-laptop-62/Gcloud/`
4. `maia-lan:backup-from-laptop-62/Smart-Content-PHP/`

Esses destinos parecem ser backups de estado antigo e podem virar redundantes se o `Moore` passar a ser a copia de trabalho principal.

### Redundancia de labs

1. `chagas-labs:labs-from-laptop/`
2. `maia-lan:labs-from-laptop-62/`

Se ambos carregarem o mesmo estado dos labs, vale manter apenas o destino canonico escolhido.

### Logs de rclone e transferencias

Arquivos locais que podem ser preservados apenas como trilha, nao como dado de negocio:

- `~/rclone-laptop-63.log`
- `~/labs-rclone.log`
- `~/labs-rclone-sudo.log`
- `~/labs-rclone.stdout`
- `~/labs-rclone-sudo.stdout`
- `~/labs-to-chagas-rclone.stdout`
- `~/labs-to-maia-rclone.stdout`
- `~/rest-to-maia-rclone.stdout`

Se o objetivo for reduzir ruído, mantenha apenas um log final por campanha e descarte os intermediarios duplicados depois de validar checksum.

## Itens que parecem faltar e valem a pena preservar no Moore

- `~/cursor-cli-config`
- `~/cursor-clio`
- `~/cursor-new.sh`
- `~/update-cursor.sh`
- `~/Documentos` e `~/Downloads` com notas `cursor*` e screenshots que documentam fluxo operacional
- `~/SSH-History`
- `~/history-laptop.md`
- `~/hardinfo2_report.html`
- `docs/fan_diagnostic_diff.md`
- `~/forensics`

## Regra pratica

1. preservar primeiro tudo que permite reconstruir o ambiente e a identidade local
2. manter o espelho de AutoSentinel e MemorySentinel no Moore
3. manter o snapshot de `Laptop-62` com os agentes e workspaces
4. só depois remover redundancias remotas e logs duplicados

## Observacao

Como ha varias copias externas e rclone logs parciais, qualquer exclusao de nuvem deve ser feita depois de confirmar:

- checksum
- ultimo uso
- destino canonico
- se o Moore ja virou a copia principal
