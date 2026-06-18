# Moore Laptop-62 Operation README

Data: 2026-06-17

## Objetivo

Manter o `Moore` como ponto principal de continuidade para o ambiente que veio do `Laptop-62`, com revisao, arquivamento e manutencao por projeto.

## Referencia de sessao para retomada

Como a interface nao expõe um numero numerico fixo de sessao, use esta referencia de retomada no handoff:

- `Codex-Laptop62-Handoff-2026-06-17`

Se precisar retomar depois, informe esse identificador junto com:

- `Laptop-62`
- `Moore / Laptop-63`
- caminho de trabalho: `$HOME/laptop-62`

## Estrutura de trabalho

Use esta ordem:

1. receber o snapshot
2. validar o inventario
3. separar por projeto
4. arquivar historico e caches
5. manter apenas um conjunto canonico por projeto

## Caminho raiz sugerido

```text
$HOME/laptop-62/
```

Cada handoff fica em uma pasta com timestamp:

```text
$HOME/laptop-62/_laptop62_handoff_<timestamp>/
```

## Fluxo por projeto

### AutoSentinel

- manter codigo fonte, scripts e docs
- preservar manifests e relatorios de analise
- mover `logs/`, `*.pcap` e saidas grandes para arquivo, nao para o fluxo diario

### MemorySentinel

- manter o dashboard e scripts de saude
- preservar configs e unidades de servico
- arquivar historico e estados antigos se ja estiverem espelhados

## Fluxo por sessao / workspace

### Preservar

- `.codex`
- `.cursor`
- `.cursor-server`
- `.config/Cursor`
- `.config/Code`
- `.config/Antigravity`
- `.ollama`
- `.openclaw`
- `.config/rclone`
- `.ssh`
- `.gnupg`
- `.pki`
- `.mcp-auth`

### Arquivar

- workspaces antigos da IDE
- sessoes antigas de agentes
- logs de execucao
- capturas de tela, audio e video apenas quando forem parte do diagnostico

### Reduzir

- caches de navegador
- caches de IDE
- `node_modules`
- `.venv`
- `__pycache__`
- `build`
- `dist`

## Checklist de manutencao

### Quando chegar um novo handoff

- [ ] Conferir o timestamp do snapshot
- [ ] Validar os caminhos copiados
- [ ] Confirmar se o projeto ja existe no Moore
- [ ] Registrar duplicatas em um inventario
- [ ] Separar `current`, `archive` e `scratch`

### Antes de apagar qualquer coisa

- [ ] Comparar hash ou tamanho
- [ ] Garantir que o Moore recebeu a copia
- [ ] Confirmar que o item e duplicado
- [ ] Registrar o motivo da exclusao

### Para deixar um host em repouso

- [ ] Fechar loops de scan nao necessarios
- [ ] Confirmar que os arquivos criticos estao no Moore
- [ ] Bloquear a sessao
- [ ] Colocar em economia de energia

## Rotina sugerida

### Diario

- revisar logs recentes
- abrir apenas o projeto ativo
- nao reinstalar ferramentas ja espelhadas

### Semanal

- consolidar workspaces
- arquivar sessoes antigas
- revisar duplicatas na nuvem

### Mensal

- validar integridade do espelho
- limpar caches e logs sem valor de auditoria
- reavaliar quais projetos continuam ativos

## Comandos base

### Preparar destino

```bash
mkdir -p "$HOME/laptop-62"
```

### Rodar o pull do Laptop-62 a partir do Moore

```bash
cd ~/Projects/AutoSentinel
./scripts/moore_pull_laptop62_sessions.sh
```

Este comando precisa ser executado no `Moore`. O snapshot final e escrito no `HOME` do host que roda o script, dentro de `$HOME/laptop-62/`.

### Verificar o resultado

```bash
find "$HOME/laptop-62"/_laptop62_handoff_* -maxdepth 3 -type f | sort | sed -n '1,200p'
```

### Git local opcional

```bash
cd "$HOME/laptop-62/_laptop62_handoff_<timestamp>"
git init
git config user.name "Thaner Maia"
git config user.email "thaner@localhost"
git add -A
git commit -m "Handoff Laptop-62 session state"
```

## Nota final

O Moore deve concentrar o que importa para continuidade. Este laptop pode permanecer em repouso, desde que o snapshot e os manifests tenham sido validados.
