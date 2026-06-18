# Dev Session Archive Checklist

Data: 2026-06-17

## Objetivo

Padronizar revisao, arquivamento e continuidade de trabalho por projeto entre multiplos hosts locais, com o `Moore` como ponto principal de preservacao.

## Referencia de sessao

Para retomada remota, use:

- `Codex-Laptop62-Handoff-2026-06-17`

Esse identificador deve acompanhar o nome do host e o caminho do projeto ao retomar o trabalho.

## Regra geral

1. Consolidar primeiro no `Moore`.
2. Nao reenviar artefatos pesados que ja foram espelhados.
3. Separar o que e estado de desenvolvimento do que e historico.
4. Manter rastreio local por Git sem depender de remote imediato.
5. Deixar este host em lock/economia apos confirmar que os ativos foram preservados.

## Checklist por projeto

### 1. Identificar o projeto

- nome do projeto
- caminho de origem
- caminho final no `Moore`
- responsavel ou contexto de uso

### 2. Inventariar o estado atual

- repositorio Git
- branches locais relevantes
- workspaces da IDE
- config de agente / CLI
- arquivos de ambiente
- scripts operacionais
- docs de arquitetura e operacao

### 3. Preservar somente o necessario

- fontes
- scripts de orquestracao
- docs de processo
- configs exportaveis
- perfis de IDE, quando relevantes
- arquivos de handoff e manifests

### 4. Arquivar o que e historico

- sessoes antigas de Codex
- snapshots de Cursor e workspaces
- logs de execucao
- relatrios antigos
- capturas de tela, audio e video apenas quando documentam o fluxo ou o problema

### 5. Excluir do fluxo diario

- caches
- `.venv/`
- `__pycache__/`
- `logs/`
- `*.pcap`
- `*.pcapng`
- build artifacts
- downloads repetidos e redundantes

### 6. Validar antes de apagar

- comparar hash ou tamanho
- confirmar destino canonico
- confirmar se o `Moore` ja recebeu a copia
- confirmar se o arquivo e apenas backup duplicado

### 7. Registrar a transferencia

- origem
- destino
- data
- motivo
- observacoes sobre duplicidade
- candidato a exclusao na nuvem, se aplicavel

## Checklist por host

### Laptop-62

- [ ] Confirmar que os arquivos ativos de desenvolvimento foram preservados no `Moore`
- [ ] Confirmar que os logs grandes e capturas ficaram fora do fluxo de copia
- [ ] Confirmar que o handoff de sessoes e workspaces foi registrado
- [ ] Colocar o host em lock
- [ ] Acionar economia de energia

### Moore / Laptop-63

- [ ] Conferir a copia recebida
- [ ] Validar os manifests
- [ ] Organizar por projeto
- [ ] Separar estado vivo de historico
- [ ] Definir o repositorio/branch local de manutencao

## Estrutura sugerida no Moore

```text
$HOME/laptop-62/
  _laptop62_handoff_<timestamp>/
    home/thaner/
      .codex/
      .cursor/
      .config/
      .ssh/
      Projects/
      apptv/
      Waydroid/
```

## Fluxo recomendado por projeto

1. Receber a copia no `Moore`.
2. Validar o inventario.
3. Separar `current`, `archive` e `scratch`.
4. Criar um `README` curto para o projeto.
5. Manter apenas um conjunto canonico de logs recentes.
6. Arquivar o que for redundante.

## Arquivamento futuro

Quando um projeto ficar estabilizado:

- mover sessoes antigas para `archive/`
- consolidar workspaces em um unico arquivo por IDE
- manter apenas uma copia dos agentes e manifests
- registrar versao e data do ultimo handoff

## Nota final

O objetivo nao e apagar historico util, e sim evitar duplicacao e ruido operacional enquanto o `Moore` passa a concentrar a manutencao.
