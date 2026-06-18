# Fan Diagnostic Diff - Laptop-62

Data: 2026-06-17

## Objetivo

Registrar a ultima leitura comparativa antes de abrir a maquina, cruzando:

- o periodo de urgencia das transferencias para o Moore
- o estado atual do sistema
- os dados do `hardinfo2_report.html`
- sensores e perfil de energia em tempo de execucao

## Janela de urgencia

Durante a fase de transferencia acelerada para o Moore, a maquina estava sob:

- varios syncs simultaneos
- leitura e escrita de muitos arquivos
- uso de `rclone`
- monitoramento ativo e sessoes de inventario

Esse contexto tende a elevar:

- calor geral do chassi
- carga de disco
- atividade de CPU
- ciclos de fan mais frequentes

## Estado atual observado

### Perfil e carga

- `powerprofilesctl get` -> `performance`
- `uptime` -> carga baixa/moderada
- sistema aparentemente estabilizado em repouso relativo

### Temperaturas atuais

Leitura atual de `sensors`:

- CPU package: `73 C`
- Core 0: `72 C`
- Core 1: `73 C`
- NVMe: `41.9 C`
- PCH: `50.5 C`

### Firmware e boot

`fwupdmgr get-upgrades` nao mostrou atualizacoes pendentes.

O `hardinfo2_report.html` confirma:

- driver `fan` presente
- varias zonas termicas ACPI/Intel ativas
- `acpi_thermal_rel`, `int3400_thermal`, `intel_pch_thermal`, `processor_thermal_*`
- linha de boot com ajustes de compatibilidade:
  - `acpi_osi=!Windows 2015`
  - `acpi_rev_override=1`
  - `pcie_aspm=off`
- BIOS/firmware com estado de verificacao limpo

## Leitura comparativa

### O que mudou

- a maquina saiu do periodo de transferencia pesada
- o ruido da ventoinha estabilizou parcialmente
- o sistema ainda esta em `performance`, entao a melhora nao dependeu exclusivamente de um perfil economico

### O que permaneceu

- a temperatura da CPU continua alta para um contexto de carga baixa
- a pilha ACPI/thermal continua a mesma
- nao apareceu sinal novo de firmware pendente
- o padrao de ruido descrito continua sendo de arranque falho / engrenagem / atrito intermitente

## Diagnostico tecnico

### Hipotese primaria

Desgaste mecanico da ventoinha, sujeira ou rolamento cansado.

Motivos:

- ruido de "arranque e parada" e "engrenagem tentando girar" e classico de fan com atrito
- o ruido aparece de forma intermitente, nao apenas sob pico sustentado
- a estabilizacao momentanea nao elimina falha mecanica; apenas indica que o fan ainda consegue manter RPM em alguns momentos

### Hipotese secundaria

Curva de controle termico / hysteresis do EC ou BIOS.

Motivos:

- ha varias zonas termicas e drivers ACPI/Intel em uso
- a maquina usa parametros de boot de compatibilidade
- o comportamento de start/stop pode ser amplificado por governanca termica agressiva

### Hipotese menos provavel

Firmware pendente ou defeito puramente de software.

Motivos:

- `fwupdmgr` nao mostra updates disponiveis
- nao houve logs evidentes de erro de kernel ou falha de thermal reporting
- o ruido descrito e mais mecanico que logico

## Conclusao pratica

O quadro geral favorece:

1. fan com desgaste fisico / sujeira
2. curva termica agressiva como fator agravante
3. firmware como causa primaria, menos provavel

Se a maquina continuar operando, a prioridade antes de troca e:

- limpeza interna
- inspecao do conjunto da ventoinha
- observar se o ruido muda com inclinacao, toque leve no chassi ou troca de perfil energetico

Se o ruido persistir apos limpeza, a troca do fan vira a acao mais racional.

