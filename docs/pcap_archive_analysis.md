# PCAP Archive Analysis

Data: 2026-06-17

## Objetivo

Preservar o maximo de analise historica dos arquivos `.pcap` antes de liberar espaco em `Laptop-63`.

## Regra operacional

1. copiar ou gerar o indice analitico no `Moore/Laptop-63`
2. revisar o sumario dos maiores arquivos
3. manter os relatrios gerados
4. so depois remover os `.pcap` brutos antigos

## Script associado

- `scripts/analyze_pcap_archive.py`

## Saida esperada

O analisador cria uma arvore de preservacao em:

- `/home/moore/laptop-63/_pcap_analysis_<timestamp>/`

Cada captura recebe uma subpasta com:

- `capinfos.txt`
- `io_phs.txt`
- `conv_ip.txt`
- `conv_tcp.txt`
- `conv_udp.txt`
- `dns_queries.txt`
- `http_hosts.txt`
- `tls_sni.txt`
- `syn_attempts.txt`
- `summary.json`

Na raiz do arquivo de saida:

- `index.md`
- `index.json`

## Por que isso importa

Os `.pcap` historicos sao o material mais pesado da arvore atual, mas tambem o que carrega maior valor forense. Guardar apenas o resumo analitico no `Moore` permite:

- apagar os brutos com menos risco
- manter rastreio tecnico
- referenciar consultas futuras
- evitar reprocessamento desnecessario

## Sequencia recomendada antes da limpeza

1. executar `scripts/analyze_pcap_archive.py` no `Moore`
2. revisar os maiores arquivos do `index.md`
3. exportar o que for importante para docs finais
4. limpar apenas os `.pcap` antigos e redundantes

## Observacao

Este fluxo complementa `docs/laptop63_space_cleanup.md` e nao substitui o inventario principal de handoff.
