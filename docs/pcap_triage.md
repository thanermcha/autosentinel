# PCAP Triage - AutoSentinel

Data: 2026-06-17

## Objetivo

Fornecer um fluxo curto e repetivel para analisar capturas `.pcap` geradas pelo AutoSentinel e priorizar o que merece investigacao no `Moore/Laptop-63`.

## Regra de destino

Todas as saidas operacionais, relatórios e novos arquivos relacionados a este fluxo devem ser mantidos no `Moore`, em especial sob:

- `/home/moore/laptop-63/AutoSentinel`
- `/home/moore/laptop-63/MemorySentinel`

Se um artefato precisar ficar localmente nesta maquina apenas para trabalho temporario, ele deve ser tratado como intermediario e nao como fonte final.

## Checklist rapido

1. Identificar o arquivo e o horario de captura.
2. Verificar o volume total de pacotes e duracao.
3. Separar DNS, HTTP, TLS e conversas TCP.
4. Comparar com alertas do AutoSentinel e com janelas de scan ativo.
5. Procurar picos, destinos novos e repeticões curtas.
6. Registrar a conclusao em Markdown e JSON no repositorio do `Moore`.

## Ferramentas

- `capinfos`
- `tshark`
- `wireshark`
- `tcpdump`

## Metricas iniciais

```bash
capinfos arquivo.pcap
tshark -r arquivo.pcap -q -z io,phs
tshark -r arquivo.pcap -q -z conv,ip
tshark -r arquivo.pcap -q -z conv,tcp
```

## Filtros basicos

### DNS

```bash
tshark -r arquivo.pcap -Y dns
```

### HTTP

```bash
tshark -r arquivo.pcap -Y http
```

### TLS / SNI

```bash
tshark -r arquivo.pcap -Y tls
tshark -r arquivo.pcap -Y tls.handshake.extensions_server_name
```

### Tentativas de conexao

```bash
tshark -r arquivo.pcap -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0"
```

### Fluxos entre hosts internos

```bash
tshark -r arquivo.pcap -q -z conv,ip
```

## O que procurar

- sequencias curtas de SYN sem resposta
- varreduras por faixa de portas
- repeticao para varios hosts internos em curto intervalo
- DNS que resolve dominios incomuns ou recursivos
- TLS com SNI inesperado
- HTTP para endpoints administrativos
- conexoes que coincidem com os scans do AutoSentinel e nao com trafego espontaneo

## Triagem por prioridade

### Alta

- trafego para ou a partir de gateways
- hosts que aparecem com muitas portas em curto espaco de tempo
- SNI/HTTP que nao bate com o perfil do host

### Media

- dispositivos Apple, TVs e IoT com fluxo constante, mas sem evento anomalo claro
- conexoes repetidas de mesma aplicacao

### Baixa

- broadcast normal
- resolucao DNS conhecida
- trafego esperado de atualizacao ou streaming

## Modelo de anotacao

Registre cada analise neste formato:

```markdown
## arquivo.pcap
- horario: 2026-06-17 00:54
- fonte: AutoSentinel
- hosts relevantes: 192.168.15.25, 192.168.15.72
- achado principal: repeticao de SYN em portas administrativas
- conclusao: esperado durante scan ativo / suspeito fora da janela
```

## Git e rastreio

Para nao perder o rastro no `Moore`:

- versionar as mudancas com usuario local configurado no host
- evitar remote ate a base estar estabilizada
- manter commits pequenos e descritivos
- nao commitar `pcap`, `logs/`, caches ou ambientes virtuais

Sugestao de rotina:

1. criar branch por ajuste
2. salvar relatorio em `docs/`
3. commitar o texto e os scripts relacionados
4. deixar os artefatos pesados fora do git

## Saida esperada

Ao final da triagem deve existir:

- um resumo Markdown
- um JSON tecnico, se houver parser
- uma referencia clara ao caminho no `Moore`
- nenhuma duplicacao de capturas grandes dentro do repositorio
