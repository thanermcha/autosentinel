# Relatório de Investigação de Incidente - Sentinela

**Data:** 24/03/2026
**Analista:** Thaner / Antigravity
**Hosts Alvos:** `192.168.15.4`, `192.168.15.59` (Candidatos Windows)
**Ameaças Identificadas:** `Win32/Vigorf.A`, `m3mu/MEmu adware`, `NBCore.exe (comprometido)`

---

## 1. Comandos Utilizados na Investigação

### Nível 1: Defesa Local (NetClam)
Executado para garantir que o laptop de análise não foi infectado via subnets virtuais.
```bash
sudo python3 AutoSentinel.py --netclam
```

### Nível 2: Escaneamento de Rede Otimizado (Discovery)
Usado para furar o firewall do Windows e mapear a LAN física e virtual após otimização da lógica de alvo.
```bash
sudo python3 AutoSentinel.py --intensive \
  --extra-subnets 192.168.15.0/24 172.23.192.0/24 172.28.144.0/24 \
  --target 10.0.0.106 \
  --netclam
```

### Nível 3: Análise Comportamental Externa (Sniffing)
Monitoramento passivo para detectar beacons de Command & Control (C2) e exfiltração de dados.
```bash
# Escuta completa das máquinas Windows
sudo tshark -i wlp1s0 -f "host 192.168.15.4 or host 192.168.15.59" -V

# Escuta filtrada (removendo ruído de protocolos de descoberta)
sudo tshark -i wlp1s0 -f "host 192.168.15.4 or host 192.168.15.59" -Y "not mdns" -V
```

---

## 2. Resultados e Achados Técnicos

### Descoberta de Hosts
*   **Host 192.168.15.59:** Identificado com tráfego **mDNS** (`_apple-mobdev2`). Indica presença de serviços Apple (iTunes/iCloud) ou software de emulação. MAC virtual suspeito.
*   **Host 192.168.15.4:** Host silencioso, provável VM ou segundo Windows.
*   **Sub-rede 172.28.144.0/24 (MEmu):** Apresentou **TIMEOUT** durante o scan. Forte sinal de que o processo `m3mu` ou sua carga maliciosa está congestionando a interface de rede.

### Análise de Ameaças
| Ameaça | Vetor | Status Atual |
| :--- | :--- | :--- |
| **Vigorf.A** | Malware (Trojan) | Em quarentena no Windows, buscando beacons de rede. |
| **m3mu / MEmu** | Adware / Bundle | Instalado agressivamente com o 360 Total Security. |
| **NBCore.exe** | Nero BackItUp | Suspeita de **DLL Hijacking** (correção incompleta). |

---

## 3. Próximas Ações Recomendadas

1.  **Monitorar Conexões Outbound:** Observar se há conexões persistentes para portas `443` sem domínio SNI válido.
2.  **Isolamento:** Desconectar os hosts do roteador principal e mantê-los em rede isolada para novos testes.
3.  **Sanitização PowerShell:** Caso o SSH esteja ativo, preparar script para remoção de tarefas agendadas criadas pelo bundle `m3mu`.
