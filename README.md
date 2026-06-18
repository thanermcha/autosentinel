# 🛡️ Auto Sentinel Network

**Vigilância de Rede Proativa para Pequenas e Médias Empresas (PMEs)**

---

## 📌 Visão Geral

Olá! Sou **Thaner Maia**, criador do **Auto Sentinel Network**. Este projeto nasceu de uma necessidade real: proteger pequenas e médias empresas contra ataques básicos (e recorrentes) de rede que passam despercebidos até causarem danos reais.

O Auto Sentinel Network é um **sentinela leve, prático e open-source**, criado para transformar monitoramento técnico em **informação acionável para gestão**, ajudando empresários, gestores de TI e profissionais técnicos a **visualizar riscos**, **detectar comportamentos suspeitos** e **agir rapidamente**.

---

## 🎯 Por que você precisa do Auto Sentinel?

Ataques cibernéticos não começam, na maioria das vezes, com algo sofisticado. Eles começam com:

* Varreduras silenciosas de portas
* Serviços desatualizados
* Má configuração de rede
* Falta de monitoramento contínuo

Esses vetores são especialmente comuns em PMEs.

O **Auto Sentinel Network** atua exatamente nesses pontos, oferecendo **duas camadas essenciais de defesa** em um único script Python:

### 🔍 1. Avaliação de Vulnerabilidades (VAS)

* Escaneia a rede local
* Identifica hosts ativos
* Detecta portas abertas e serviços expostos
* Evidencia **pontos de entrada fáceis** para invasores

> **Objetivo:** permitir decisões rápidas e conscientes, mesmo para quem não é especialista em segurança, com foco em isolamento e análise de ameaças locais.

---

## 🛡️ Novas Funcionalidades (v2.0)

### 🧺 1. NetClam (Targeted Clamscan)
O **NetClam** é uma camada de defesa focada em diretórios onde malwares e adwares (como o identificado no bundle m3mu) costumam se esconder.
*   **Alvos:** `/tmp`, `/var/tmp`, `/dev/shm`, `Downloads` e `~/.local/bin`.
*   **Execução:** `sudo python3 AutoSentinel.py --netclam`

### 🌐 2. Escaneamento Multi-Subnet
Agora o AutoSentinel pode vigiar não apenas a rede local, mas sub-redes configuradas manualmente, ideal para ambientes com VLANs ou redes Wi-Fi isoladas para IoT/Lab.
*   **Execução:** `sudo python3 AutoSentinel.py --extra-subnets 192.168.100.0/24`

---

## 🧭 Índice

* [💻 Instalação Rápida](#-instalação-rápida)
* [📦 Pré-requisitos](#-pré-requisitos)
* [🐧 Instalação no Linux](#-instalação-no-linux)
* [🪟 Instalação no Windows (WSL)](#-instalação-no-windows-wsl)
* [🚀 Como Executar](#-como-executar)
* [📊 Análise dos Resultados](#-análise-dos-resultados)
* [📄 Logs e Relatórios](#-logs-e-relatórios)
* [🆕 Notas de Atualização (Changelog)](CHANGELOG.md)
* [🧭 Playbook — Incidente (Instagram / contas)](INCIDENT_RESPONSE_INSTAGRAM.md)
* [🔐 Guia: Chaves de Segurança FIDO2 Multiplataforma](SECURITY_KEYS_GUIDE.md)
* [📋 Inventário do Servidor](INVENTARIO_COMPLETO_SERVIDOR.md)
* [📜 Scripts de Automação](scripts/README_SCRIPTS.md)
* [🚀 Implementações e Recomendações](IMPLEMENTACOES_RECOMENDACOES.md)
* [🎯 Próximos Passos Práticos](PROXIMOS_PASSOS.md)
* [🧩 Manager (AutoSentinel + MemorySentinel)](docs/manager/README.md)
* [⚠️ Avisos Importantes](#️-avisos-importantes)
* [✅ Conclusão](#-conclusão)

---

## 💻 Instalação Rápida

### 📦 Pré-requisitos

O Auto Sentinel depende de ferramentas de baixo nível para análise de rede:

| Componente | Tipo              | Função                        | Instalação (Debian/Ubuntu) |
| ---------- | ----------------- | ----------------------------- | -------------------------- |
| Python 3   | Linguagem         | Executar o script             | `sudo apt install python3` |
| Nmap       | Scanner           | Avaliação de vulnerabilidades | `sudo apt install nmap`    |
| Tshark     | Captura           | Base do IDS                   | `sudo apt install tshark`  |
| Psutil     | Biblioteca Python | Monitorar conexões            | `pip install psutil`       |

---

## 🐧 Instalação no Linux

### 1️⃣ Clonar o repositório

```bash
git clone https://github.com/seu-usuario/AutoSentinelNetwork.git
cd AutoSentinelNetwork
```

### 2️⃣ Instalar ferramentas do sistema

```bash
sudo apt update
sudo apt install python3 nmap tshark -y
```

### 3️⃣ Instalar dependências Python

```bash
pip install -r requirements.txt
```

---

## 🪟 Instalação no Windows (WSL)

> **Recomendado:** Windows Subsystem for Linux (WSL 2)

### 1️⃣ Ativar o WSL (PowerShell como Administrador)

```powershell
wsl --install
```

### 2️⃣ Dentro do WSL

Siga exatamente os mesmos passos descritos na seção **Instalação no Linux**.

---

## 🚀 Como Executar

> ⚠️ O script **precisa ser executado com sudo** para acesso a rede e captura de pacotes.

```bash
sudo python3 AutoSentinel.py
```

### Modo pró-ativo (mitigação e forense)

Por padrão, o AutoSentinel é conservador: ele **coleta evidências** e registra incidentes, mas **não altera firewall**.

- **Ativar mitigação automática em modo seguro (dry-run)**:

```bash
sudo python3 AutoSentinel.py --auto-mitigate --dry-run
```

- **Ativar mitigação automática de verdade (cuidado)**:

```bash
sudo python3 AutoSentinel.py --auto-mitigate --block-method ufw
```

- **Escaneamento Remoto (SSH) + Health Check**:

```bash
sudo python3 AutoSentinel.py --remote-ssh user@192.168.1.10
```

- **Integração com agente Hermes local**:

```bash
sudo python3 AutoSentinel.py --hermes-agent moore@192.168.15.72 --hermes-probe
```

Esse modo faz apenas a sondagem remota inicial do agente, sem ativar `clamscan` ou coleta adicional de incidente.

- **Escaneamento Remoto com Clamscan (Antivírus)**:

```bash
sudo python3 AutoSentinel.py --remote-ssh user@192.168.1.10 --clamscan /home
```

> Recomendação: comece com `--dry-run` por alguns dias e ajuste a política antes de aplicar bloqueios reais.

### O que acontece durante a execução?

1. 🔍 Varredura da rede local (Nmap)
2. 👁️ Monitoramento contínuo de conexões **e processos** (quando possível via PID)
3. 🚨 Alertas em tempo real
4. 🧾 Enriquecimento de tráfego (DNS / TLS SNI / HTTP Host)
5. 📄 Geração automática de relatórios

Pressione **CTRL + C** para encerrar e gerar os arquivos finais.

### 📊 Dashboard local

Depois de gerar sessões e relatórios, você pode abrir o dashboard local:

```bash
python3 -m autosentinel.dashboard --host 127.0.0.1 --port 8765
```

Ou, se o pacote estiver instalado:

```bash
autosentinel dashboard
```

O dashboard lê os relatórios em `logs/` e exibe:

- última sessão
- hosts descobertos
- alertas recentes
- relatórios mais novos

### 🛰️ Perfil proativo

Para monitoramento moderado e continuo da rede autorizada:

```bash
sudo autosentinel proactive
```

Para validar com uma sessao curta:

```bash
sudo autosentinel proactive --once --session-seconds 60
```

O perfil fica em `profiles/proactive.json` e evita scan intensivo em loop.

### 📦 Caminho de empacotamento

O projeto agora inclui:

- `pyproject.toml` para instalação Python
- `packaging/debian/` para base `.deb`
- `packaging/flatpak/` para um viewer/dashboard isolado

O coletor continua no `AutoSentinel.py`, enquanto o pacote `autosentinel` expõe o wrapper e o dashboard.

---

## 📊 Análise dos Resultados

Os resultados são salvos na pasta `logs/`:

### �� Relatório Markdown (`.md`)

* Visão gerencial
* Alertas resumidos
* Hosts e serviços identificados

### 🧪 Relatório Técnico (`.json`)

* Dados completos de análise
* Ideal para integrações futuras

### 🧾 Metadados de Tráfego (`_meta.jsonl`)

* Arquivo **JSONL** (1 evento por linha) com metadados úteis para identificar tráfego:
  * DNS (consultas)
  * TLS SNI (quando disponível)
  * HTTP Host/URI (quando disponível)
* Útil para triagem rápida (grep/jq) sem abrir o Wireshark

### 📡 Captura de Tráfego (`.pcap`)

* Pode ser analisado no **Wireshark**

### 📁 Incidentes (forense + ações)

Quando um alerta é disparado, o AutoSentinel cria uma pasta em:

* `logs/incidents/<incident_id>/`

Ela pode conter:

* `incident.json` (alerta + ações executadas/planejadas)
* `ss_*.txt`, `ps_aux.txt`, `ip_*.txt`, `journalctl_5m.txt` (snapshots locais)
* `mitigation.json` (comandos executados ou simulados)

---

## ⚠️ Avisos Importantes

* Use **apenas em redes que você possui autorização**
* Ferramenta educacional e defensiva
* Não substitui firewall ou SOC profissional

---

## ✅ Conclusão

O **Auto Sentinel Network** democratiza o acesso à segurança de rede, permitindo que PMEs adotem uma postura **proativa**, baseada em dados e monitoramento real.

Segurança não é produto. É **processo contínuo**.

Contribuições, melhorias e feedbacks são bem-vindos.

---

📌 **Autor:** Thaner Maia
🌐 **Projeto:** Auto Sentinel Network
🛡️ **Licença:** Open Source
# autosentinel
