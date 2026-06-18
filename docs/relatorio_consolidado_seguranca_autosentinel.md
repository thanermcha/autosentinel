# Relatório consolidado — Segurança e prevenção (AutoSentinel + histórico)

**Versão:** 1.0  
**Data de consolidação:** 2026-04-22  
**Fontes:** `logs/sentinela_rede_*.md` / `*.json` (dezenas de sessões), `docs/relatorio_incidente.md`, `policy.json`, comportamento documentado em `AutoSentinel.py`.

---

## 1. O que é `EADDRINUSE` (e por que aparece com Node/npm)

**Significado:** Em sockets BSD/POSIX, **EADDRINUSE** = *“error: address already in use”* — o sistema recusa **abrir um novo servidor a escutar** num par **IP:porta** porque **essa combinação já está em uso** por *outro* processo (ou pelo mesmo, duplicado).

**Situação típica no desenvolvimento web:**

- Corres `npm run dev` ou `node server.js` na porta **3000** (ou **8000**, **5173**, etc.).
- Não fechaste o processo anterior (terminal em segundo plano, aba fechada, ou **nodemon** que deixou filho vivo).
- Tens **dois** `bind()` na mesma porta → o segundo falha com `EADDRINUSE :3000` (ou a porta em causa).

**O que *não* é:** Não é vírus por si só, nem conclusão do AutoSentinel. É **concorrência de processos** no *mesmo* anfitrião. A solução é: identificar o processo com `ss -tlnp` (ou `lsof -i :PORTA`) e **terminar só o PID** que queres libertar, ou subir a app noutra porta.

**Ligação às “conclusões práticas” anteriores:** A verificação manual (uma API na 3000, **um** `node` antigo na 8000) serviu para **desbloquear o arranque** do protótipo. O AutoSentinel, nas sessões em `192.168.15.x` / `10.0.0.x`, regista **tráfego e varredura LAN**; **não substitui** a lista de portas locais com `ss` — são ferramentas **complementares**.

---

## 2. Síntese do histórico de relatórios (AutoSentinel)

| Aspeto | Padrão observado |
|--------|------------------|
| **Sessões** | Dezenas de ficheiros `sentinela_rede_*.md` em `logs/`, de 2025-12 a 2026-04. |
| **Alertas IDS** (`possible_scan`) | Estrutura `alerts` tipicamente **vazia**; heurística (≥15 portas distintas + limiar de conexões) **raramente** dispara no uso quotidiano. |
| **Modo normal** | Varredura **nmap** `-sV` na sub-rede detetada; muitos hosts com “sem serviços significativos” ou fingerprints genéricos (Roku, TVs). |
| **Modo `--intensive`** | Scripts `vuln` + `vulners` e serviços extra; em sessões como **2026-03-13** surgiram **CVEs em `dnsmasq` no router**, formularios de admin com **possíveis CSRF**, **telnet** em equipamentos, listas longas de exploits genéricos contra **OpenSSH** (requer triagem: versão real, exposição, auth). |
| **Tráfego local** | Picos de DNS/SNI para **IDE, browsers, CDNs, atualizações**; processos `cursor`, `firefox`, `anydesk` dominam contadores — **esperado** em posto de trabalho. |
| **Wi-Fi** | Comentário recorrente no relatório: em Wi-Fi **sem** espelhamento/monitor, o tshark muitas vezes só vê o **tráfego do próprio host**; para ver outros dispositivos na onda, é preciso outra arquitetura (captive, SPAN, ou análise no roteador). |
| **Incidente documentado** (`relatorio_incidente.md`) | Cenário **Windows** (malware, MEmu, timeouts em sub-rede de emulador), com recomendações de **isolar hosts**, vigiar **443** sem SNI, **sanitização** de tarefas. |

**Conclusão geral do histórico:** O AutoSentinel tem servido de **inventário de rede**, **fingerprinting**, **sinalização** de serviços expostos (sobretudo em `--intensive`) e **registo comportamental** local. **Não** se substitui por SIEM, nem prova sozinho “compromisso”; os relatórios **intensivos** exigem **priorização humana** (falso positivo de CSRF em painel só na LAN, CVE genérico vs. patch real).

---

## 3. Recomendações de segurança e prevenção de riscos (consolidado)

### 3.1 Uso do AutoSentinel (operacional)

- Correr com **rede e autorizações** adequadas: **nmap** e **tshark** em interface costumam requerer **root**; só escanear **redes que possas** testar.
- Fazer **baseline** periódica: `--update-baseline` após janela “normal”, para o diff apontar **novos** domínios/IPs/processos.
- Sessões **curtas e focadas** para poupar disco: ficheiros **.pcap** e **.jsonl** de metadados podem crescer muito; arquivar ou apagar o que não precisar de auditoria.
- Combinar com **`ss`/`lsof` no host** quando o problema for **EADDRINUSE** ou serviços de desenvolvimento, não confundir com achados de IDS.

### 3.2 Infraestrutura visto nos relatórios (roteadores / LAN)

- **Atualizar firmware** do roteador (Vivo/ISP e similares); corrigir **dnsmasq** (CVEs referidos em relatório intensivo) quando a operadora publicar *patch* verificável.
- **Desativar Telnet** em equipamentos; preferir **HTTPS** e gestão só na LAN ou via VPN; senhas fortes em painéis **HTTP**.
- Tratar “**CSRF**” de scripts nmap em **painéis só acessíveis na LAN** como *risco baixo* se o modelo de ameaça for *atacante em LAN*; priorizar se o painel for **alcançável da Internet**.
- Servidor **SSH** (ex.: Ubuntu em laboratório `chagas-labs-03`): **chave pública** em vez de senha, **restringir acesso** por IP/VPN, **atualizar** OpenSSH e acompanhar *regress* (ex. CVE-2024-6387) **na versão instalada**, não só a lista de exploits do script.
- **Segmentação:** convidados / IoT / dispositivos Windows suspeitos em **VLAN** ou Wi-Fi convidado, a separar de PCs e NAS.

### 3.3 Posto de análise (host Linux)

- Manter **NetClam** (`--netclam`) após expositores de sub-redes desconhecidas ou ficheiros suspeitos, como *sanity check* local.
- Revisar processos com **muita** contagem e rótulo **`desconhecido`**: muitas vezes é **falta de PID**; confirmar com `ss -tpn` e permissões (às vezes exige `sudo`).

### 3.4 Cenário incidente Windows / malware (`relatorio_incidente.md`)

- **Isolar** máquinas comprometidas ou em investigação da rede de produção.
- Monitorizar **tráfego HTTPS** a destinos anómalos, incluindo **padrão 443** **sem SNI** útil (indicador fraco, mas com contexto de malware vale cruzar com tshark/IPS).
- Após análise, **remoção** de *bundles* (MEmu, tarefas agendadas) e reinstalação *clean* se o risco residual for alto.
- O **timeout** de scan numa sub-rede (ex. MEmu) sugeria **carga** ou **rede** instável: repetir fora de hora de carga, ou inspecionar **no host** com ferramenta local.

### 3.5 Política (`policy.json` atual)

- **Auto-mitigação** desligada e **dry_run** ativo: adequado; qualquer ativação de `auto_mitigate` deve ser **excecional** e com **allowlist** (LAN já tratada) revista, para evitar **bloquear o gateway** por falso positivo.
- `collect_forensics_on_alert: true` mantém-se; ao disparar um alerta IDS real no futuro, rever pasta `logs/incidents/`.

### 3.6 Desenvolvimento (portas, Node, protótipos)

- Uma instância por serviço; se **EADDRINUSE**, alinhar **uma** API na 3000 e `start:roku-web` noutro terminal, ou **mata o PID** listado em `ss -tlnp` para essa porta.
- Em equipas, documentar no **README** do projeto quais **portas** o stack usa, para alinhar com *firewall* pessoal e análise.

---

## 4. Ações de follow-up sugeridas (checklist)

- [ ] Calendário de **executions** do AutoSentinel: mensal *light*, trimestral `--intensive` (rede de laboratório).
- [ ] Rotação/arquivo de ficheiros grandes em `logs/` (especialmente `*.pcap` multigigabyte).
- [ ] Rever **firmware** e credenciais do roteador listado com CSRF/cookies.
- [ ] Revalidar hosts **Windows** referidos no incidente após limpeza.
- [ ] Manter **política** de não bloquear automático sem revisão, até haver *playbook* para falso positivo de IDS.

---

*Documento unificado; para detalhe de uma sessão específica, abrir o par `logs/sentinela_rede_YYYYMMDD_HHMMSS.md` e `.json` correspondentes.*
