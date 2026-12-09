# NEXUS SOC

**[Acessar demonstração interativa — NEXUS SOC](https://projeto-soc-nexus.vercel.app/)**

> A demonstração pública utiliza dados sintéticos e não está conectada ao ambiente Wazuh real.

O **NEXUS SOC** é uma aplicação web de monitoramento e triagem de eventos de segurança (Security Operations Center), originalmente construída e validada em um laboratório local integrado ao **Wazuh Manager** e ao **Wazuh Indexer**.

Esta versão pública de portfólio preserva integralmente a arquitetura original de integração com o Wazuh e adiciona um **Demo Mode** autônomo executado diretamente no navegador, permitindo explorar os seis módulos da plataforma sem depender de máquinas virtuais, túnel SSH ou servidores externos.


<p align="center">
  <a href="https://projeto-soc-nexus.vercel.app/"><img src="docs/screenshots/nexus-soc-screenshots/overview.png" alt="Dashboard Overview do NEXUS SOC em Demo Mode" width="100%" /></a>
</p>

<p align="center"><strong>4 máquinas virtuais no laboratório original · 3 agentes Wazuh · 6 módulos</strong></p>

---

## Galeria da aplicação

Capturas reais da interface em **Demo Mode**, com dados sintéticos. Clique nas imagens para ampliar.

| Alerts — Monitoramento e triagem | Endpoints — Inventário de agentes |
| :---: | :---: |
| [![Central de alertas](docs/screenshots/nexus-soc-screenshots/alerts.png)](docs/screenshots/nexus-soc-screenshots/alerts.png) | [![Inventário de endpoints](docs/screenshots/nexus-soc-screenshots/endpoints.png)](docs/screenshots/nexus-soc-screenshots/endpoints.png) |
| **Network — Topologia do laboratório** | **Investigations — Gestão de casos** |
| [![Topologia de rede](docs/screenshots/nexus-soc-screenshots/network.png)](docs/screenshots/nexus-soc-screenshots/network.png) | [![Investigações de segurança](docs/screenshots/nexus-soc-screenshots/investigations.png)](docs/screenshots/nexus-soc-screenshots/investigations.png) |

---

## Contexto do projeto

O projeto foi desenvolvido como trabalho integrador do curso **Técnico em Segurança Cibernética do SENAC**. A proposta consistiu em estruturar uma pequena infraestrutura empresarial em laboratório virtualizado — com diretório corporativo, políticas de grupo, estações Windows e coleta centralizada de logs — e construir uma interface operacional capaz de consolidar o acompanhamento de alertas, inventário de endpoints, topologia de rede e documentação manual de investigações.

---

## Infraestrutura original

A implementação original distingue claramente dois artefatos complementares: o **planejamento de segmentação de rede** modelado no Cisco Packet Tracer e o **ambiente operacional virtualizado** executado no VirtualBox.

### Ambiente operacional (VirtualBox — rede Host-Only `192.168.56.0/24`)

O laboratório funcional utilizou **quatro máquinas virtuais** em uma rede isolada `192.168.56.0/24` (máscara `255.255.255.0`):

| Papel | Hostname / Serviço | Sistema Operacional | Endereço IP | Agente Wazuh |
| --- | --- | --- | --- | --- |
| Servidor SIEM | Wazuh Server (Manager + Indexer) | Linux (Wazuh) | `192.168.56.40` | `000` (excluído das métricas de endpoints) |
| Controlador de Domínio | `NEXUS-WS01` (AD, DNS, GPO) | Windows Server 2016 | `192.168.56.10` | `002` |
| Estação de Trabalho 1 | `NEXUS-WIN01` | Windows 10 | `192.168.56.20` | `001` |
| Estação de Trabalho 2 | `NEXUS-WIN02` | Windows 10 | `192.168.56.21` | `003` |

- Os **três agentes monitorados** (`001`, `002` e `003`) enviavam eventos do Windows EventChannel e sinais de *keep-alive* para o Wazuh Manager em `192.168.56.40`.
- Eventos internos do próprio manager (`agent.id === '000'`) são excluídos das métricas operacionais nos módulos `Overview`, `Alerts`, `Endpoints` e `Network` para evitar distorção na contagem dos hosts monitorados.

### Topologia planejada (Cisco Packet Tracer — documentação estática VLSM)

Paralelamente ao ambiente VirtualBox, a segmentação lógica empresarial foi modelada no **Cisco Packet Tracer** utilizando arquitetura *Router-on-a-Stick* (Cisco 2911 + Cisco 2960, trunk 802.1Q) e endereçamento VLSM:

- **VLAN 10 — Servers:** `192.168.10.0/29` (gateway `192.168.10.1`)
- **VLAN 20 — Users:** `192.168.10.16/28` (gateway `192.168.10.17`)
- **VLAN 30 — Administration:** `192.168.10.8/29` (gateway `192.168.10.9`)

Na interface do NEXUS SOC, essa topologia permanece explicitamente identificada como documentação estática de planejamento, nunca como telemetria ao vivo.

---

## Arquitetura técnica

No ambiente original, o navegador nunca se comunica diretamente com o Wazuh nem armazena credenciais. Toda comunicação privilegiada é intermediada por um backend **BFF (Backend-for-Frontend)** em Node.js vinculado exclusivamente ao loopback (`127.0.0.1:3001`):

1. **Agentes Wazuh → Wazuh Manager (`192.168.56.40`):** envio de telemetria e *keep-alive* nas portas padrão do agente (`1514`/`1515`), com indexação dos alertas no **Wazuh Indexer** (`wazuh-alerts-*`).
2. **BFF → Wazuh Manager REST API (`https://192.168.56.40:55000`):** consultas HTTPS somente leitura (listagem e resumo de agentes) com autenticação JWT em memória e validação estrita de certificado TLS (`rejectUnauthorized: true`, com suporte a pinning de CN/SHA-256).
3. **BFF → Wazuh Indexer (`https://127.0.0.1:19200` via túnel SSH):** consultas HTTPS somente leitura restritas ao padrão `wazuh-alerts-*` através de redirecionamento de porta SSH local apontando para o Indexer hospedado em `192.168.56.40`. O endereço `127.0.0.1:19200` corresponde ao endpoint local do túnel SSH, e não ao IP físico do Indexer.
4. **Frontend React → Camada `SocDataProvider`:** toda leitura de telemetria passa por um contrato tipado que separa a interface da fonte de dados, reutilizando uma camada isomórfica de regras de negócio (`src/domain/`) para classificação de severidade, filtragem, paginação, agregação temporal e sanitização de CSV:
   - **`DemoSocProvider` (padrão na versão de portfólio):** executa integralmente no navegador sobre o dataset determinístico local, com zero requisições externas.
   - **`LiveBffSocProvider` (modo local explícito via `VITE_SOC_DATA_MODE=live`):** consome os endpoints `/api/*` do BFF local. Não existe *fallback* silencioso entre dados reais e demonstrativos.

```mermaid
flowchart TB
  subgraph Lab["Infraestrutura Original (VirtualBox 192.168.56.0/24)"]
    A1["NEXUS-WIN01 (001 · .20)"]
    A2["NEXUS-WS01 (002 · .10)"]
    A3["NEXUS-WIN02 (003 · .21)"]
    WM["Wazuh Manager (192.168.56.40 · API :55000)"]
    WI["Wazuh Indexer (192.168.56.40 · wazuh-alerts-*)"]
    A1 --> WM
    A2 --> WM
    A3 --> WM
    WM --> WI
  end

  subgraph LocalHost["Estação Local (Modo Live)"]
    SSH["Túnel SSH Local (127.0.0.1:19200)"]
    BFF["Node.js BFF Loopback (127.0.0.1:3001)"]
    BFF -- "HTTPS REST API (TLS estrito)" --> WM
    BFF -- "HTTPS Read-Only (TLS estrito)" --> SSH
    SSH -. "Encaminhamento SSH" .-> WI
  end

  subgraph Browser["Frontend React (NEXUS SOC)"]
    UI["Interface (6 Módulos)"]
    DOM["Camada Isomórfica (src/domain/)"]
    LIVE["LiveBffSocProvider"]
    DEMO["DemoSocProvider (Padrão Público)"]
    DATA["Dataset Determinístico 30d (src/demo/)"]
    UI --> LIVE
    UI --> DEMO
    LIVE -- "/api/*" --> BFF
    DEMO --> DOM
    DEMO --> DATA
  end
```

---

## Funcionalidades

A interface mantém a organização original em seis módulos:

- **Overview:** visão consolidada dos alertas por severidade (`Critical`, `High`, `Medium`, `Low`), tendência temporal (`Alert Trend`) ajustável por janela (`24h`, `7d`, `30d`), resumo de status e sincronização dos endpoints, lista de infraestrutura de referência, visão geral da segmentação VLSM planejada e tabela de alertas recentes com inspeção rápida.
- **Alerts:** fluxo paginado de eventos com busca por descrição ou Rule ID, filtros por severidade e agente, chips de filtros ativos, ordenação cronológica decrescente, drawer de inspeção detalhada (metadados de regra, contexto de evento e host, telemetria Windows EventChannel, mapeamento MITRE ATT&CK e vinculação direta a investigações) e exportação CSV protegida contra *formula injection*.
- **Endpoints:** inventário dos três hosts monitorados (`NEXUS-WIN01`, `NEXUS-WS01`, `NEXUS-WIN02`), busca e filtros por status e sistema operacional, alternância entre visualização em grade e tabela, e drawer individual com metadados do agente, contagem de severidade e alertas recentes do host.
- **Network:** visualização interativa com zoom, pan e painel lateral de inspeção em dois modos — **Virtual Lab** (arquitetura operacional no VirtualBox, endereçamento configurado e relação com BFF/Manager/Indexer) e **Planned Network** (documentação estática VLSM do Cisco Packet Tracer).
- **Investigations:** gestão local de investigações com criação manual ou a partir de alertas, vinculação/verificação de evidências, linha do tempo cronológica diferenciando evidências de alertas e observações do analista, extração automática de endpoints afetados e táticas/técnicas MITRE ATT&CK, conclusão manual, restauração dos casos demonstrativos mediante confirmação e exportação de relatório em Markdown.
- **Settings:** diagnóstico do modo de execução ativo (no Demo Mode, identifica execução local sem simular latência ou verificações TLS inexistentes; no modo live, verifica independentemente BFF, Wazuh Manager e Wazuh Indexer), preferências locais de monitoramento (intervalo padrão, auto-refresh, formato de timestamp e fuso horário `America/Sao_Paulo` ou `UTC`) e resumo de arquitetura de segurança.

---

## Tecnologias utilizadas

**Aplicação web e testes**
- React 18 e TypeScript (`~5.6`)
- Vite 6 (`vite`, `@vitejs/plugin-react`)
- Tailwind CSS 3, PostCSS e Autoprefixer
- Lucide React e SVGs nativos (gráficos, emblema e diagramas de rede)
- Node.js (BFF HTTP/HTTPS nativo e suíte de testes com `node:test` e `node:assert`)

**Laboratório original**
- Wazuh Manager e Wazuh Indexer (OpenSearch)
- VirtualBox (rede Host-Only `192.168.56.0/24`)
- Windows Server 2016 (Active Directory, DNS, GPO) e Windows 10
- Cisco Packet Tracer (modelagem VLSM e VLANs)

---

## Modo demonstração

A versão pública inicia em **Demo Mode** por padrão e opera sobre um **dataset sintético determinístico de 30 dias** (`src/demo/`), construído com base nas estruturas reais de documentos do Wazuh (`_id`, `_source.rule`, `_source.agent`, `_source.data.win`, `_source.timestamp`) e em regras verificadas do Wazuh.

Pontos importantes de transparência:

- **Não existe monitoramento ao vivo** na versão pública nem conexão com Wazuh Manager, Wazuh Indexer, BFF ou máquinas virtuais.
- **Os registros demonstrativos não foram exportados do laboratório original**; eles foram gerados sinteticamente com *seed* fixa para reproduzir cenários tecnicamente coerentes de um ambiente Windows com Active Directory.
- Todas as operações de busca, filtragem, paginação, agregação temporal, inspeção de eventos, exportação CSV/Markdown e correlação de evidências funcionam de forma real sobre esse dataset local, reutilizando a camada de domínio compartilhada (`src/domain/`).
- A âncora temporal do dataset (`nexus_soc_demo_state_v1`), as investigações demonstrativas (`nexus_soc_demo_investigations_v1`) e as preferências da interface são persistidas apenas no `localStorage` do navegador, isoladas do armazenamento do modo live.

---

## Cenários de investigação

O módulo **Investigations** inicia com dois casos demonstrativos redigidos em português brasileiro (mantendo a interface da plataforma e os identificadores/descrições das regras Wazuh em inglês):

1. **`INV-DEMO-001` — Atividade suspeita de autenticação — `NEXUS-WIN02` (`investigating`):** analisa uma sequência de 8 falhas consecutivas de logon Windows (`Event ID 4625`, `Rule 60122`, `Logon Type 3`) seguida pela regra correlacionada `Rule 60204` (`MITRE ATT&CK T1110`). O caso registra hipóteses analíticas — possível tentativa de adivinhação de senha ou credenciais incorretas armazenadas em cache — e recomendações de verificação, sem concluir comprometimento.
2. **`INV-DEMO-002` — Criação autorizada de conta no Active Directory — `NEXUS-WS01` (`resolved`):** documenta a criação da conta de serviço somente leitura `svc-audit-ro` (`Event ID 4720`, `Rule 60109`, `MITRE ATT&CK T1098`) e a atualização de seus atributos (`Event ID 4738`, `Rule 60110`) durante sessão administrativa no controlador de domínio, encerrada regularmente (`Event ID 4634`, `Rule 60137`) e concluída como atividade autorizada no cenário demonstrativo.

---

## Execução local

### Requisitos

- **Node.js 22+** (recomendado para executar tanto o frontend quanto a suíte `npm test` e o backend `server/` com suporte nativo a TypeScript; o build estático do frontend também é compatível com Node.js 20+).
- **npm 10+**

### Comandos disponíveis (verificados em `package.json`)

Instalar dependências com base no `package-lock.json`:

```bash
npm ci
```

Iniciar a aplicação em modo demonstração local (`http://127.0.0.1:5173/` — não requer `.env` nem infraestrutura externa):

```bash
npm run dev
```

Executar a suíte completa de testes automatizados:

```bash
npm test
```

Gerar a build de produção (checagem TypeScript + bundle Vite em `dist/`):

```bash
npm run build
```

Visualizar localmente a build de produção compilada:

```bash
npm run preview
```

> **Execução do modo live (opcional, somente em laboratório próprio):** o backend original (`npm run dev:bff`) permanece preservado em `server/` para referência técnica e uso local explícito mediante configuração de `.env` (a partir de `.env.example`), certificados públicos em `./certs/` e `VITE_SOC_DATA_MODE=live`. A interface pública não expõe opção para configurar conexões com infraestrutura real.

---

## Segurança e limitações

**Controles implementados**
- Separação estrita entre código frontend (`src/`) e integração privilegiada (`server/`), sem imports `node:*` ou credenciais no bundle público.
- Backend original limitado ao loopback (`127.0.0.1`), com validação TLS estrita (`rejectUnauthorized: true`), bloqueio de bypass global de TLS, restrição ao padrão `wazuh-alerts-*` e cabeçalhos de segurança HTTP.
- Sanitização contra *CSV formula injection* nas exportações de alertas e cabeçalhos de segurança (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) configurados em `vercel.json`.
- Identificação explícita de origem demonstrativa na interface, nos arquivos CSV e nos relatórios Markdown exportados.

**Escopo e limitações**
- O NEXUS SOC é um **projeto educacional e de portfólio**, não uma plataforma SIEM/SOAR comercial pronta para produção.
- Não há sistema de autenticação de usuários ou controle de acesso baseado em papéis (RBAC) na interface web.
- As investigações e preferências são armazenadas apenas localmente no navegador (`localStorage`) e não são sincronizadas entre dispositivos.
- Na versão pública, todos os eventos e estados de agentes são demonstrativos e gerados localmente.

---

## Aprendizados

O desenvolvimento do laboratório e da aplicação envolveu a aplicação prática de conhecimentos em:

- **Monitoramento de segurança:** coleta de logs Windows EventChannel, correlação de regras no Wazuh e classificação de severidade operacional.
- **Análise de eventos:** leitura de eventos de autenticação (`4624`, `4625`, `4634`) e gestão de contas no Active Directory (`4720`, `4738`), correlação temporal e referenciamento MITRE ATT&CK sem conclusões precipitadas.
- **Redes:** endereçamento VLSM, segmentação por VLANs (802.1Q / Router-on-a-Stick), redes Host-Only e encaminhamento seguro via túnel SSH.
- **Administração de servidores:** implantação e operação de Windows Server 2016 com Active Directory, DNS e Group Policy Objects (GPO).
- **Virtualização:** provisionamento e comunicação entre quatro máquinas virtuais no VirtualBox com recursos limitados.
- **Integração de APIs:** consumo autenticado via JWT da REST API do Wazuh Manager e consultas estruturadas ao Wazuh Indexer (OpenSearch) através de camada BFF.
- **Troubleshooting:** diagnóstico de conectividade, validação de certificados TLS/SAN/pinning, isolamento de falhas independentes entre serviços e depuração de fusos horários.
- **Desenvolvimento de aplicações web:** arquitetura React + TypeScript com separação em camadas, domínio isomórfico reutilizável, estado previsível e testes automatizados nativos.
- **Segurança de aplicações:** isolamento de segredos no backend, proteção contra CSV injection, definição de CSP e transparência rigorosa entre dados reais e demonstrativos.

---

## Autor

**Vitor Ikeda**

Projeto desenvolvido no contexto acadêmico do curso **Técnico em Segurança Cibernética do SENAC**, adaptado posteriormente em versão independente de portfólio para demonstração pública da arquitetura e das funcionalidades construídas.

