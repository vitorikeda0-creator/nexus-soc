# NEXUS SOC — Project Rules & Engineering Guidelines

Este arquivo define regras obrigatórias e específicas para o desenvolvimento e a evolução da versão pública de portfólio do **NEXUS SOC**.

## 1. Originalidade e Preservação Visual
- Trate o **NEXUS SOC** como um produto completamente independente.
- Preserve integralmente a identidade visual oficial do projeto: dark theme técnico preto e verde esmeralda (`#080c0a`, `#111815`, `#1f2d27`, acentos emerald), tipografia `Inter` / `JetBrains Mono`, ícones `Lucide React`, SVGs técnicos nativos, layout e navegação dos seis módulos (`Overview`, `Alerts`, `Endpoints`, `Network`, `Investigations`, `Settings`).
- Nunca copie componentes, estilos, layouts ou código de projetos anteriores ou templates externos, nem redesenhe a interface ao adaptar o projeto para portfólio.

## 2. Arquitetura, Camada Isomórfica e `SocDataProvider`
- Mantenha uma fronteira estrita entre a camada visual (`src/views/`, `src/components/`), os contratos e regras de negócio isomórficas (`src/types/`, `src/config/`, `src/domain/`), a camada de provedores de dados (`src/services/`, `src/services/providers/`) e o backend de integração real com o Wazuh (`server/`).
- Componentes React nunca devem realizar chamadas diretas à API do Wazuh, importar módulos exclusivos do servidor (`node:*`, `server/*`) nem acoplar lógica de autenticação ou protocolo do Wazuh na camada visual.
- Toda comunicação de telemetria externa deve passar pelo contrato tipado `SocDataProvider` (`LiveBffSocProvider` para o laboratório real e `DemoSocProvider` para a versão demonstrativa pública), selecionável de forma explícita e centralizada — **sem fallback automático** de dados reais para dados simulados.
- Preserve intacto o backend real de integração (`server/`) com Wazuh Manager (`192.168.56.40:55000`) e Wazuh Indexer (`127.0.0.1:19200` via túnel SSH), mantendo validação TLS estrita (`rejectUnauthorized: true`) e binding exclusivamente em loopback (`127.0.0.1`).

## 3. Topologia e Inventário Oficial do Laboratório
- **Wazuh Server (Manager & Indexer):** `192.168.56.40` (Manager REST API `:55000`; Indexer via túnel SSH `:19200`)
- **Agente `001` — `NEXUS-WIN01`:** Windows 10 — `192.168.56.20`
- **Agente `002` — `NEXUS-WS01`:** Windows Server 2016 (AD / DNS / GPO) — `192.168.56.10`
- **Agente `003` — `NEXUS-WIN02`:** Windows 10 — `192.168.56.21`
- Eventos internos do manager (`agent.id === '000'`) são excluídos das métricas operacionais (`Overview`, `Alerts`, `Endpoints`, `Network`).

## 4. Proibição de Credenciais e Segredos no Frontend e Repositório Público
- Nunca armazene, incorpore ou exponha usuários reais, senhas, chaves de API, tokens JWT, chaves privadas, certificados TLS reais do laboratório ou segredos do Wazuh no código frontend, em variáveis `VITE_*`, em fixtures ou no histórico Git público.
- Toda autenticação privilegiada com o Wazuh pertence exclusivamente ao backend de integração (`server/`), alimentado por `.env` local (ignorado pelo Git) e certificados públicos em `./certs/`.

## 5. Transparência de Dados (Real vs. Demonstrativo)
- Nunca apresente dados simulados ou demonstrativos como monitoramento em tempo real.
- No modo real (`live`), quando o BFF, o Wazuh Manager ou o Wazuh Indexer estiverem indisponíveis, exiba explicitamente estados indisponíveis ou não verificados (`—`, `No Data Available`, `Not Connected`, `Unverified`).
- Na futura versão demonstrativa pública (`demo`), utilize um dataset determinístico baseado no schema real do Wazuh, explicitamente identificado como modo demonstração, reutilizando as mesmas regras de negócio da camada compartilhada (`src/domain/`).
- Dados estáticos de planejamento (como a topologia VLSM do Cisco Packet Tracer) devem permanecer claramente identificados como planejamento estático, nunca como telemetria ao vivo.

## 6. Simplicidade Arquitetural e Desempenho
- Evite dependências pesadas ou abstrações desnecessárias; mantenha o bundle leve e compatível com hospedagem estática na Vercel e máquinas com 8 GB de RAM.
- Priorize React + TypeScript + Tailwind CSS + Lucide React, SVGs nativos e testes nativos com `node:test`.

## 7. Respeito ao Escopo de Cada Etapa e Verificação Obrigatória
- Implemente estritamente o que pertence à etapa autorizada no momento, sem antecipar etapas futuras sem aprovação explícita.
- Após alterações relevantes, execute a suíte de testes (`npm test`), a checagem de tipos TypeScript e a validação do build de produção (`vite build`), garantindo ausência de regressões, de imports server-only no frontend e de segredos no bundle.
