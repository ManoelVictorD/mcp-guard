# Arquitetura — mcp-guard

> Versão 1.0.0 — 2026-12-07.

## Visão geral

O mcp-guard é um scanner de segurança para servidores MCP, com duas
interfaces sobre o mesmo núcleo: uma **CLI** e um **painel web local**.
O núcleo é uma biblioteca TypeScript que fala o protocolo MCP com o SDK
oficial, lista as primitivas expostas pelo servidor, aplica regras de
detecção e produz uma pontuação com achados e recomendações.

```
┌──────────────┐      ┌──────────────────────────┐
│  CLI (scan)  │      │  Painel web (loopback)   │
│  src/cli.ts  │      │  src/panel/server.ts     │
└──────┬───────┘      └────────────┬─────────────┘
       │                           │
       ▼                           ▼
┌────────────────────────────────────────────────┐
│  Núcleo do scanner — src/scanner/              │
│  connect → scan → checks → score → report      │
└────────────────────────────────────────────────┘
       │
       ▼
┌────────────────────────────────────────────────┐
│  Servidor MCP alvo (Streamable HTTP / SSE)     │
│  — tratado como NÃO CONFIÁVEL —                │
└────────────────────────────────────────────────┘
```

## Módulos

| Módulo | Responsabilidade |
| ------ | ---------------- |
| `src/scanner/connect.ts` | Conexão com o servidor (Streamable HTTP e SSE), sonda de autenticação (401/403 sem credencial) e timeouts. |
| `src/scanner/scan.ts` | Orquestração da varredura: lista tools, resources e prompts (com tolerância a `MethodNotFound`), aplica os checks e monta o resultado. |
| `src/scanner/patterns.ts` | Padrões de detecção (multilíngues pt-BR/en, por radical) e propriedades perigosas de esquema. |
| `src/scanner/checks/tools.ts` | Checks sobre tools: capacidades excessivas, injeção de prompt, esquemas perigosos, segredos expostos. |
| `src/scanner/score.ts` | Pontuação 0–100, nota (A–E) e nível (Baixo → Crítico), ponderada por severidade. |
| `src/scanner/report.ts` | Relatórios JSON e HTML autocontido. |
| `src/scanner/validate.ts` | Validação Zod de entradas (URL, opções) e erros genéricos. |
| `src/scanner/types.ts` | Tipos do domínio (achado, severidade, resultado, níveis). |
| `src/cli.ts` / `src/index.ts` | Interface de linha de comando e ponto de entrada (`main()`). |
| `src/panel/server.ts` | Servidor HTTP do painel (loopback, headers de segurança, rate limit, validação Zod). |
| `src/public/` | Interface do painel (HTML/CSS/JS, identidade roxo/laranja). |
| `examples/` | Servidor vulnerável e servidor seguro, para validação do scanner. |

## Fluxo de uma varredura

1. **Validação** — a URL e as opções passam por Zod (`validate.ts`).
2. **Conexão** — o cliente MCP conecta por Streamable HTTP (com
   fallback SSE) com timeout de 10 s (`connect.ts`).
3. **Sonda de auth** — uma requisição sem credencial: 401/403 indica
   que o servidor *exige* autenticação (achado informativo); qualquer
   outro comportamento segue para a varredura.
4. **Listagem** — `tools/list`, `resources/list` e `prompts/list`.
   `MethodNotFound` (-32601) em um tipo significa "o servidor não tem
   esse tipo de item", não erro de conexão.
5. **Checks** — cada tool/resource/prompt passa pelos padrões de
   `patterns.ts` e pelos checks de `checks/tools.ts`. Tudo o que vem
   do servidor é tratado como dado, nunca como instrução.
6. **Pontuação** — `score.ts` soma os pesos por severidade e atribui
   nota e nível.
7. **Relatório** — `report.ts` gera JSON e/ou HTML autocontido.

## Decisões de arquitetura

### Somente leitura, sempre

O scanner **nunca** executa `tools/call`. Essa é a decisão de segurança
mais importante do projeto: um servidor malicioso não pode fazer o
scanner agir em nome do usuário. A varredura observa o que o servidor
*declara* que pode fazer; a execução é problema de quem opera o agente.

### SDK oficial, sem protocolo na mão

Toda a comunicação MCP passa por `@modelcontextprotocol/sdk` (1.32.2).
Não reimplementamos o protocolo: menos código próprio, menos superfície
de erro e compatibilidade garantida com a evolução do MCP.

### Detecção por padrões, não por nomes

Os checks usam radicais e padrões multilíngues (pt-BR e en) sobre
descrições e esquemas, não igualdade de nomes de tools. Um servidor
que renomeia `executar_comando` para `rodar_tarefa` continua sendo
detectado pelo conteúdo da descrição e do esquema.

### Tetos e timeouts em todas as fases

- Descrições: 100.000 caracteres (`MAX_DESCRIPTION_CHARS`).
- Tools analisadas: 500 (`MAX_TOOLS_ANALYZED`).
- Timeouts: 30 s (varredura), 10 s (protocolo/conexão), 5 s (sonda
  OAuth), 35 s (requisição do painel).
- Corpo do painel: 64 KB; rate limit: 1 varredura a cada 2 s por IP.

Sem esses tetos, um servidor hostil poderia travar o scanner com
volume (negação de serviço).

### Painel local, sem rede

O painel escuta somente em `127.0.0.1`, sem CORS, com CSP restritiva e
demais headers de segurança. Ele é uma interface de conveniência sobre
o mesmo núcleo — não um serviço.

### Identidade visual própria

O painel usa a identidade do projeto — roxo `#581C87`, laranja
`#EA580C`, branco `#F8FAFC` — deliberadamente distinta da identidade
da Armadaine (navy/teal/âmbar). Cada projeto tem a sua identidade.

## Limites conhecidos

- A detecção é heurística: ofuscação deliberada avançada pode escapar
  dos padrões (ver `THREAT-MODEL.md`, risco residual 1).
- O scanner analisa o comportamento **exposto pelo protocolo**, não o
  código-fonte do servidor.
- Servidores que exigem autenticação só são varridos até onde o acesso
  sem credencial alcança; a sonda registra a exigência de auth como
  achado informativo.

## Desenvolvimento

```bash
npm install
npm run typecheck   # tsc --noEmit
npm run lint        # eslint src examples scripts
npm test            # vitest run
npm run build       # tsc + cópia dos arquivos do painel
```

Testes: 74 testes (Vitest) cobrindo padrões, checks, pontuação,
relatórios, validação, varredura e painel.
