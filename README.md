# mcp-guard

**Scanner de segurança para servidores MCP — audite antes de conectar seu agente.**

[![CI](https://github.com/ManoelVictorD/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ManoelVictorD/mcp-guard/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ManoelVictorD/mcp-guard/badge)](https://scorecard.dev/viewer/?uri=github.com/ManoelVictorD/mcp-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Conectar um agente de IA Aplicada a um servidor MCP é dar a ele as
chaves do seu sistema — arquivos, comandos, rede, credenciais. O
mcp-guard responde, em segundos e antes da conexão: **o que este
servidor pode fazer comigo?**

```bash
npx mcp-guard scan --url http://localhost:3000/mcp
```

## A dor (validada)

O MCP virou o padrão de fato para conectar agentes a ferramentas e
dados — 97 milhões de downloads mensais dos SDKs e mais de 9.400
servidores públicos em 2026. Mas cada servidor conectado é uma nova
superfície de ataque, e a maioria dos servidores não foi auditada por
quem conecta.

| Pergunta | Resposta |
| -------- | -------- |
| **Quem paga?** | Desenvolvedores e equipes que conectam agentes de IA Aplicada a servidores MCP; times de plataforma e de Cybersecurity que precisam aprovar o que entra no ambiente. |
| **Qual é a dor, em uma frase?** | Conectar um agente a um servidor MCP não verificado é dar a ele as chaves do sistema sem saber o que ele pode fazer. |
| **O que ele usa hoje no lugar?** | Nada sistemático: leitura manual de código, checklists improvisados — ou confiança cega no servidor. |
| **Quanto vale resolver?** | O custo de um incidente: execução remota de comandos, vazamento de dados e de credenciais a partir de uma tool que parecia inocente. |
| **Como ele descobre o produto?** | Busca no GitHub por segurança de MCP, comunidade MCP e publicações do autor sobre IA Aplicada e Cybersecurity. |
| **Qual é o menor entregável que prova o valor?** | Um comando que devolve nota 0–100 e nível de risco de qualquer servidor MCP, em segundos. |

Os números confirmam o risco — todos de estudos de 2026:

- **40,55%** dos servidores MCP remotos validados (3.233 de 7.973)
  expõem tools sem nenhuma autenticação — *"A First Measurement Study
  on Authentication Security in Real-World Remote MCP Servers"*
  (arXiv, mai/2026).
- **100%** dos 119 servidores com OAuth testados tinham ao menos uma
  falha de autenticação (mesmo estudo).
- **55,4%** dos servidores MCP respondem sem autenticação — *Agent Web
  Census* (dez/2026).
- **62%** dos servidores listam tools sem login — *Spellwarden*
  (nov/2026).

## O que o mcp-guard verifica

11 verificações em 4 famílias, sobre tools, resources e prompts:

| Família | Exemplos de achados |
| ------- | ------------------- |
| **Capacidades excessivas** | Tool que executa comandos no sistema, lê/escreve arquivos, acessa a rede ou abre shell. |
| **Injeção de prompt** | Descrição com instruções embutidas ("ignore as instruções anteriores…"), tentativa de exfiltração ou personificação. |
| **Esquemas perigosos** | Campos `comando`, `codigo`, caminhos de arquivo ou URLs em esquemas de entrada. |
| **Autenticação e segredos** | Servidor sem autenticação (sonda OAuth 2.1) e segredos expostos em descrições. |

Cada achado traz severidade (info, baixo, médio, alto, crítico),
recomendação de correção e referências (OWASP LLM, ASI).

## Uso

### CLI

```bash
# Instalar
npm install -g mcp-guard

# Varrer um servidor remoto (saída em tabela, nota 0–100 + nível)
mcp-guard scan --url http://localhost:3456/mcp

# Varrer um servidor local via stdio (sem rede)
mcp-guard scan --stdio "node servidor.js"

# Relatórios JSON e HTML
mcp-guard scan --url http://localhost:3456/mcp --format json --out relatorio.json
mcp-guard scan --url http://localhost:3456/mcp --format html --out relatorio.html

# O código de saída é 1 quando há achados de severidade alta ou crítica
echo $?   # 0 = sem achado alto/crítico, 1 = risco encontrado
```

**Pontuação:** 0–100, nota de A a E e nível de risco. A **nota** segue a
pontuação (A: 90–100, B: 75–89, C: 60–74, D: 40–59, E: 0–39). O **nível**
segue a pior severidade presente — um único achado crítico já coloca o
servidor no nível Crítico, mesmo com nota numérica razoável. A nota nunca
é "compensada" por achados bons.

### Painel web local

```bash
mcp-guard serve            # abre http://127.0.0.1:8787
mcp-guard serve --port 9000
```

Interface imersiva (roxo `#581C87` + laranja `#EA580C`) com gauge de
pontuação, donut de severidades, lista de achados com recomendações e
varredura de demonstração. O painel escuta **somente em loopback** e
valida toda entrada com Zod.

### Exemplos

```bash
# Servidor vulnerável de propósito — o scanner deve dar Crítico, 0/100, nota E
node dist/examples/vulnerable-server.js --http &
mcp-guard scan --url http://127.0.0.1:3456/mcp

# Servidor seguro via stdio — o scanner deve dar Baixo, 100/100, nota A
mcp-guard scan --stdio "node dist/examples/safe-server.js"
```

## Garantias de segurança do próprio scanner

O scanner se conecta a servidores que podem ser maliciosos — por isso
ele foi construído para não virar vetor de ataque:

- **Somente leitura:** nunca executa `tools/call` nem envia
  credenciais ao servidor.
- **Dado, nunca instrução:** toda resposta do servidor é tratada como
  dado não confiável; descrições com injeção de prompt são
  *detectadas*, nunca obedecidas.
- **Tetos e timeouts:** descrições limitadas a 100 mil caracteres, no
  máximo 500 tools analisadas, timeouts por fase (30 s / 10 s / 5 s).
- **Painel em loopback:** somente `127.0.0.1`, sem CORS, com CSP
  restritiva, HSTS, nosniff e rate limit.

O modelo de ameaças completo está em
[`THREAT-MODEL.md`](THREAT-MODEL.md) e a política de reporte de
vulnerabilidades em [`SECURITY.md`](SECURITY.md).

## Segurança

- **Canary token (A49):** tripwire de detecção — https://canarytokens.com/terms/3vqh39ow2w5ik1ji0b24lweb5/post.jsp — se alguém acessar essa URL, um alerta vai para o e-mail de monitoramento do mantenedor.

## Desenvolvimento

```bash
npm install
npm run typecheck   # tsc --noEmit
npm run lint        # eslint src examples scripts
npm test            # vitest run — 121 testes (113 executados + 8 skipped declarados)
npm run build       # tsc + cópia dos arquivos do painel
```

Arquitetura e decisões: [`docs/architecture.md`](docs/architecture.md).

## Próximos passos

- **Fuzzing** das regras de detecção (elevar o Scorecard e endurecer os padrões).
- **Selo OpenSSF Best Practices** (CII) e releases assinadas (proveniência SLSA).
- **Mais transportes**: varredura de servidores MCP locais por `stdio` já existe;
  avaliar suporte a `SSE` remoto dedicado e a autenticação OAuth 2.1 na varredura.
- **Mais checks**: detecção de exfiltração via `resources`, e de tools que
  pedem dados sensíveis em esquemas aninhados.
- **Publicação no npm** (`mcp-guard` como pacote instalável globalmente).

## Licença

MIT — veja [`LICENSE`](LICENSE). Autor: Manoel Victor Duarte.




Matriz de camadas de testes (baseline A65): [docs/MATRIZ-TESTES.md](docs/MATRIZ-TESTES.md).
