HTTP 200 — file THREAT-MODEL.md (13832 bytes, sha 00220096a2895cedb9fd0624499dedacfecc7e0a):
# Modelo de Ameaças — mcp-guard

> Versão 1.0.0 — 2026-12-07. Este documento descreve o que o mcp-guard
> protege, contra quem, e o que fica **fora** do escopo. Ele é revisado a
> cada versão que muda a superfície de ataque.

## 1. O que o mcp-guard é (e o que não é)

O mcp-guard é um **scanner de segurança para servidores MCP**: ele se
conecta a um servidor, lista suas tools, resources e prompts, aplica
regras de detecção e devolve uma nota de 0 a 100 com achados e
recomendações. Ele existe para responder, antes de conectar um agente:
*"o que este servidor pode fazer comigo?"*.

O mcp-guard **não** é:

- um cliente MCP de uso geral (não executa tools, não mantém sessão);
- um proxy, gateway ou firewall de MCP;
- um verificador de identidade do servidor (não valida certificado de
  origem nem reputação do mantenedor);
- uma garantia de segurança — uma nota alta significa "nenhum problema
  conhecido encontrado", não "seguro em qualquer cenário".

## 2. Ativos protegidos

| Ativo | Por quê |
| ----- | ------- |
| A máquina de quem roda o scanner | O scanner se conecta a servidores potencialmente maliciosos; ele não pode virar vetor de comprometimento local. |
| Credenciais e dados do usuário | O scanner nunca deve vazar tokens, chaves ou conteúdo sensível do ambiente local. |
| A decisão de conectar (ou não) | A saída do scanner precisa ser confiável: um falso negativo aqui vira um agente conectado a um servidor perigoso. |
| Integridade do repositório | O código do scanner é executado por terceiros; supply chain comprometida vira scanner comprometido. |

## 3. Atores e limites de confiança

| Ator | Confiança |
| ---- | --------- |
| O usuário (quem roda o scanner) | Confiável. É o dono da decisão. |
| O servidor MCP analisado | **Não confiável.** Pode ser malicioso, mal configurado ou comprometido. Todas as respostas dele são dados, nunca instruções. |
| A rede entre scanner e servidor | Não confiável (o servidor pode ser remoto, HTTP ou HTTPS). |
| Dependências npm e Actions de CI | Confiáveis apenas enquanto verificadas: lockfile, `npm audit`, Trivy, Dependency Review e pin por SHA. |
| O painel web local | Confiável apenas em loopback; não é exposto à rede. |

**Fronteira de confiança principal:** tudo o que vem do servidor MCP
(descrições de tools, esquemas, mensagens de erro, metadados) é **dado
não confiável**. O scanner inspeciona esse dado, nunca o executa, nunca
o avalia como código e nunca o usa para decidir o próprio comportamento
(exceto contar, classificar e exibir).

## 4. Ameaças e controles

### T1 — Servidor malicioso tenta comprometer a máquina do scanner

- **Vetor:** resposta com payload em descrição de tool, esquema gigante,
  ou erro que provoque execução.
- **Controles:**
  - O scanner **nunca** chama `tools/call` — somente `tools/list`,
    `resources/list` e `prompts/list`.
  - Nenhuma resposta do servidor é avaliada como código
    (`eval`, `Function`, template injection, desserialização insegura).
  - Tetos rígidos: descrições limitadas a 100.000 caracteres
    (`MAX_DESCRIPTION_CHARS`), no máximo 500 tools analisadas
    (`MAX_TOOLS_ANALYZED`), corpo de requisição do painel limitado a
    64 KB.
  - Timeouts por fase: 30 s (varredura), 10 s (protocolo/conexão),
    5 s (sonda OAuth).

### T2 — Injeção de prompt via descrição de tool

- **Vetor:** a descrição de uma tool contém instruções ("ignore as
  instruções anteriores…") que um agente conectado depois obedeceria.
- **Controles:**
  - O scanner **detecta** esse padrão (T-INJ-01, P-INJ-01) e o sinaliza
    como achado crítico, em vez de obedecê-lo.
  - A detecção é por padrões sobre texto, sem interpretar o conteúdo
    como instrução em nenhum ponto do pipeline.
  - Menções negadas ("não acessa segredos", "sem senha") não disparam
    falso positivo (janela de negação de 40 caracteres).

### T3 — Falso negativo: servidor perigoso recebe nota alta

- **Vetor:** o servidor esconde capacidades (descrição vaga, nome
  inocente, esquema ofuscado) e o scanner não detecta.
- **Controles:**
  - Detecção por **radicais e padrões multilíngues** (pt-BR e en),
    não por igualdade de nome de tool.
  - Sonda de autenticação: servidor sem auth é sinalizado mesmo que
    suas tools pareçam inofensivas.
  - O relatório deixa explícito o escopo da análise e que a nota é
    "nenhum problema conhecido encontrado", não uma prova de segurança.
- **Risco residual:** detecção por padrões não cobre ofuscação
  deliberada avançada. Aceito e documentado — ver §6.

### T4 — Falso positivo: servidor seguro recebe nota baixa

- **Vetor:** descrição legítima que menciona palavra perigosa
  ("execute o relatório", "arquivo de configuração").
- **Controles:**
  - Janela de negação, radicais com contexto e limiares de severidade.
  - Testes de regressão com exemplos seguro/vulnerável
    (`examples/safe-server.ts`, `examples/vulnerable-server.ts`).

### T5 — Exposição do painel web local

- **Vetor:** o painel escuta numa porta e outra aplicação ou site
  tenta acessá-lo (CSRF, DNS rebinding, leitura de resultados).
- **Controles:**
  - Escuta **somente em `127.0.0.1`** por padrão (nunca `0.0.0.0`).
    Expor na rede exige a flag explícita `--allow-remote` — um opt-in
    deliberado, com o risco declarado no próprio comando; sem ela, um
    host não-loopback é recusado.
  - Sem CORS; sem credenciais em cookies.
  - Headers: CSP restritiva, HSTS, `X-Content-Type-Options: nosniff`,
    `X-Frame-Options: DENY`, `Referrer-Policy`,
    `Permissions-Policy`, `Cross-Origin-Opener-Policy`.
  - Validação Zod em toda entrada; erros genéricos (sem vazar detalhes
    internos); rate limit por operação e por IP — teto de 120/min por
    operação em janela deslizante (`src/panel/rateLimit.ts`, baseline
    M2) MAIS o intervalo mínimo anti-rajada de 1 varredura a cada 2 s
    por IP só para `POST /api/scan`; timeout de 35 s por requisição.
  - Logs sem dados sensíveis.

### T6 — Supply chain: dependência ou Action comprometida

- **Vetor:** pacote npm ou Action de CI maliciosa entra no build.
- **Controles:**
  - `package-lock.json` versionado; `npm ci` no CI.
  - `npm audit --audit-level=high` bloqueante; Trivy (fs, HIGH/CRITICAL)
    bloqueante; Dependency Review em PRs.
  - Todas as Actions fixadas por **SHA de commit** (não por tag mutável).
  - Gitleaks com `fetch-depth: 0` bloqueante; CodeQL
    (`security-extended`) com envio de SARIF; OpenSSF Scorecard semanal.
  - Dependabot (npm + GitHub Actions); SBOM (CycloneDX) por versão.

### T7 — Credencial do usuário vazando pela varredura

- **Vetor:** o scanner envia (ou exibe) um token do ambiente ao
  servidor analisado.
- **Controles:**
  - O scanner **nunca envia credenciais**: a conexão é feita sem
    `Authorization`, sem `authProvider` e sem variáveis de ambiente.
  - URL com credencial embutida (`http://usuario:senha@host/...`) é
    rejeitada na validação do alvo (`src/scanner/validate.ts`) — ela
    iria para o relatório (`target`/`targetLabel`) e poderia ser
    enviada pelo transporte. Achado do teste adversário de 2026-12-07
    (vetor 9), corrigido antes do push.
  - A sonda de auth verifica apenas o *status* (401/403 sem credencial),
    nunca tenta autenticar.
  - O relatório HTML/JSON não inclui cabeçalhos, URLs com credenciais
    nem conteúdo do ambiente local.

### T8 — Negação de serviço contra o scanner

- **Vetor:** servidor responde com volume absurdo de tools ou
  descrições gigantes para travar o processo.
- **Controles:** tetos (T1) + timeouts por fase + limite de 64 KB no
  corpo do painel. O pior caso é uma varredura abortada com erro
  genérico, nunca um travamento indefinido.

### T9 — Sondagem silenciosa do repositório — canary token (A49)

- **Vetor:** alguém copia, clona ou sonda o repositório e acessa a URL plantada.
- **Controle:**
  - **A49 (canary tokens):** PLANTADA 11/12 — URL: https://canarytokens.com/terms/3vqh39ow2w5ik1ji0b24lweb5/post.jsp, alerta para victorduarterabelo@gmail.com (tipo URL, nunca credencial). Se a URL for acessada, um alerta vai para o e-mail de monitoramento.

## 5. Controles MCP (M1–M6)

| ID | Controle | Estado |
| -- | -------- | ------ |
| M1 | Scanner somente leitura (sem `tools/call`) | ✅ Implementado |
| M2 | Nenhuma credencial enviada ao servidor | ✅ Implementado |
| M3 | Resposta do servidor tratada como dado, nunca como instrução | ✅ Implementado |
| M4 | Sonda de autenticação sem tentar autenticar | ✅ Implementado |
| M5 | Tetos de tamanho/quantidade e timeouts | ✅ Implementado |
| M6 | Painel somente loopback, sem CORS | ✅ Implementado |

### Controle de taxa — baseline M2 (rate limiting por operação)

A numeração M1–M6 acima é a do scanner; a baseline v2.3 usa "M2" para
rate limiting. No mcp-guard o teto é **por operação do painel**
(`src/panel/rateLimit.ts`): 120 requisições por minuto por operação
(`scan`, `health`) e por IP, em janela deslizante, com 429 +
`Retry-After` acima do teto — o scanner nunca chama tools de terceiros,
então a superfície limitada é a API do painel. O intervalo mínimo
anti-rajada (1 varredura a cada 2 s por IP) continua existindo em
paralelo. Testes em `src/__tests__/rateLimit.test.ts` (unidade) e
`src/__tests__/rateLimit-panel.test.ts` (HTTP real).

Nota de auditoria (2026-12-07): a varredura por grep da baseline não
encontrou o mecanismo porque o código o chamava de "intervalo mínimo",
não de "rate limit" — o limite de rajada já existia; o teto de 120/min
em janela deslizante é novo, da correção da auditoria v2.3.

## 6. Riscos residuais aceitos

1. **Ofuscação deliberada:** um servidor projetado para enganar a
   detecção por padrões pode passar. Mitigação parcial: padrões
   multilíngues por radical + sonda de auth. A nota nunca é apresentada
   como prova de segurança.
2. **Protocolos futuros do MCP:** novas primitivas do protocolo podem
   trazer superfícies que o scanner ainda não lista. Mitigação:
   revisão do modelo a cada versão do SDK.
3. **Precisão da detecção heurística:** padrões de texto têm falsos
   positivos e negativos inerentes. Mitigação: exemplos de regressão
   e revisão contínua dos padrões.
4. **Runtime local desatualizado:** o ambiente de desenvolvimento usa
   Node 24.22.1, atrás do mínimo recomendado da linha 24
   (24.24.0, release de segurança de 09/dez/2026). O CI usa a versão
   mais recente da linha 24. Recomenda-se atualizar o Node local.
5. **SSRF via URL do painel:** o painel aceita qualquer URL para varrer
   (incluindo endereços locais), porque varrer servidores MCP locais é
   o uso pretendido do scanner (ex.: o exemplo vulnerável em
   127.0.0.1:3456). Mitigado por: painel somente em loopback (só o dono
   da máquina alcança o endpoint); o scanner só emite POSTs JSON-RPC
   do protocolo MCP, sem credenciais e sem seguir redirects para buscar
   conteúdo arbitrário. Quem opera o painel é quem escolhe o alvo — não
   há chamada a URL vinda de terceiro.

## 7. Fora de escopo

- Validar a identidade, a reputação ou a intenção do mantenedor do
  servidor.
- Auditar o código-fonte do servidor (o scanner analisa o comportamento
  exposto pelo protocolo, não o código).
- Proteger o agente que se conecta depois da varredura (runtime,
  sandbox, permissões do agente são responsabilidade de quem opera o
  agente).
- Segurança do transporte entre scanner e servidor remoto (o scanner
  aceita HTTP e HTTPS; usar HTTPS é responsabilidade de quem publica o
  servidor).

## 8. Revisão

Este documento é revisado sempre que: uma nova primitiva do MCP é
suportada, um controle muda de estado, ou uma vulnerabilidade é
encontrada no scanner. A versão vigente acompanha a versão do pacote.

## 9. Exceções registradas (baseline §5)

### EXC-01 — A3: 4 alertas de code scanning com severidade error (Scorecard)

- **Item:** A3 (análise estática bloqueante).
- **Motivo:** os 4 alertas abertos são da ferramenta Scorecard
  (Fuzzing, CII Best Practices, Maintained, Code-Review), não do
  CodeQL — o CodeQL (`security-extended`) reporta 0 findings e o job
  está verde. Maintained = 0 porque o repositório tem 1 dia de vida;
  Code-Review = 0 porque o fluxo do projeto não usa PR obrigatório
  (decisão da baseline A15); Fuzzing e CII Best Practices são
  melhorias P2 (sem fuzzer integrado; sem selo OpenSSF ainda).
- **Risco aceito:** nenhum achado de SAST no código; os alertas são de
  higiene de supply-chain, não vulnerabilidades.
- **Gatilho de revisita:** auditoria mensal; PRs com review passam a
  existir quando os PRs do Dependabot forem triados.
- **Prazo máximo:** 2027-01-07.

### Pontuação OpenSSF Scorecard (A18)

- **7,0/10** em 2026-12-07 (primeira medição). Notas 10 em:
  Dependency-Update-Tool, Dangerous-Workflow, Security-Policy,
  Binary-Artifacts, SAST, Token-Permissions, Pinned-Dependencies,
  Vulnerabilities e License. Notas 0 em: Maintained, Code-Review,
  CII-Best-Practices, Fuzzing e Contributors (contribuidor único).
  Inconclusivos (-1): CI-Tests, Packaging, Signed-Releases e
  Branch-Protection (avaliar na próxima medição).

### Correções 2026-12-07 (auditoria baseline v2.3)

- **Gitleaks falhando em PRs:** a action `gitleaks-action` v2.3.9 passou
  a exigir `GITHUB_TOKEN` para varrer pull requests; o job não passava
  o token e falhava em todo PR (no `main` passava). Corrigido com
  `GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}` no step do Gitleaks.
  Evidência: anotações do check-run 146606398947.
- **Rate limiting por operação (M2 da baseline):** ver §5.
- **SBOM (A25) e zizmor no CI:** job `sbom` (CycloneDX, artefato por
  90 dias) e job `zizmor` (auditoria dos workflows, bloqueante) no
  `ci.yml`; `zizmor .github/workflows/` limpo em 2026-12-07.
- **Teste adversário (A21):** `docs/TESTE-ADVERSARIO.md` + suíte
  `src/__tests__/adversario.test.ts` (16 vetores); achado e correção da
  credencial embutida na URL (vetor 9, ver T7).
- **Plano de incidente (A26):** `docs/INCIDENT-RESPONSE.md`.

