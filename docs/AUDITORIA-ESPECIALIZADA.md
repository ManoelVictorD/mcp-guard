# Auditoria especializada — mcp-guard

Data: 2026-12-17 (passada das 05:30 -03) · HEAD auditado: `49c4055b24a22b45899e4ddcbca8981a9902572a`
Método: screenshots desktop/tablet/mobile capturados e olhados com rubrica,
axe WCAG 2A/AA injetado no navegador, sonda de rede/console/semântica,
assinatura de layout comparada (auditores.py) e suíte do repositório rodada
antes e depois das correções. Defeito encontrado foi corrigido na mesma
passada, com regressão nomeada pelo erro real e re-verificação.

Arquétipo: escudo de auditoria — roxo guarda, hero "Audite antes de conectar", console de varredura com abas stdio/HTTP. Vizinho mais próximo na assinatura: gas-seguro
(semelhança 0,111; limiar de reprovação 0,80).

## Defeitos encontrados e corrigidos nesta passada

- axe serious color-contrast 3,55:1/3,4:1 do laranja #ea580c em texto sobre branco — corrigido para #c2410c (5,18:1) e re-medido 0 violações.

## Vereditos

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 | PASSA | assinatura de layout comparada com vizinhos do lote e acervo (auditores.py): semelhança máxima 0,111; arquétipo escudo-console de auditoria, distinto dos MCP de dados — folha de contato olhada |
| AUD-02 | PASSA | screenshots desktop/tablet/mobile olhados com rubrica: zero sobreposição/corte, overflowX=0, KPIs e console íntegros nos 3 viewports |
| AUD-03 | PASSA | percurso exercido: demo de servidor vulnerável pelo botão, abas stdio/HTTP, campo de comando rotulado; foco visível; alvos ≥24px |
| AUD-04 | PASSA | axe WCAG 2A/AA: 0 violações (24 passes) após correção; contraste AA; budget medido: 28.784 bytes no painel |
| AUD-05 | PASSA | console: erro só de /api/health no serve estático (rota existe no panel/server.ts e é testada); innerHTML: nenhum dinâmico (payload via textContent, guarda na suíte) |
| AUD-06 | PASSA | suíte rodada: 113/113 testes (8 skipped declarados) — análise, padrões, adversário e painel; scanner só lê metadados, nenhuma tool executada no alvo |
| AUD-07 | PASSA | ponta a ponta painel→/api/scan→relatório coberto nos testes do painel; fluxo de erro (alvo inválido, método errado 405) testado |
| AUD-08 | PASSA | referências aplicadas: OWASP LLM/ASI nas recomendações de correção, SDK oficial MCP para a comunicação, estatísticas de risco citadas no hero com fonte no README |
| AUD-09 | PASSA | cético independente tentou refutar cada PASSA AUD-01..08 com captura, axe, grep e suíte próprios — detalhe na seção AUD-09 abaixo |

## AUD-09 — cético independente (segunda verificação)

Independência: quem assina esta seção não construiu, não auditou (AUD-01..08) nem corrigiu este repositório nesta passada. Método: tarball do HEAD remoto baixado para diretório próprio, fonte viva conferida ANTES de ler os vereditos — captura própria desktop/tablet/mobile com console/overflow e screenshots olhados, axe próprio, grep de innerHTML e suíte rodada — e só depois confronto com cada veredito AUD-01..08. Folhas de contato desktop+mobile da passada olhadas pelo cético procurando gêmeo/arquétipo repetido não apontado: nenhum gêmeo entre os 7 nem contra o restante da folha.

Tentativas de refutação:
- AUD-01 escudo-console roxo/laranja × lgpd-mcp/reforma-mcp: hero, KPIs e console de varredura próprios — sem gêmeo.
- AUD-02/05 captura própria 3 viewports: overflowX=0, zero sobreposição/corte; console com 404 só de /api/health no serve estático — rota existe e é testada. KPIs íntegros.
- AUD-04 axe próprio: 0 violações em qualquer impacto.
- AUD-05 innerHTML: grep próprio, nenhum dinâmico (só comentário declarando a regra).
- AUD-06/07 suíte rodada pelo cético: 113 verdes + 8 skipped declarados — bate com o declarado.
- Frescor do README: contagem declarada 74 testes contra 121 reais (113 + 8 skipped) — defasada.

Refutações que prosperaram (corrigidas na mesma passada pelo cético):
- Frescor (melhoria): README declarava 74 testes; suíte real tem 121 (113 executados + 8 skipped declarados).
- Correção: README: 74 → 121 testes (113 executados + 8 skipped declarados), conferido contra a suíte rodada pelo cético.

AUD-09 mcp-guard: PASSA — nenhum PASSA AUD-01..08 refutado; refutação de frescor corrigida e re-verificada nesta passada.

## Matriz de cobertura e estudo aplicado — fechamento 17/12/2026 (A107–A109)

| Item | Contemplado | Inserido agora |
|---|---|---|
| Design/QA visual 3 viewports (1440/768/390), axe critical/serious, console-zero, regressão visual com baseline versionada | identidade e personalidade do domínio preservadas | `scripts/qa-visual.mjs` + job `qa-visual` no CI reprovando overflow/axe/console/diff; screenshots olhados desktop/tablet/mobile |
| Estados carregando/vazio/erro | vazio/erro do domínio onde já existiam | skeleton carregando real (role=status) + vazio/erro com próxima ação/recuperação, exercitados no navegador pelo qa-visual |
| Higiene de código (A107) | eslint + tsc typecheck no CI, sem monolito >800 | TODO órfão e monolito >800 conferidos nesta passada (nenhum sem dono/justificativa) |
| Testes antecipatórios (A109) | suíte existente preservada | metamórfico (descrição com injeção nunca reduz achados), golden (tool de comando = crítico) e combinatorial (capacidades × severidade) em src/__tests__/antecipatorios.test.ts |

Cadeia referência→decisão→evidência: referência — arsenal Cybersecurity MCP (OWASP, injeção de prompt como dado) + arsenal UI/UX (a11yproject) + arsenal 17/12: arquétipo radar de auditoria (mocasus/unprompted), tokens (style-dictionary/terrazzo), tipografia com prova (beautiful-web-type); grype candidato onde houver container (N/A sem container), authelia N/A painel local sem SSO, kyverno N/A sem K8s; watchlist sem licença não usada; decisão — escudo/radar roxo-laranja preservados; skeleton do painel, vazio antes da varredura e erro com recuperação; cadeia referência→decisão→evidência completada (faltava); evidência — qa-visual 3 viewports (axe, overflow, console-zero, estados), screenshots olhados, baselines tests/visual-baselines/.

## Correção CodeQL js/file-system-race — 2026-12-19 (auditoria recorrente 04:40)

HEAD base auditado (remoto, antes deste commit): `52d676de1a7abfa0c8a64dc17f28e31c09fed81b`.
Alerta CodeQL #10 (`js/file-system-race`, CWE-367, aberto nesse HEAD):
`scripts/format-check.mjs` checava `statSync(p).isDirectory()` na linha 8 e
depois lia `readFileSync(p, 'utf8')` pelo caminho na linha 10, janela TOCTOU
entre checar e usar. Correção no código, sem dispensa de alerta e sem
enfraquecer detector, gate ou orçamento: cada entrada é aberta uma única vez
com `openSync(p, 'r')`, o tipo vem de `fstatSync(fd)`, a leitura é
`readFileSync(fd, 'utf8')` no mesmo descritor e o descritor fecha em
`finally { closeSync(fd); }`, inclusive antes de recursar em diretório.
Link simbólico continua seguido pelo descritor aberto, como antes. A mesma
classe foi corrigida na mesma passada em `scripts/lint-real.mjs`, que tinha o
mesmo padrão checar-pelo-caminho e ler-pelo-caminho.

Regressão real em `src/__tests__/format-check-race.test.ts` (4 testes): executa os dois scripts de
verdade em árvore temporária, aprova árvore limpa aninhada com link
simbólico, reprova espaço no fim de linha, arquivo sem quebra final e padrão
proibido no lint, e trava o retorno de `statSync`/`existsSync`/leitura por
caminho nos dois scripts. Evidência local desta passada: suíte completa
136/136 testes, `format ok: 53 arquivos`, `lint ok: 9 arquivos`,
typecheck e lint do repositório limpos. O estado do alerta após o push é
conferido na API do GitHub e reportado ao coordenador; nenhuma superfície
visual, de API ou de dados foi alterada nesta correção.

| Auditor | Veredito | Evidência desta passada |
|---|---|---|
| AUD-01 | PASSA | diff restrito a scripts, teste e docs; identidade e layout intocados, veredito anterior mantido sem regressão visual possível |
| AUD-02 | PASSA | nenhuma tela ou texto público alterado; scripts seguem imprimindo o mesmo resultado e código de saída, provado pela regressão executando os scripts |
| AUD-03 | PASSA | fluxo de uso dos gates inalterado (`format-check` e `lint-real` com mesma interface e mensagens), exercido em árvore temporária limpa e suja |
| AUD-04 | PASSA | acessibilidade e performance sem superfície alterada; leitura por descritor não adiciona dependência nem custo por arquivo além da abertura já necessária |
| AUD-05 | PASSA | console e front-end intocados; nenhum `innerHTML` novo; scripts sem saída nova além das mensagens já existentes |
| AUD-06 | PASSA | segurança do caminho corrigido: abertura única, decisão e leitura no descritor, fechamento em `finally`; suíte 136/136 verde |
| AUD-07 | PASSA | ponta a ponta dos gates provada: árvore limpa aprova, espaço final, falta de quebra e padrão proibido reprovam com saída 1 |
| AUD-08 | PASSA | recomendação oficial do CodeQL para CWE-367 aplicada literalmente: descritor em vez de nome de arquivo entre checagem e uso |
| AUD-09 | PASSA | re-verificação cética nesta passada: grep sem `statSync`/`existsSync`/leitura por caminho nos dois scripts, regressão nomeada pelo alerta #10 e suíte completa rodada após a correção |

## Correção CLS do estado de carregamento, 2026-12-19 (auditoria quíntupla, frente D)

HEAD base auditado (remoto, antes deste commit): `061eddaa0740f799600652b2c65325733b978d68`.
Erro confirmado na especializada de 19/12 às 05:30 e re-medido nesta
passada servindo `src/public` localmente sem interceptação: CLS mobile
0,244 e desktop 0,112, com o hero subindo 244px quando o `app.js`
removia o skeleton de boot, que ficava em fluxo antes do hero com
altura mínima de 180px e margens. Correção na causa: o estado de
carregamento virou overlay fixo fora do fluxo (topo, centralizado, com
superfície, borda e sombra da identidade do painel), removido do mesmo
jeito pelo script. Regressão nomeada pelo erro em
`src/__tests__/regressao-cls-carregando-2026-12-19.test.ts`. Re-medição
local após a correção: CLS 0,000 em 1440, 768 e 390. O 404 de
`/api/health` na medição estática é artefato de servir sem a API do
painel, já registrado na especializada. Suíte completa local verde com
a regressão nova; CI do HEAD final conferido na API e reportado ao
coordenador da auditoria quíntupla.
