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
