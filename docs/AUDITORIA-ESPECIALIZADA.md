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
| AUD-09 | NÃO PASSA — aguardando cético independente | segunda verificação por agente diferente do construtor ainda não executada nesta passada; quem corrigiu não se autoaprova |
