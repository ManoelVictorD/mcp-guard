# RUNBOOK de operacao: mcp-guard (ESP-20)

Superficie operada: scanner local (CLI mais painel em loopback), sem conta, sem dado persistido e sem credencial; nao ha site publico do painel. Procedimento derivado do
proprio repositorio (README, workflows, docs/SLO.md, docs/ROLLBACK.md,
SUPPORT.md e SECURITY.md) em 2026-12-23. Nada aqui inventa servico,
contato ou numero que o repositorio nao declare.

## Subida

`npm ci --ignore-scripts`, `npm run build` (tsc mais copia do painel) e `npm start` para o painel local; conferencia com `npm test` e `npm run typecheck`. Antes de publicar: CI verde no HEAD, design-lint e
orcamento de performance verdes, e conferencia visual da pagina ou
do painel quando a mudanca toca interface.

## Saude

CI de push roda lint, typecheck, testes com coverage e `npm run qa-visual`; nao ha uptime publico porque o servico e local por desenho. Objetivo e orcamento de erro em docs/SLO.md.

## Sintomas e primeiros sinais

Pagina fora do ar ou com conteudo estranho, workflow de uptime ou de
CI em falha, relato de usuario pela issue ou pelo canal de seguranca,
e alerta de dependencia (Dependabot, CodeQL ou secret scanning).

## Onde olhar: logs, métricas e health

Aba Actions do repositorio (CI, Pages, uptime, ZAP), logs do servico
quando auto-hospedado, e docs/SLO.md para o objetivo medido. O
canario de seguranca do repositorio nunca e acessado nem citado por
URL neste procedimento.

## Diagnóstico passo a passo

1. Confirmar o sintoma na superficie real, sem acessar link suspeito.
2. Identificar o ultimo commit e a ultima release boa.
3. Separar falha de publicacao, de dependencia e de conteudo.
4. Reproduzir localmente antes de corrigir, com teste que falha.

## Mitigação

vulnerabilidade no scanner: reproduzir localmente com servidor MCP de exemplo em `examples/`, corrigir, cobrir com teste e publicar release; nenhum dado de usuario fica no servico (docs/INCIDENT-RESPONSE.md).

## Rollback

ultima release boa do GitHub Releases; voltar o binario/pacote dela e rodar a suite antes de reusar (docs/ROLLBACK.md). Procedimento completo em docs/ROLLBACK.md.

## Alerta por taxa de queima do orçamento de erro

Com o orcamento de erro de docs/SLO.md: queima de 14,4x em janela de
1 h com confirmacao em 5 min pede mitigacao imediata; queima de 6x
em janela de 6 h com confirmacao em 30 min pede correcao no mesmo
dia. Abaixo disso, registrar e acompanhar no ciclo normal.

## Escalação

Mantenedor unico: Manoel Victor Duarte. issue de melhoria ou bug sem dado pessoal (SUPPORT.md); seguranca pelo reporte privado do GitHub, confirmacao em ate 3 dias uteis (SECURITY.md).

## Pós-incidente

Registrar causa, impacto, correcao e teste de regressao no
CHANGELOG e, quando houver licao de processo, em
docs/INCIDENT-RESPONSE.md. Fechar so com CI verde no HEAD publicado
e a superficie conferida ao vivo.
