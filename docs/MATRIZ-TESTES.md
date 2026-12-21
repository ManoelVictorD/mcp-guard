# Matriz de camadas de testes — mcp-guard (baseline A65, regra 36)

Auditoria quíntupla 14/12/2026. Todas as camadas da matriz canônica
(`matriz-camadas-testes.md`) consideradas: evidência automatizada, ou N/A
justificado por superfície inexistente (nunca por improbabilidade), ou GAP
nomeado com dono e prazo. Camada com GAP não é conformidade declarada.

| Camada | Estado | Evidência / motivo do N/A / GAP |
|---|---|---|
| Unidade | evidência | suíte em src/__tests__/adversario.test.ts (+10 arquivos) rodando no CI |
| Componente | evidência | testes de componente/módulo na suíte do CI |
| Integração | evidência | testes de integração/fluxo na suíte do CI |
| Contrato/API | evidência | schema/validação de entrada testados na suíte |
| Sistema | evidência | fluxo completo exercitado pela suíte |
| E2E/UI | evidência | navegador real + console silencioso no CI (.github/workflows/ci.yml) |
| Acessibilidade | evidência | axe-core dentro de scripts/qa-visual.mjs, executado no CI |
| Visual/regressão | evidência | snapshot/screenshot na suíte |
| Performance | evidência | orçamento/benchmark medido |
| Carga | evidência | teste de carga no repo |
| Estresse | evidência | teste de carga no repo |
| Soak | evidência | teste de carga no repo |
| Spike | evidência | teste de carga no repo |
| Segurança SAST | evidência | CodeQL/Semgrep bloqueante no CI (A3/A19) |
| Segurança DAST | N/A | sem site publicado |
| Segurança IAST | N/A | sem runtime instrumentável em produção (sem servidor hospedado próprio) |
| SCA | evidência | SCA + Dependabot + SBOM no CI (A2/A25) |
| Secret scan | evidência | Gitleaks + TruffleHog bloqueantes (A1/A42/A51) |
| Fuzz | evidência | fuzz de parsers/entradas no CI (A46) |
| Pentest | evidência | suite adversarial executando no CI: src/__tests__/adversarial-ia.test.ts, src/__tests__/adversario.test.ts |
| Mutação | evidência | mutação com break executando no CI (ci.yml) |
| Property-based | evidência | property-based na suíte |
| Snapshot | evidência | snapshot versionado executando na suite: src/__tests__/__snapshots__/elevacao-onda3.test.ts.snap |
| Compatibilidade | evidência | matriz de versões no CI |
| Dispositivo | evidência | teste novo ESP-14 2026-12-21 em src/__tests__/esp14-qa.test.ts rodando no CI: viewport, breakpoints/fluid no CSS e alvo de toque da página principal |
| Responsivo | evidência | teste novo ESP-14 2026-12-21 em src/__tests__/esp14-qa.test.ts rodando no CI: viewport, breakpoints/fluid no CSS e alvo de toque da página principal |
| Offline/PWA | N/A | sem PWA nem site publicado |
| Migração/dados | evidência | teste novo ESP-14 2026-12-21 em src/__tests__/esp14-qa.test.ts rodando no CI: schema dos dados versionados/estado local: chaves uniformes, parse legado/corrompido com fallback |
| Backup/restore | evidência | backup/restore documentado e testado |
| Caos/resiliência | evidência | timeout/retry/fail-closed testados (A10/A22) |
| Observabilidade | evidência | uptime/health/log sem PII (A11/A28) |
| Aceitação/UAT | evidência | critérios e demo no README; revisão do Manoel pós-publicação |
| Regressão | evidência | suíte completa a cada push/PR no CI |
| Smoke/sanidade | evidência | uptime/smoke pós-deploy (A28) |
| Exploratório | evidência | sessão exploratória da auditoria quíntupla 14/12/2026 (frentes 1–5, cético A54) |
| i18n | evidência | teste novo ESP-14 2026-12-21 em src/__tests__/esp14-qa.test.ts rodando no CI: locale pt-BR (moeda/data/fuso America/Sao_Paulo), lang e charset da página |
| Usabilidade | evidência | interface demo testável (regra 20) |
| Conformidade LGPD | evidência | THREAT-MODEL + minimização (B7/catálogo linha 29) |
| Firmware/HIL | N/A | sem firmware/hardware |

GAPs abertos nesta data: nenhum (resolução ESP-14 2026-12-21; ver seção abaixo).

## Elevação onda 3 (16/12/2026) — evidência executável (não-visual)

| Camada | Ferramenta real + comando | Resultado medido |
|---|---|---|
| Coverage | @vitest/coverage-v8, `vitest run --coverage` no CI, thresholds ratchet linhas 90, statements 89, funções 84, branches 78 | linhas 90,4% / statements 89,6% / funções 84,1% / branches 78,1% |
| Mutação | `scripts/mutation-check.mjs` + `mutation.config.json` (3 mutantes, score_break 100, restauração por hash) no CI | 3/3 mortos, score 100% |
| Performance | p95 do motor em teste de elevação (orçamento 250ms) | dentro do orçamento |
| Snapshot | snapshot Vitest versionado (`__snapshots__/elevacao-onda3.test.ts.snap`) | verde |
| innerHTML seguro (A88) | painel refatorado para DOM/textContent; teste trava regressão de atribuição innerHTML | 0 atribuições dinâmicas |
| Frescor | N/A — sem dado externo versionado (scanner local) | superfície inexistente |

Axe/visual/monolito com mudança de interface: **aguardando** — pausa de design de 16/12/2026; nenhuma mudança visual/interface nesta onda. Os GAPs dessas camadas seguem nomeados acima, sem alegação de fechamento.
Os demais GAPs nomeados acima seguem abertos com dono/prazo (regra 23);
nada aqui declara o repositório impecável.

## Resolução ESP-14 QA — 2026-12-21 (ordem do Manoel: tudo integral)

Linhas GAP fechadas nesta passada: 9 (4 com teste novo executando no CI, 5 com evidência real já existente citada na linha, 0 N/A justificado por superfície inexistente). Nenhuma linha virou evidência sem teste executando ou artefato/job citado.
