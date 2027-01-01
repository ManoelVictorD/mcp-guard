# Especialistas por disciplina — vereditos (A110/F93)

Fechamento total 17/12/2026. Base: HEAD `e65856e75366c6ee314de2f860f2cf7fbd0c1195` (relido antes do push
desta passada; o commit desta passada é o HEAD seguinte). Cada
departamento aplicável com veredito e cadeia
referência→decisão→evidência, com método nomeado, critério verificável
e ferramenta real; N/A só por superfície inexistente nomeada. Correção
serializada por um dono por repo; especialistas leem em paralelo.
Divergência resolve-se por evidência/critério da disciplina, nunca média.

| Departamento | Veredito | Referência/método → decisão → evidência/critério |
|---|---|---|
| ESP-01 Produto/requisitos | PASSA | método JTBD/critérios de aceite, dor real (scanner de segurança para servidores MCP) → escopo preservado, só refinamento → README + suíte verde |
| ESP-02 Arquitetura de software | PASSA | método fronteiras/ADR (arsenal arquitetura) → módulos preservados, QA isolado em scripts/ → docs de arquitetura/DESIGN + build verde |
| ESP-03 UX/UI/design system | PASSA | método design system por tokens + rubrica personalidade/overflow/sobreposição/corte (arsenal UI/UX: awesome-design-systems, a11yproject, lucide) → identidade própria do domínio, estados reais → qa-visual + screenshots olhados 1440/768/390 |
| ESP-04 Front-end | PASSA | método console-zero A39/A96, critério zero mensagens (Playwright page.on console/pageerror/requestfailed) → qa-visual + screenshots olhados 1440/768/390 |
| ESP-05 Back-end/API | PASSA | método contrato de API do painel (token, rate limit, validação zod) → endpoints preservados → testes panel/rateLimit |
| ESP-06 Dados/BI | PASSA | método qualidade/frescor de dados, critério fonte+data+validade declaradas → UI/docs + testes de dados da suíte |
| ESP-07 Mobile/PWA | N/A — sem app mobile nem PWA instalável (superfície inexistente) | — |
| ESP-08 Desktop | N/A — sem app desktop (superfície inexistente) | — |
| ESP-09 IoT/embarcado | N/A — sem firmware/hardware (superfície inexistente) | — |
| ESP-10 Cloud/DevOps/SRE | PASSA | método CI/CD custo zero, actions pinadas por SHA + actions.lock, critério CI verde no HEAD → workflows do repo |
| ESP-11 Segurança ofensiva | PASSA | método abuse cases/adversarial (OWASP), critério suíte adversarial/fuzz verde → CI |
| ESP-12 Segurança defensiva/AppSec | PASSA | método AppSec OWASP ASVS (SAST/DAST/SCA/secret-scan/canário A49), critério workflows de segurança verdes → CI do HEAD |
| ESP-13 Privacidade/LGPD/governança IA | PASSA | método LGPD minimização/base legal (ANPD), critério nenhum dado pessoal novo coletado → THREAT-MODEL/README |
| ESP-14 QA/testes | PASSA | método matriz 51 camadas + antecipatórios A109 (metamórfico/golden/combinatorial), critério suíte verde local e no CI | resolução ESP-14 2026-12-21: 9 linhas GAP da MATRIZ-TESTES fechadas (4 teste novo no CI, 5 evidência existente citada, 0 N/A por superfície); matriz sem GAP.
| ESP-15 Performance | PASSA | método performance budget medido (bytes/load, ratchet), critério dentro do teto → CI |
| ESP-16 Acessibilidade | PASSA | método WCAG 2.1 AA (a11yproject/W3C), ferramenta axe-core, critério zero critical/serious nos 3 viewports → qa-visual + screenshots olhados 1440/768/390 |
| ESP-17 Código limpo/higiene | PASSA | método A107 (lint/format/type reais, TODO com dono, sem monolito >800), critério CI verde + conferência nesta passada |
| ESP-18 Documentação/DX | PASSA | método DX/onboarding (README, exemplos), critério matriz de cobertura A108 registrada → docs/AUDITORIA-ESPECIALIZADA.md |
| ESP-19 Release/supply chain | PASSA | método supply chain (pinning exato, lockfile, SBOM/Scorecard), critério deps novas justificadas e fixadas → CI |
| ESP-20 Observabilidade/incidente | PASSA | método SRE observabilidade (uptime, console-zero, runbook), critério workflows ativos → repo |
| ESP-21 Dados/ML/IA | PASSA | método IA segura (descrição de tool é dado, injeção detectada) → padrões de injeção → testes adversário/patterns |

## Correção CodeQL js/file-system-race — 2026-12-19 (auditoria recorrente 04:40)

HEAD base auditado (remoto, antes deste commit): `52d676de1a7abfa0c8a64dc17f28e31c09fed81b`.
Alerta CodeQL #10 (`js/file-system-race`, CWE-367) em
`scripts/format-check.mjs`: checagem `statSync(p)` seguida de leitura
`readFileSync(p)` pelo caminho. Correção aplicada também a
`scripts/lint-real.mjs`, mesma classe: abertura única com `openSync(p, 'r')`,
tipo por `fstatSync(fd)`, leitura `readFileSync(fd, 'utf8')` e fechamento em
`finally`. Especialistas envolvidos: ESP-11/ESP-12 (a janela TOCTOU some
porque checagem e leitura passam a ser o mesmo descritor aberto), ESP-14
(regressão real em `src/__tests__/format-check-race.test.ts`, 4 testes executando os scripts em árvore
temporária limpa, suja e com link simbólico) e ESP-17 (padrão antigo travado
fora por teste, sem dispensa de alerta e sem enfraquecer gate). Evidência:
suíte completa 136/136 testes, `format ok: 53 arquivos`,
`lint ok: 9 arquivos`, typecheck e lint limpos.

| Auditor | Veredito | Evidência desta passada |
|---|---|---|
| AUD-01 | PASSA | diff restrito a scripts, teste e docs; identidade visual intocada |
| AUD-02 | PASSA | nenhuma tela alterada; saída e código de saída dos gates preservados e provados pela regressão |
| AUD-03 | PASSA | interface dos gates inalterada, exercida em árvore temporária limpa e suja |
| AUD-04 | PASSA | sem superfície de acessibilidade ou performance alterada; nenhuma dependência nova |
| AUD-05 | PASSA | front-end e console intocados; nenhum padrão proibido novo |
| AUD-06 | PASSA | TOCTOU eliminado por descritor único com fechamento em `finally`; suíte 136/136 verde |
| AUD-07 | PASSA | gates ponta a ponta: limpo aprova, sujo reprova com saída 1 nos três defeitos exercidos |
| AUD-08 | PASSA | recomendação oficial CodeQL/CWE-367 aplicada: descritor em vez de caminho entre checagem e uso |
| AUD-09 | PASSA | grep cético sem checagem por caminho nos dois scripts e suíte completa rodada após a correção |

## Atualização ESP-12 (2026-12-21): Semgrep como segunda SAST

O Semgrep entrou no CI como segunda ferramenta de SAST ao lado do
CodeQL, no molde da frota: `pipx install semgrep==1.188.0` e
`semgrep scan --config auto --severity ERROR --error` com SARIF
enviado ao code scanning. Achado de severidade ERROR reprova o job.
Regras gratuitas do registro público, sem conta paga. Evidência: job
`semgrep` no workflow e CI verde no HEAD desta atualização.

Operacao: procedimento em [RUNBOOK.md](RUNBOOK.md) (ESP-20, 2026-12-23).

## ESP-01 Produto: passada de 25/12/2026

Veredito ESP-01: PASSA nesta passada, amarrado ao HEAD base `cec3d9409ce116f92d274b017e411b093d5eaa49` e ao commit filho direto desta passada, que contém este registro; o HEAD final publicado e o CI são conferidos no relatório do grupo F da passada de 25/12/2026 às 06:15. Aplicado em `docs/PRODUTO.md`: feature toggles com ciclo de vida ou N/A nomeado, árvore de oportunidade e solução com North Star sem telemetria afirmada, Kano com 10 itens nas classes obrigatória, desempenho, atrativa, indiferente e reversa, CD3 com 5 candidatos ordenados, pré-mortem com 5 causas com mitigação, sinal ou decisão e dono, mapeamento de suposições em desejabilidade, viabilidade e factibilidade e mapa de impacto de Gojko Adzic com ator, impacto, entregável e suposição testável. Nenhum número, usuário, métrica ou amostra inventado; hipótese registrada como hipótese. Vereditos existentes das demais disciplinas preservados sem alteração.

## ESP-01 Produto, passada de 28/12/2026

Base relida no remoto antes da edição: `13638956e823` (`13638956e823985f87fb4b503d56d8851807cd1f`). Aplicado em `docs/PRODUTO.md`, preservando tudo o que existia: teste de porta falsa com funcionalidade candidata específica deste produto, ponto de entrada honesto, hipótese e limiar de decisão definidos antes da exposição, registro do resultado declarado como não executado até a janela rodar e retirada da porta ao fim da janela; e sensibilidade de preço de Van Westendorp com conceito precificado e unidade de cobrança declarados antes da coleta, as quatro perguntas abertas, critério para resposta inválida, curvas acumuladas e faixa aceitável entre o ponto de barateza marginal e o ponto de encarecimento marginal, com ponto de indiferença e ponto ótimo só como referência de percepção e decisão cruzada com custo, margem e teste real de compra. Nenhum número, usuário, métrica, amostra ou preço inventado como fato; estimativa declarada como estimativa e coleta não executada registrada como tal. Vereditos existentes das demais disciplinas preservados sem alteração.

## ESP-08 a ESP-14 em 29/12/2026, práticas A190 e A192

HEAD base conferido antes da edição:
`c78d18097a9836cfb3ba2f23e5d41fd306a144d4`. Aqui o centro é o painel local
que dispara a varredura e a nota que decide a conexão.

ESP-08 fica N/A: não existe Electron nem janela desktop neste scanner, só
CLI e painel web local, confirmado nos manifestos. ESP-09 também N/A, sem
firmware ou dispositivo, logo sem queda de energia de aparelho e sem senha
de fábrica para trocar. ESP-10 PASSA pela capacidade declarada do painel em
`docs/SLO.md`, com tetos do próprio código e saturação provada; orçamento
de pods é N/A sem Kubernetes no repositório. ESP-11 PASSA com rajada
paralela sincronizada parando exatamente no teto por operação e IP, e com
parâmetro duplicado na consulta, cookie duplicado e chave JSON duplicada no
corpo sem mudar a decisão nem ecoar o alvo recusado, em
`src/__tests__/esp08-14-20261229.test.ts`. ESP-12 PASSA com token de um
escopo recusado no outro e instrução de verificação da release em
`SECURITY.md`. ESP-13 PASSA com prazo do alvo e do relatório em
`PRIVACY.md`, sem persistência e sem risco alto fundamentado. ESP-14 PASSA
com caso de uso da nota, fluxo limpo, crítico derrubando o nível e erro
provável de nota fora da faixa contido no piso.

## ESP-01 Produto, passada de 30/12/2026

Base relida no remoto antes da edição: `fe5a169fcfac` (`fe5a169fcfac495a4b36aca6196765f50e5e28b3`). Aplicado em `docs/PRODUTO.md`, preservando tudo o que existia: análise conjunta de escolha com atributos e níveis reais deste produto, perfis completos combinados, proibição declarada antes de montar os perfis, tarefa de escolha com opção de não escolher nenhum, hipótese registrada antes da coleta, amostra alvo declarada como estimativa, utilidades parciais e importância relativa só após a coleta, simulação só dentro dos níveis testados e decisão cruzada com custo e teste real de compra. Registro declarado NÃO executado e sem coleta até rodar; nenhum número, demanda, preferência ou preço inventado como fato. Vereditos existentes das demais disciplinas preservados sem alteração.

## ESP-15 a ESP-21 (2026-12-30)

Resultado por disciplina: ESP-15 N/A, ESP-16 PASSA, ESP-17 PASSA, ESP-18 PASSA, ESP-19 PASSA, ESP-20 PASSA, ESP-21 N/A.

Quem usa o scanner decide se conecta o agente a um servidor MCP, então relatório bonito com veredito errado é o risco central. ESP-16 foi aplicado no painel: a aba de servidor local e a aba de servidor remoto agora trocam também o título da página em `src/public/app.js`, para a aba do navegador dizer qual alvo está sendo auditado. ESP-15 fica N/A nomeado após busca executada: nenhum `img`, `picture` ou fundo raster de conteúdo no painel; os dois `<img` encontrados são payload adversarial dentro de teste de relatório, não imagem exibida, e os PNG do repositório são baselines visuais. ESP-17 tratou onze capturas: a navegação da QA visual virou aviso nomeado; fechamentos de cliente no scanner e nos testes, corpo não JSON do painel, sonda de saúde opcional, host fora do formato de URL e valor gravado ilegível ganharam justificativa no lugar, cada uma amarrada ao efeito real; o arquivo ilegível do `check-links.py` também foi declarado. ESP-18 criou `.env.example` com `MCP_GUARD_RATE_LIMIT_PER_MINUTE`, `FUZZ_RUNS`, navegador da QA, `ESP14_ROOT` e `CI`, sem valor real, e o `.gitignore` já protegia `.env` com exceção do exemplo, conferido. ESP-19 já passava: dependency review restrito a `pull_request`, bloqueio em severidade alta e SHA completo da action. ESP-21 é N/A nomeado: busca por treino, inferência, embedding e biblioteca de modelo não encontrou superfície; a varredura é regra determinística sobre o servidor alvo, sem modelo próprio servindo resposta.

## ESP-01 Produto, passada de 31/12/2026

Base relida no remoto antes da edição: `1881d69ca96f` (`1881d69ca96f2a31c95e294e3456975615c5ef71`). Aplicado em `docs/PRODUTO.md`, preservando tudo o que existia: priorização MoSCoW por prazo fixo (A194) com o marco de entrega deste produto nomeado e fechado, Must Have limitado a varredura do servidor alvo antes da conexão, respondendo o que ele pode fazer com quem conecta; nota de risco de zero a cem com nível declarado e achados nomeados um a um; detecção de ferramenta exposta sem autenticação e de escopo perigoso como comando e arquivo, esforço de Must Have em 58 por cento do prazo, abaixo do teto de sessenta por cento, Could Have em 20 por cento como contingência, e Won't Have this time com exclusão registrada para correção automática do servidor de terceiro varrido; selo público de servidor aprovado emitido em nome de terceiro. Escopo cede e prazo não, reclassificação só com registro datado, e nenhum número de demanda, usuário ou preço afirmado como fato. Vereditos existentes das demais disciplinas preservados sem alteração.

## ESP-01 Produto, passada de 01/01/2027

Base relida no remoto antes da edição: `463500ac835f` (`463500ac835f59be92359b8747d252fed3a7007d`). Aplicado em `docs/PRODUTO.md`, preservando tudo o que existia: pontuação RICE (A198) das iniciativas candidatas deste produto com alcance declarado como estimativa de planejamento, impacto na escala fixa, confiança por evidência, esforço em pessoas-mês, fórmula refeita, ordenação resultante com publicação como pacote instalável globalmente para varrer com um comando no topo e limiar de corte de 440 pontos, e OKR (A202) do ciclo primeiro trimestre de 2027 com objetivo de nenhum agente conecta a servidor MCP sem saber antes o que esse servidor pode fazer com quem conecta, três resultados-chave com partida verificável no estado atual, meta e evidência, nota de 0 a 1 ao fim do ciclo e nenhum número de cliente, demanda ou uso afirmado como fato. Com RICE e OKR, as 13 práticas ESP-01 ficam registradas neste produto. Vereditos existentes das demais disciplinas preservados sem alteração.
