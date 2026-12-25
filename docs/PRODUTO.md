# Produto — mcp-guard

Scanner de segurança para servidores MCP — audite antes de conectar seu agente.

## Persona
Quem sente a dor que este projeto resolve, no contexto de uso real
descrito no README. Sem persona inventada além do uso documentado.

## Métrica de sucesso
A tarefa principal conclui sem erro e sem vazamento: suíte verde,
console limpo, demonstração abrindo e fluxo principal executável de
ponta a ponta por um usuário novo seguindo o "Como usar".

## Critérios de aceite
- Fluxo principal funciona como documentado, com estados de erro claros.
- Nenhum dado sai do dispositivo/serviço sem necessidade declarada
  (ver PRIVACY.md quando aplicável).
- Acessível por teclado, com foco visível e movimento reduzido.
- Regressão coberta por teste automatizado no CI.

## ESP-01 Produto: práticas de 19 a 25/12/2026 (passada de 25/12/2026)

Registro de produto sem número inventado: hipótese aparece como hipótese, sem amostra, usuário ou métrica afirmada. Medição é local quando existir, sem telemetria de terceiros.

### Feature toggles com ciclo de vida

Fonte: Hodgson e Fowler, Feature Toggles. Todo toggle admitido tem tipo, dono, prazo ou condição de remoção e teste nos dois estados; experimento só liga com hipótese e métrica de guarda registradas antes.

| Toggle | Tipo | Dono | Remoção | Teste nos dois estados |
|---|---|---|---|---|
| painel web local | permissão | mantenedor | sem remoção, loopback é a fronteira declarada | ligado só em 127.0.0.1 e desligado sem porta aberta |
| relatório HTML | release | mantenedor | remover se o JSON cobrir o mesmo leitor por decisão registrada | com HTML gera página e sem HTML mantém JSON e nota |

### Árvore de oportunidade e solução (OST)

North Star (definição registrada, sem telemetria afirmada): servidores MCP varridos antes de conectar o agente, com nota e achados por severidade, sem executar ferramenta do alvo. Definição registrada sem telemetria coletada hoje; medição local, sem inventar dado.

Oportunidades a partir da dor real:
- conectar agente a servidor MCP sem auditar entrega as chaves do sistema
- servidor remoto sem autenticação lista ferramentas para qualquer um
- descrição de ferramenta pode carregar instrução escondida
- scanner que executa ferramenta do alvo vira o ataque que devia evitar

Soluções comparadas:

| Solução | Decisão | Motivo |
|---|---|---|
| scanner somente leitura com nota de 0 a 100, relatórios JSON e HTML e código de saída por severidade | adotada | audita antes de conectar sem chamar ferramenta |
| conectar e observar o comportamento no uso | descartada | o dano acontece durante a observação |
| lista manual de servidores confiáveis | descartada | confiança sem varredura envelhece |
| executar cada ferramenta para testar | descartada | scanner não pode disparar efeito no alvo |

Hipótese e teste de suposição com limiar antes de construir: nota com achados por severidade faz o dono recusar servidor crítico antes de conectar. Teste: servidor vulnerável de propósito e servidor seguro via stdio dos exemplos; limiar hipotético de separar crítico de baixo pela nota. Sem amostra coletada.

### Kano (hipótese, sem amostra)

Classificação hipotética nas classes obrigatória, desempenho, atrativa, indiferente e reversa, sem questionário aplicado e sem coeficiente inventado. Regra de decisão: obrigatória incompleta reprova lançamento; indiferente e reversa só permanecem ou são recusadas com a justificativa registrada.

| Funcionalidade | Classe Kano | Justificativa |
|---|---|---|
| somente leitura, nunca executa tools/call | obrigatória | scanner não dispara efeito no alvo |
| resposta do servidor tratada como dado, nunca instrução | obrigatória | descrição maliciosa não comanda o scanner |
| nota de 0 a 100 com nível e achados por severidade | desempenho | nota mais fina ordena a fila de correção |
| código de saída 1 com achado alto ou crítico | desempenho | CI reprova sem leitura humana |
| exemplos vulnerável e seguro com nota esperada | atrativa | calibra a confiança na nota |
| painel web local em loopback sem CORS e com CSP | atrativa | ver sem expor o scanner na rede |
| relatório HTML além do JSON | indiferente | visual ajuda pouco no CI; mantido por custo baixo |
| selo OpenSSF Best Practices | indiferente | não decide varredura; mantido no roteiro |
| correção automática no servidor do alvo | reversa | scanner não escreve no alvo; recusada |
| nota alta como garantia de segurança | reversa | varredura não prova ausência de falha; recusada |

### CD3: custo de atraso dividido pela duração

Custo de atraso por semana em ordem de grandeza declarada como estimativa de produto, unidade relativa de 1 a 10, sem dado financeiro medido. Duração até resultado utilizável em semanas. Fila ordenada da maior para a menor razão; dependência obrigatória e item de data fixa não são substituídos pela razão.

| Item candidato | Custo de atraso por semana (estimativa) | Duração até utilizável (semanas) | CD3 |
|---|---:|---:|---:|
| checks de exfiltração via resources | 9 | 2 | 4,50 |
| publicação no npm como pacote instalável | 7 | 2 | 3,50 |
| fuzzing das regras de detecção | 9 | 3 | 3,00 |
| releases assinadas com proveniência SLSA | 6 | 3 | 2,00 |
| mais transportes de varredura local | 6 | 4 | 1,50 |

### Pré-mortem

Premissa: daqui a um ano o produto fracassou de forma espetacular e pública. Causas plausíveis específicas, cada uma convertida em mitigação, sinal de alerta precoce ou decisão registrada, com dono:

- Causa: nota alta é lida como garantia e o agente conecta sem porteiro. Resposta: mitigação: texto diz auditar antes, não garantir; decisão: indicar uso junto a imposição de limite; dono: mantenedor.
- Causa: regra nova gera falso positivo e o dono ignora o scanner. Resposta: sinal precoce: exemplo seguro perdendo nota; decisão: regra entra com os dois exemplos verdes; dono: mantenedor.
- Causa: descrição gigante do alvo trava a varredura. Resposta: mitigação: teto de 100 mil caracteres e timeouts; dono: mantenedor.
- Causa: painel local é exposto além do loopback. Resposta: mitigação: somente 127.0.0.1, sem CORS, com CSP; dono: mantenedor.
- Causa: servidor muda depois da varredura e a nota envelhece. Resposta: sinal precoce: data da varredura no relatório; decisão: varrer de novo a cada troca de versão; dono: mantenedor.

### Mapeamento de suposições

Cada crença classificada em desejabilidade, viabilidade ou factibilidade e posicionada por importância e evidência observável. O quadrante importante e sem evidência é testado primeiro; opinião sem observação conta como ausência de evidência.

| Suposição | Tipo | Importância | Evidência | Teste do quadrante importante sem evidência | Decisão registrada |
|---|---|---|---|---|---|
| dono de agente quer nota antes de conectar | desejabilidade | alta | baixa | exemplos vulnerável e seguro varridos e lidos | perseverar se crítico e baixo se separarem |
| somente leitura basta para achar o risco principal | viabilidade | alta | média | servidor vulnerável de propósito reprovado sem tools/call | perseverar sem executar ferramenta |
| código de saída encaixa no CI de quem usa | factibilidade | média | média | rodar em CI de exemplo e ver reprovação | pivotar o guia se não reprovar |
| relatório HTML ajuda quem não lê JSON | desejabilidade | média | baixa | relatório do exemplo lido por pessoa nova | manter HTML se o achado for achado |
| tetos e timeouts seguram alvo hostil | viabilidade | alta | média | descrição gigante plantada em servidor de teste | perseverar com teto provado |
| regras novas cabem em passada curta com fuzzing | factibilidade | média | baixa | regra nova com exemplo positivo e negativo | perseverar se o ciclo for curto |

### Mapa de impacto

Objetivo mensurável no centro, atores que podem ajudar ou bloquear, impacto como mudança de comportamento observável, entregável ligado a impacto nomeado e suposição testável, sem entrega órfã. Fonte: Gojko Adzic, Impact Mapping. Replanejamento registrado quando o impacto for atingido ou a entrega não mover o comportamento.

Objetivo: servidores MCP varridos antes de conectar o agente, com nota e achados por severidade, sem executar ferramenta do alvo.

| Ator | Impacto (comportamento observável) | Entregável | Suposição testável |
|---|---|---|---|
| dono do agente | varre antes de conectar e recusa crítico | nota e achados por severidade | nota separa conectar de recusar |
| mantenedor de servidor MCP | corrige achado alto antes de publicar | relatório JSON e HTML com severidade | achado nomeado vira correção |
| CI de quem usa | reprova servidor com achado alto ou crítico | código de saída 1 por severidade | saída automática dispensa leitura |
| mantenedor do scanner | adiciona regra só com exemplo positivo e negativo | exemplos vulnerável e seguro | dois exemplos freiam falso positivo |
