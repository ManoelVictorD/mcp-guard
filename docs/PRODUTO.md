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

## Teste de porta falsa e sensibilidade de preço, 28/12/2026

### Teste de porta falsa

Funcionalidade candidata, ainda sem demanda provada: varredura agendada com aviso quando um servidor já aprovado ganhar achado alto ou crítico. Ponto de entrada real, no lugar onde a necessidade aparece: relatório da varredura descrito no README, onde a equipe decide conectar ou recusar, sugerindo disponibilidade sem afirmar que já existe. Hipótese declarada antes de qualquer exposição: quem aprovou um servidor quer saber se ele piorou sem varrer à mão toda semana. Limiar de decisão definido antes da exposição: construir só se, numa janela de 14 dias, os pedidos de aviso forem pelo menos 20 e superarem metade dos cliques registrados, com expostos, cliques e pedidos de aviso contados na janela e anotados nesta seção antes de decidir. O clique leva a aviso honesto de que ainda não existe, com pedido de aviso opcional, sem cobrar por algo inexistente e sem coletar dado além do pedido. Registro do resultado: não executado até 28/12/2026, nenhum número de expostos, cliques ou pedidos é afirmado; quando a janela rodar, hipótese, limiar, contagens e decisão tomada entram nesta seção. Retirada: a porta sai do lugar de exposição ao fim da janela, construída ou não a funcionalidade, e não fica no ar como promessa.

### Sensibilidade de preço de Van Westendorp

Decisão de preço ainda sem faixa provada. Conceito precificado, declarado antes da coleta: plano de equipe com histórico de varreduras, regras próprias e reprovação automática no CI. Unidade de cobrança: reais por mês, por equipe que conecta agentes a servidores MCP. Perfil de quem responde: time de plataforma e de Cybersecurity que aprova o que entra no ambiente. Tamanho da amostra planejado: estimativa de planejamento: 30 respostas válidas antes de ler qualquer faixa. As quatro perguntas abertas, nesta ordem de leitura: a que preço seria barato demais, a ponto de duvidar da qualidade; a que preço seria barato; a que preço seria caro; a que preço seria caro demais para considerar. Resposta fora da ordem crescente entre as quatro é contada como inválida, registrada com o motivo e fora das curvas, pelo critério declarado aqui antes da coleta. Com as respostas válidas, as curvas acumuladas das quatro respostas definem a faixa aceitável entre o ponto de barateza marginal e o ponto de encarecimento marginal; o ponto de indiferença e o ponto ótimo entram só como referência de percepção, nunca como demanda provada. A decisão final cruza a faixa com custo, margem e teste real de compra antes de qualquer preço publicado. Registro: coleta não executada até 28/12/2026; conceito, unidade, perfil e amostra planejada ficam registrados aqui, e respostas inválidas, curvas, os quatro pontos e a decisão tomada entram nesta seção quando a coleta rodar. Nenhum preço, demanda ou resultado é afirmado sem essa prova.

## Análise conjunta de escolha, 30/12/2026
Decisão que esta análise sustenta: desenhar o plano de equipe do scanner de servidores MCP sem adivinhar se quem aprova a conexão paga pelo histórico, pelas regras próprias ou pela reprovação automática. Em vez de perguntar atributo por atributo, a pessoa escolhe entre perfis completos combinados, e a troca que ela aceita em cada escolha é o que revela o peso de cada atributo.
Quem escolhe: time de plataforma e de Cybersecurity que aprova o que entra no ambiente e conecta agentes a servidores MCP. Só entra na amostra quem vive a situação descrita, e a triagem é registrada junto das respostas.
Atributos e níveis, todos tirados do produto real e das candidatas já registradas neste documento:
- momento da varredura: antes de conectar e agendada depois, com aviso se servidor aprovado ganhar achado alto ou crítico; ou só antes de conectar, sob demanda; ou só no CI, a cada mudança.
- regras da varredura: regras próprias da equipe somadas às do scanner; ou só as regras que vêm com o scanner; ou regras próprias substituindo as de fábrica.
- histórico das varreduras: histórico guardado por servidor com a evolução dos achados; ou só o relatório da última varredura; ou histórico só dos servidores recusados.
- efeito no fluxo da equipe: reprovação automática no CI quando o achado passa do teto declarado; ou aviso sem bloquear; ou relatório para decisão manual registrada.
- preço por equipe que conecta agentes: menor, intermediário ou maior dentro da faixa que a coleta de sensibilidade de preço vier a indicar, sem valor fechado antes dela.
Proibição declarada antes de montar os perfis: nenhum perfil promete servidor seguro em absoluto nem esconde achado abaixo do teto do relatório, porque o scanner responde o que o servidor pode fazer antes da conexão e a decisão de conectar continua da equipe. Combinação proibida não entra em perfil nenhum, nem para testar limite.
Tarefa de escolha: em cada tarefa, dois ou três perfis completos lado a lado, mais a opção de não escolher nenhum, e a pessoa marca um. estimativa de planejamento: 10 tarefas por pessoa, com a ordem dos perfis variando entre pessoas para não premiar a primeira posição. Perfil repetido de conferência entra no meio sem aviso, e resposta incoerente com ela é marcada antes da leitura.
Hipótese declarada antes da coleta: a varredura agendada com aviso de piora pesa mais que o histórico, e a reprovação automática no CI só é aceita por quem já bloqueia mudança por outros motivos. Hipótese é aposta registrada, não resultado.
Amostra alvo: estimativa de planejamento: 30 pessoas válidas do perfil acima, antes de ler qualquer utilidade. É estimativa de planejamento declarada como estimativa, não contagem de gente já ouvida.
Leitura, só depois da coleta: utilidades parciais por nível de cada atributo e importância relativa de cada atributo calculadas das escolhas, com a incerteza declarada ao lado. Simulação de perfil novo só dentro dos níveis testados, nunca extrapolando nível que ninguém escolheu. A decisão final cruza utilidade e importância com custo de construir e manter cada nível e com teste real de compra, porque escolha declarada em tarefa não é compra.
Registro: análise NÃO executada até 30/12/2026, sem coleta, sem respondente e sem utilidade calculada. Nenhum número de demanda, preferência ou preço é afirmado aqui. Quando a coleta rodar, amostra real, tarefas aplicadas, utilidades parciais, importância relativa, simulações dentro dos níveis testados e a decisão tomada entram nesta seção, e a hipótese acima é conferida contra o resultado.

## Priorização MoSCoW por prazo fixo, 31/12/2026

Prazo fechado nomeado: o scanner de segurança para servidores MCP utilizável por linha de comando antes da conexão do agente, com nota de risco e achados explicados, fechado em quatro semanas contadas da abertura do ciclo de entrega. A data desse marco não se move quando o trabalho aperta; quem cede é o escopo, rebaixando ou cortando requisito pelas categorias abaixo. Nenhuma data de cliente, demanda, usuário, métrica ou preço é afirmada aqui como fato: o marco é a entrega do próprio produto, e a classificação vale para esse prazo.

Repartição do esforço do prazo: Must Have com 58 por cento, abaixo do teto de sessenta por cento; Should Have com 22 por cento; Could Have com 20 por cento, em torno de vinte por cento como contingência que absorve atraso sem tocar no núcleo. Must Have só entra quando, sem o item, a entrega perde o sentido ou fica ilegal, insegura ou inviável.

### Must Have, sem o qual a entrega não sai neste prazo

- varredura do servidor alvo antes da conexão, respondendo o que ele pode fazer com quem conecta: sem a resposta prévia o agente conecta no escuro, que é exatamente a dor que o produto existe para fechar.
- nota de risco de zero a cem com nível declarado e achados nomeados um a um: nota sem achado nomeado não permite decidir nem corrigir, e decisão sem motivo inviabiliza a aprovação do servidor.
- detecção de ferramenta exposta sem autenticação e de escopo perigoso como comando e arquivo: são as classes que transformam servidor inocente em porta de entrada; sem elas a varredura é decorativa.

### Should Have, importante e cortável se o prazo apertar

- histórico de varreduras por servidor com a evolução dos achados: mostra se o servidor piorou depois de aprovado, mas a varredura pontual já barra a conexão ruim.
- regras próprias da equipe somadas às regras que vêm com o scanner: adapta o critério à política interna, sem ser condição para a primeira aprovação.

### Could Have, contingência em torno de vinte por cento do esforço

- reprovação automática no CI quando o achado passa do teto declarado pela equipe: automatiza o portão de entrada e usa a contingência do prazo se o núcleo fechar antes.
- varredura agendada com aviso quando servidor aprovado ganha achado alto ou crítico: vigia a mudança depois da aprovação, embora a conferência manual já cubra o caso.

### Won't Have this time, exclusão registrada para este prazo

- correção automática do servidor de terceiro varrido: exclusão registrada para este prazo: o scanner audita e aponta, não altera código alheio, e corrigir sem dono seria invasão.
- selo público de servidor aprovado emitido em nome de terceiro: exclusão registrada para este prazo: selo sem governança e sem responsabilidade definida criaria confiança falsa em quem conecta.

Regra nova de varredura descoberta no ciclo entra na fila seguinte se ameaçar a data, porque o escopo cede e o prazo do marco permanece. Reclassificação de requisito só com registro datado nesta seção, e o excluído não retorna por pedido informal.

## Pontuação RICE e OKR, 01/01/2027

### Pontuação RICE das iniciativas candidatas (A198)

Conectar agente a servidor MCP sem varrer antes é entregar a chave e torcer. As candidatas disputam o roteiro do scanner e foram pontuadas pelo quanto reduzem conexão no escuro para quem aprova servidor em equipe.

Período nomeado: trimestre. Alcance em varreduras estimadas no cenário de planejamento: número declarado como estimativa de planejamento para comparar candidatas, nunca métrica de usuário, demanda ou receita afirmada como fato, porque não há medição de uso registrada neste documento. Impacto por pessoa na escala fixa de 3 maciço, 2 alto, 1 médio, 0,5 baixo e 0,25 mínimo. Confiança em 100, 80 ou 50 por cento conforme a evidência da estimativa. Esforço total de produto, design e engenharia em pessoas-mês, com mínimo de meio mês. Fórmula refeita em cada linha: pontuação igual a alcance vezes impacto vezes confiança, dividido pelo esforço.

| Iniciativa candidata | Alcance estimado | Impacto | Confiança | Esforço em pessoas-mês | Pontuação RICE |
|---|---|---|---|---|---|
| publicação como pacote instalável globalmente para varrer com um comando | 1100 | 1 | 80 por cento | 0,5 | 1760 |
| reprovação automática no CI quando achado passa do teto declarado pela equipe | 800 | 2 | 80 por cento | 1 | 1280 |
| detecção de exfiltração e de escopo perigoso também via resources do servidor | 900 | 2 | 50 por cento | 2 | 450 |
| fuzzing das regras de detecção contra descrição malformada e ofuscada | 500 | 1 | 80 por cento | 1 | 400 |
| histórico de varreduras por servidor com evolução dos achados entre aprovações | 650 | 1 | 80 por cento | 1,5 | 346,7 |

Motivo de cada estimativa, na mesma ordem da tabela:

- publicação como pacote instalável globalmente para varrer com um comando: fricção de instalação é onde a varredura prévia morre na prática.
- reprovação automática no CI quando achado passa do teto declarado pela equipe: portão automático não depende de alguém lembrar de varrer.
- detecção de exfiltração e de escopo perigoso também via resources do servidor: ferramenta não é a única porta: recurso lido também carrega ordem e dado.
- fuzzing das regras de detecção contra descrição malformada e ofuscada: regra que só pega o ataque bem comportado dá falsa sensação de aprovação.
- histórico de varreduras por servidor com evolução dos achados entre aprovações: servidor aprovado que piora depois precisa aparecer sem nova denúncia.

Ordenação resultante: 1º publicação como pacote instalável globalmente para varrer com um comando (1760); 2º reprovação automática no CI quando achado passa do teto declarado pela equipe (1280); 3º detecção de exfiltração e de escopo perigoso também via resources do servidor (450); 4º fuzzing das regras de detecção contra descrição malformada e ofuscada (400); 5º histórico de varreduras por servidor com evolução dos achados entre aprovações (346,7). Limiar de corte deste ciclo: pontuação de 440 ou mais entra no próximo ciclo, o que seleciona 3 de 5 candidatas; abaixo do limiar, a iniciativa fica na fila e só sobe com estimativa nova registrada. A ordem não é regra rígida diante de dependência obrigatória ou item indispensável: item fora da ordem exige motivo escrito e datado nesta seção, e a tabela é reavaliada quando qualquer estimativa mudar.

### OKR do ciclo (A202)

O rumo é nenhum agente conectar sem saber o que o servidor pode fazer com ele. Nota de risco sem achado nomeado não serve para decidir, e varredura que executa ferramenta do alvo trai o próprio propósito.

Ciclo declarado: primeiro trimestre de 2027. Objetivo qualitativo: nenhum agente conecta a servidor MCP sem saber antes o que esse servidor pode fazer com quem conecta.

Resultados-chave mensuráveis, cada um com valor de partida verificável no estado atual do produto, meta do ciclo e evidência fácil de conferir. Nenhum cliente, demanda ou métrica de uso é inventado como fato: partida é o que o repositório mostra hoje, e meta é compromisso de produto, não promessa a terceiro.

- Resultado-chave 1: achados altos e críticos com regra nomeada e evidência no relatório. Partida: nota de zero a cem com achados nomeados já existe. Meta: 100 por cento dos achados altos e críticos com regra e evidência no conjunto de cenários. Evidência: relatórios dos cenários conferidos achado a achado.
- Resultado-chave 2: execuções de ferramenta do servidor alvo durante a varredura. Partida: scanner somente leitura, sem executar chamada de ferramenta do alvo. Meta: 0 execuções provadas em teste com servidor simulado que registra chamadas. Evidência: registro do servidor simulado executado na suíte.
- Resultado-chave 3: servidores simulados adversários classificados com veredito esperado. Partida: tetos e tempos limite declarados, sem contagem publicada de cenários adversários. Meta: 30 servidores simulados classificados com o veredito esperado. Evidência: cenários versionados com nota e achados esperados.

Conferência ao longo do ciclo registrada e datada nesta seção, sem transformar a lista em lista de tarefas: resultado-chave descreve resultado, não atividade. Ao fim do ciclo, nota de 0 a 1 por resultado a partir da evidência, com média em torno de 0,6 a 0,7 tratada como sinal de ambição saudável e nota cheia repetida tratada como meta pouco ambiciosa para o ciclo seguinte. A nota nunca avalia pessoa.
