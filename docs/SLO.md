# SLO e recuperação — mcp-guard

- **Objetivo:** demonstração/serviço disponível e íntegro; orçamento
  de erro mensal de 1% das verificações de uptime (quando há uptime).
- **Detecção:** workflow de uptime/console do CI; falha abre alerta e
  só fecha com recuperação verificada, nunca por silêncio.
- **Recuperação:** rollback pela release anterior (docs/ROLLBACK.md);
  dado local do usuário não é tocado pela recuperação.
- **Revisão:** SLO e orçamento revistos a cada rotação de especialistas.

## Capacidade medida do painel (29/12/2026, A190 e A192)

O painel é processo local de uma pessoa operadora, e a capacidade é
declarada pelos tetos que o código já impõe, não por estimativa: 120
requisições por minuto por operação e por IP, intervalo mínimo de 2
segundos entre varreduras do mesmo IP, corpo máximo de 64 KiB e timeout de
requisição de 35 segundos. Saturação no limite é comportamento testado: a
rajada paralela de 29/12/2026 prova que o teto não é ultrapassado e que o
excedente recebe 429 com tempo de espera, sem tocar a rede. Perda da única
instância local encerra o painel sem perda de dado, porque nada é gravado.
PodDisruptionBudget não se aplica: não há Kubernetes nem réplica neste
repositório, conferido por busca em 29/12/2026.
