# Resposta a incidente — mcp-guard (baseline A26)

Plano curto para quando uma vulnerabilidade ou incidente for encontrado
neste repositório. O projeto é um scanner local (CLI + painel em
loopback), sem conta de usuário, sem dado persistido e sem credencial —
o plano é proporcional a esse escopo.

## 1. Quem age

- **Mantenedor:** Manoel Victor Duarte (victorduarterabelo@gmail.com).
- Reportes chegam por GitHub Security Advisory ou pelo e-mail acima
  (ver `SECURITY.md` — resposta em até 7 dias, correção em até 30 dias).

## 2. Como conter

| Situação | Contenção imediata |
|---|---|
| Segredo commitado por engano | Revogar/girar o segredo no provedor; remover do histórico com `git filter-repo` + force-push via API (nunca só `git revert`); Gitleaks + push protection bloqueiam a reentrada |
| Dependência vulnerável (HIGH/CRITICAL) | Travar a versão no lockfile ou subir para a corrigida; se não houver fix, registrar exceção no THREAT-MODEL (§9) e monitorar o advisory |
| Falso negativo do scanner (servidor perigoso com nota alta) | Publicar correção das regras de detecção; avisar nas notas da release que varreduras anteriores podem ter subestimado o risco |
| Falso positivo bloqueando uso legítimo | Ajustar o padrão (janela de negação / limiar) com teste de regressão nos exemplos seguro/vulnerável antes de publicar |
| Painel exposto na rede por engano | Parar o processo; o painel só escuta em loopback por padrão — revisar quem passou `--allow-remote` antes de religar |
| Abuso do painel para varrer terceiros (rajada) | O rate limit (120/min por operação e IP + intervalo anti-rajada de 2 s) já corta; se persistir, parar o painel e revisar o acesso à máquina |

## 3. Prazos

- **P0 (vazamento de segredo, RCE, falso negativo crítico):** conter em até **24 h**.
- **P1 (HIGH/CRITICAL em dependência):** corrigir na próxima janela de trabalho.
- **P2 (demais):** próximo ciclo, com registro no THREAT-MODEL.

## 4. Como comunicar

- Usuários do scanner: nota na release + atualização do README/THREAT-MODEL.
- Quem reportou: resposta no canal do reporte (Advisory/e-mail), com
  crédito se desejar, após a correção (divulgação coordenada — ver
  `SECURITY.md`).
- Sem dado de usuário envolvido (o scanner não persiste nada), não há
  notificação de titular (LGPD) a fazer.

## 5. Como registrar

- Post-mortem curto no fim de `THREAT-MODEL.md`: o que aconteceu,
  o que foi feito, o que mudou para não repetir. O CI tem que estar
  verde após a correção (A12) antes de qualquer declaração de resolvido.
