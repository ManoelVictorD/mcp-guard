# Privacidade — mcp-guard

- **Telemetria de terceiros: nenhuma.** Sem analytics, pixel ou fonte
  externa rastreável na demonstração.
- **Dado local fica local.** O que a interface guarda no navegador
  (localStorage/IndexedDB, quando usa) serve só ao funcionamento no
  próprio dispositivo, com expiração e caminho de apagar/exportar na
  própria interface quando há dado do usuário.
- **Minimização:** só o campo necessário à tarefa; nada de CPF, senha
  ou dado sensível em log, URL ou armazenamento em claro.
- **Base legal e finalidade:** execução da tarefa pedida pelo usuário;
  nenhum compartilhamento com terceiros além do serviço que o próprio
  usuário configurar explicitamente.
- **Direitos:** apagar os dados locais do navegador encerra o
  tratamento local; dúvidas pelo canal do SECURITY.md.

## Prazos do que o scanner toca (29/12/2026, A190 e A192)

O mcp-guard lê metadados do servidor MCP alvo e devolve relatório a quem
pediu a varredura. Finalidade e prazo: o alvo informado e o relatório vivem
só durante a varredura e na resposta; o painel não grava histórico de
varreduras em disco, e o contador de limite por IP expira com a janela de
60 segundos. Terminada a finalidade, não resta cópia nossa para eliminar,
nem conservação pelo artigo 16 da LGPD. Impacto (artigos 5, XVII, e 38):
não há operação de risco alto sobre pessoa neste fluxo, pois o objeto é a
configuração de um servidor, sem coleta de dado pessoal em larga escala e
sem decisão sobre pessoa. O risco residual nomeado é o endereço do alvo
revelar infraestrutura de quem escaneia, mitigado por não persistir nem
enviar o relatório a terceiro.
