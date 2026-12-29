# Política de Segurança

> **English summary:** If you find a security vulnerability in mcp-guard,
> please report it privately — do not open a public issue. See
> "Como reportar" below. We aim to acknowledge within 3 business days
> and to fix confirmed issues before public disclosure.

O mcp-guard é um scanner de segurança: ele existe para encontrar problemas
em servidores MCP. Levar a segurança do próprio scanner a sério é parte do
produto, não um acessório.

## Versões suportadas

| Versão | Suporte de segurança |
| ------ | -------------------- |
| 1.x    | ✅ Suportada         |
| < 1.0  | ❌ Sem suporte       |

## Como reportar

**Não abra uma issue pública** para vulnerabilidades. Reporte em privado
por um destes canais:

1. **GitHub Security Advisories** (preferencial): na aba
   **Security → Report a vulnerability** do repositório
   [ManoelVictorD/mcp-guard](https://github.com/ManoelVictorD/mcp-guard).
2. **E-mail:** victorduarterabelo@gmail.com, com o assunto
   `[mcp-guard] Vulnerabilidade de segurança`.

Inclua, se possível: descrição do problema, passos para reproduzir,
impacto estimado e, se houver, uma sugestão de correção.

## O que esperar

- **Confirmação de recebimento:** em até 3 dias úteis.
- **Avaliação:** reproduzimos o problema e classificamos a severidade.
- **Correção:** vulnerabilidades confirmadas são corrigidas antes da
  divulgação pública, com lançamento de versão e entrada no
  `CHANGELOG.md`.
- **Divulgação coordenada:** combinamos com você a data de publicação
  dos detalhes. Se preferir, creditamos você na correção.

## Escopo

Estão no escopo: o scanner (CLI), o painel web local, os exemplos em
`examples/` e a configuração de CI deste repositório.

Estão **fora** do escopo:

- Vulnerabilidades nos servidores MCP de terceiros que o mcp-guard
  analisa (reporte ao mantenedor do servidor).
- Vulnerabilidades nas dependências que já tenham correção publicada —
  nesse caso, abra uma issue normal pedindo a atualização.
- Problemas que dependam de o usuário conectar o scanner a um servidor
  malicioso com conhecimento prévio (o scanner nunca executa código do
  servidor; veja `THREAT-MODEL.md`).

## Práticas de segurança do projeto

- O scanner é **somente leitura**: nunca executa `tools/call`, nunca
  envia credenciais e trata toda resposta do servidor como dado não
  confiável (nunca como instrução).
- O painel web escuta **somente em loopback** (`127.0.0.1`) e valida
  toda entrada com Zod.
- Todas as Actions do CI são fixadas por **SHA de commit**.
- Dependabot ativo para npm e GitHub Actions; SBOM (CycloneDX) gerado
  a cada versão.
- Nenhum segredo é commitado: o CI usa Gitleaks com `fetch-depth: 0`.

## Plano de resposta a incidentes

Quando uma vulnerabilidade ou incidente for encontrado neste projeto:

1. **Quem age:** o mantenedor (Manoel Victor Duarte) — reporte pelo canal
   acima; se ele estiver indisponível, qualquer colaborador pode abrir o
   advisory privado e iniciar a contenção.
2. **Conter:** se um segredo vazou, revogá-lo imediatamente; se uma
   versão publicada está vulnerável, marcá-la como insegura (advisory) e
   publicar a correção; se o CI foi comprometido, revogar os tokens e
   revisar os últimos commits.
3. **Prazo:** confirmação em até 3 dias úteis; vulnerabilidade crítica
   corrigida antes da divulgação pública (divulgação coordenada).
4. **Comunicar:** detalhes publicados no advisory do GitHub e na entrada
   do `CHANGELOG.md` da versão de correção; usuários afetados avisados
   pelo mesmo canal.
5. **Registrar:** post-mortem curto no `THREAT-MODEL.md` (o que aconteceu,
   causa raiz, o que mudou para não repetir).

Veja o modelo de ameaças completo em [`THREAT-MODEL.md`](THREAT-MODEL.md).

## Conferir a release antes de rodar (29/12/2026, SSDF PS.2)

Scanner de segurança precisa provar a própria origem. Cada release por tag
SemVer traz `sbom.spdx.json` atestado pelo workflow de release. Verificação:
`gh attestation verify sbom.spdx.json --repo ManoelVictorD/mcp-guard`,
depois de baixar o arquivo da release. Se a atestação falhar, trate o
binário como estranho e não execute contra servidor nenhum. O processo de
assinatura é revisto a cada rotação, incluindo as permissões de atestação
do workflow.
