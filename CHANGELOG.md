# Changelog

## [Não publicado]
### Segurança
- hono atualizado para a linha corrigida (override `^4.13.26`, GHSA-fchq-xxfc-3c5m), fechando o alerta do Dependabot.

### Adicionado
- Elevações ESP-01–21 aplicadas (especialistas 2026-12-18): documentação de produto/arquitetura/privacidade/SLO/rollback, release fechada com SBOM e atestação, acessibilidade de teclado, lint/format reais e dependências vigiadas.

Todas as mudanças relevantes deste projeto são documentadas aqui, em
português (pt-BR). O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/)
e o versionamento segue o [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [1.0.0] - 2026-12-07

### Adicionado

- **Scanner de segurança para servidores MCP** (CLI + painel web local):
  - Conexão por `Streamable HTTP` e `SSE` com o SDK oficial
    (`@modelcontextprotocol/sdk` 1.32.2), somente leitura — o scanner
    nunca executa `tools/call` nem envia credenciais.
  - Descoberta de tools, resources e prompts do servidor, com tolerância
    a `MethodNotFound` (-32601) por tipo de item.
  - **11 verificações** de segurança em 4 famílias:
    - Capacidades excessivas (execução de comandos, escrita/leitura de
      arquivos, acesso à rede, shell);
    - Injeção de prompt em descrições (instruções embutidas, exfiltração,
      personificação);
    - Esquemas perigosos (campos `comando`, `codigo`, caminhos, URLs);
    - Autenticação ausente (sonda OAuth 2.1 / 401-403) e segredos expostos
      em descrições.
  - **Pontuação 0–100** com nota (A–E) e nível (Baixo, Moderado, Alto,
    Crítico), ponderada por severidade.
  - **Relatórios** em JSON e HTML autocontido.
  - **Painel web local** (somente loopback, porta 8787): interface
    imersiva roxo/laranja com gauge, donut de severidades, lista de
    achados com recomendações e varredura de demonstração.
  - **Exemplos** de servidor vulnerável (`examples/vulnerable-server.ts`)
    e seguro (`examples/safe-server.ts`) para validar o scanner.
- **Segurança do próprio projeto** (baseline aplicada desde o dia zero):
  - CLI e painel com validação Zod, tetos de tamanho e de quantidade,
    timeouts por fase e rate limit no painel.
  - Headers de segurança no painel (CSP restritiva, HSTS, nosniff,
    X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP).
  - CI com Gitleaks, `npm audit`, Trivy, CodeQL (`security-extended`),
    Dependency Review e OpenSSF Scorecard — todas as Actions com pin por
    SHA de commit.
  - Dependabot (npm + GitHub Actions), SBOM (CycloneDX) e
    `SECURITY.md` / `THREAT-MODEL.md`.

### Corrigido

- N/A — primeira versão pública.

[1.0.0]: https://github.com/ManoelVictorD/mcp-guard/releases/tag/v1.0.0
