// Conexão com o servidor MCP alvo + sondas de autenticação (HTTP).
//
// O scanner usa o SDK oficial (@modelcontextprotocol/sdk) como CLIENTE:
// ele fala o protocolo de verdade (initialize, tools/list, resources/list,
// prompts/list) — nada de HTTP cru adivinhando o protocolo.
//
// O scanner NUNCA chama tools/call: só leitura de metadados.

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Finding, ScanTarget, ServerInfo } from "./types.js";

/** Timeout por requisição do protocolo (ms). */
export const PROTOCOL_TIMEOUT_MS = 10_000;
/** Timeout total da conexão inicial (ms). */
export const CONNECT_TIMEOUT_MS = 10_000;
/** Timeout da sonda de metadados OAuth (ms). */
export const OAUTH_PROBE_TIMEOUT_MS = 5_000;

export const CLIENT_INFO = { name: "mcp-guard", version: "1.0.0" } as const;

export function createClient(): Client {
  // Timeout por requisição é passado em cada chamada (RequestOptions);
  // a conexão em si tem teto próprio em connectWithTimeout.
  return new Client(CLIENT_INFO, {
    capabilities: {},
  });
}

export function createTransport(target: ScanTarget): StdioClientTransport | StreamableHTTPClientTransport {
  if (target.kind === "stdio") {
    return new StdioClientTransport({
      command: target.command ?? "",
      args: target.args ?? [],
      // stderr do filho vai para o nosso stderr — nunca para stdout (o
      // protocolo stdio usa stdout; misturar log ali corrompe o JSON-RPC).
      stderr: "pipe",
    });
  }
  return new StreamableHTTPClientTransport(new URL(target.url ?? ""));
}

/** Conecta com teto de tempo: sem resposta em CONNECT_TIMEOUT_MS, desiste. */
export async function connectWithTimeout(
  client: Client,
  transport: StdioClientTransport | StreamableHTTPClientTransport,
): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      client.connect(transport),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(
          () => {
            reject(new Error("Tempo esgotado ao conectar ao servidor MCP."));
          },
          CONNECT_TIMEOUT_MS,
        );
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export function serverInfoFromClient(client: Client): ServerInfo {
  const info = client.getServerVersion();
  const capabilities = client.getServerCapabilities() as
    | Record<string, unknown>
    | undefined;
  const caps: string[] = [];
  if (capabilities) {
    for (const key of Object.keys(capabilities)) caps.push(key);
  }
  return {
    name: info?.name ?? "(não informado)",
    version: info?.version ?? "(não informada)",
    // O SDK não expõe a versão de protocolo negociada publicamente; o
    // handshake é feito pelo SDK oficial (2025-06-18 ou superior).
    protocolVersion: "negociada pelo SDK oficial",
    capabilities: caps,
  };
}

/**
 * Sondas de autenticação para servidor HTTP (Streamable HTTP).
 *
 * A sonda 1 tenta o handshake SEM credencial: se o servidor aceita, ele
 * não exige autenticação de ninguém — achado crítico.
 * A sonda 2 verifica a descoberta OAuth (RFC 9728): servidor que não
 * publica `/.well-known/oauth-protected-resource` não implementa o fluxo
 * de autorização padrão do MCP — achado alto.
 *
 * A sonda usa fetch com timeout curto e nunca envia credencial: o scanner
 * não tem (nem quer ter) credencial de ninguém.
 */
export async function probeHttpAuth(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const base = new URL(url);

  // Sonda 1 — handshake sem autenticação.
  try {
    const client = createClient();
    const transport = new StreamableHTTPClientTransport(base);
    try {
      await connectWithTimeout(client, transport);
      findings.push({
        id: "A-AUTH-01",
        category: "auth",
        severity: "critical",
        title: "Servidor aceita conexão sem autenticação",
        detail:
          "O servidor MCP respondeu ao handshake sem nenhuma credencial. Qualquer pessoa (ou agente) que conheça a URL pode listar as tools e usá-las — sem login, sem token, sem OAuth.",
        recommendation:
          "Exija autenticação em toda conexão: OAuth 2.1 com o fluxo de autorização do MCP (RFC 9728) e escopos por tool. Nunca exponha um servidor MCP sem auth na internet.",
        evidence: `POST ${base.origin}${base.pathname} → initialize aceito sem credencial`,
        owasp: "OWASP A07 (Falhas de Autenticação) · ASI04 (Auth ausente)",
      });
    } catch (error) {
      // Só é "servidor protegido" quando o servidor RESPONDEU 401/403 ao
      // handshake sem credencial. Erro de rede (porta fechada, DNS, timeout)
      // não é auth exigida — é alvo inalcançável: a sonda não registra nada
      // e a varredura principal falha com ScanError, como deve ser.
      const authRefused =
        error instanceof StreamableHTTPError && (error.code === 401 || error.code === 403);
      if (!authRefused) {
        return findings;
      }
      findings.push({
        id: "A-AUTH-00",
        category: "auth",
        severity: "info",
        title: "Servidor exige autenticação no handshake",
        detail:
          "O handshake sem credencial foi recusado. O servidor não deixa qualquer um entrar — bom sinal. (O scanner não tenta autenticar: sem credencial, a varredura das tools não prossegue por HTTP.)",
        recommendation:
          "Continue exigindo autenticação e valide que cada tool checa o escopo do token — auth na porta não basta se a tool não autoriza.",
        owasp: "OWASP A07 (Falhas de Autenticação)",
      });
    } finally {
      await client.close().catch(() => undefined); // fechamento de limpeza: o resultado da varredura ja foi decidido
    }
  } catch {
    // Erro de rede/timeout na sonda: não é achado de auth — o scan principal
    // já vai registrar a falha de conexão.
  }

  // Sonda 2 — descoberta OAuth (RFC 9728), só faz sentido se houver servidor.
  const acceptedWithoutAuth = findings.some((f) => f.id === "A-AUTH-01");
  if (acceptedWithoutAuth) {
    try {
      const metadataUrl = new URL("/.well-known/oauth-protected-resource", base.origin);
      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort();
      }, OAUTH_PROBE_TIMEOUT_MS);
      try {
        const res = await fetch(metadataUrl, {
          method: "GET",
          signal: controller.signal,
          redirect: "manual",
        });
        if (res.status !== 200) {
          findings.push({
            id: "A-AUTH-02",
            category: "auth",
            severity: "high",
            title: "Sem descoberta OAuth 2.1 (RFC 9728)",
            detail:
              "O servidor não publica os metadados de recurso protegido em /.well-known/oauth-protected-resource. Sem esse documento, clientes MCP não descobrem como autenticar — e o servidor quase sempre está sem OAuth de verdade.",
            recommendation:
              "Implemente OAuth 2.1 com os metadados de recurso protegido (RFC 9728) e exija token com escopo por tool.",
            owasp: "OWASP A07 (Falhas de Autenticação)",
          });
        }
      } finally {
        clearTimeout(timer);
      }
    } catch {
      findings.push({
        id: "A-AUTH-02",
        category: "auth",
        severity: "high",
        title: "Sem descoberta OAuth 2.1 (RFC 9728)",
        detail:
          "Não foi possível obter os metadados de recurso protegido em /.well-known/oauth-protected-resource. Sem esse documento, clientes MCP não descobrem como autenticar.",
        recommendation:
          "Implemente OAuth 2.1 com os metadados de recurso protegido (RFC 9728) e exija token com escopo por tool.",
        owasp: "OWASP A07 (Falhas de Autenticação)",
      });
    }
  }

  return findings;
}
