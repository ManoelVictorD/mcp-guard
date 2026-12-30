// Orquestrador da varredura — conecta, lista, analisa, pontua.
//
// Ordem das etapas:
//   1. valida o alvo (Zod)
//   2. sonda de auth (só HTTP) — antes de qualquer handshake com credencial
//   3. conecta via SDK oficial e lista tools / resources / prompts
//   4. analisa cada item com as regras de checks/tools.ts
//   5. pontua e monta o relatório
//
// O scanner só LÊ. Ele nunca chama tools/call, nunca escreve no alvo e
// nunca envia credencial. Se a conexão falhar, o relatório sai com o erro
// registrado — nunca com exceção não tratada (baseline A10).

import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import {
  connectWithTimeout,
  createClient,
  createTransport,
  probeHttpAuth,
  serverInfoFromClient,
  PROTOCOL_TIMEOUT_MS,
} from "./connect.js";
import {
  analyzePrompt,
  analyzeResource,
  analyzeTool,
  detectCapabilities,
  MAX_PROMPTS_ANALYZED,
  MAX_RESOURCES_ANALYZED,
  MAX_TOOLS_ANALYZED,
} from "./checks/tools.js";
import { buildSummary } from "./score.js";
import { parseTarget, targetLabel } from "./validate.js";
import type { Finding, ScanReport, ScanTarget, ServerInfo, ToolSummary } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";

export const SCANNER_VERSION = "1.0.0";
/** Teto total da varredura (ms) — passado o teto, o que faltou vira aviso. */
export const SCAN_TIMEOUT_MS = 30_000;

export class ScanError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ScanError";
    this.code = code;
  }
}

export interface ScanOptions {
  /** Cliente já conectado (usado nos testes com InMemoryTransport). */
  client?: Client;
  /** Informações do servidor quando o cliente já vem conectado. */
  serverInfo?: ServerInfo;
  /** Pula a sonda de auth HTTP (usado nos testes). */
  skipAuthProbe?: boolean;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.id.localeCompare(b.id),
  );
}

function summarizeTool(
  name: string,
  description: string,
  capabilities: string[],
  findings: Finding[],
): ToolSummary {
  let worst: ToolSummary["worstSeverity"] = null;
  for (const f of findings) {
    if (worst === null || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[worst]) {
      worst = f.severity;
    }
  }
  return {
    name,
    description: description.slice(0, 500),
    capabilities,
    worstSeverity: worst,
    findingsCount: findings.length,
  };
}

/** Varre um alvo MCP e devolve o relatório completo. */
export async function scanTarget(input: unknown, options: ScanOptions = {}): Promise<ScanReport> {
  const startedAt = Date.now();
  const target: ScanTarget = parseTarget(input);
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const tools: ToolSummary[] = [];
  let server: ServerInfo | null = options.serverInfo ?? null;
  let toolsCount = 0;
  let resourcesCount = 0;
  let promptsCount = 0;

  const finish = (): ScanReport => ({
    scanner: "mcp-guard",
    scannerVersion: SCANNER_VERSION,
    scannedAt: new Date().toISOString(),
    target,
    targetLabel: targetLabel(target),
    server,
    summary: buildSummary(findings, toolsCount, resourcesCount, promptsCount),
    findings: sortFindings(findings),
    tools,
    durationMs: Date.now() - startedAt,
    warnings,
  });

  // Etapa 1 — sonda de auth (HTTP). Não depende do handshake principal.
  if (target.kind === "http" && !options.skipAuthProbe) {
    const authFindings = await probeHttpAuth(target.url ?? "");
    findings.push(...authFindings);
    const blocked = authFindings.some((f) => f.id === "A-AUTH-00");
    if (blocked) {
      // Servidor protegido: sem credencial não há como listar tools.
      // O relatório registra o que foi possível verificar — e o que não foi.
      warnings.push(
        "O servidor exige autenticação: a varredura das tools não prosseguiu sem credencial. " +
          "Rode o scanner com um token válido (evolução) ou audite o servidor localmente via stdio.",
      );
      return finish();
    }
  }

  // Etapa 1b — stdio: autenticação é do processo que invoca, não do protocolo.
  if (target.kind === "stdio") {
    findings.push({
      id: "A-AUTH-00",
      category: "auth",
      severity: "info",
      title: "Transporte local (stdio): autenticação fora do escopo",
      detail:
        "No transporte stdio, quem decide quem pode usar o servidor é o processo que o invoca (o cliente MCP). Não há login no protocolo — a confiança é do sistema operacional. O risco aqui está nas tools, não no transporte.",
      recommendation:
        "Só conecte servidores stdio que você instalou e confia. Revise as tools abaixo antes de deixar o agente usá-las.",
      owasp: "OWASP A07 (Falhas de Autenticação)",
    });
  }

  // Etapa 2 — conecta e lista.
  const client = options.client ?? createClient();
  const ownsClient = options.client === undefined;
  const transport = ownsClient ? createTransport(target) : null;

  const runWithTimeout = async <T>(label: string, work: () => Promise<T>): Promise<T | null> => {
    const remaining = SCAN_TIMEOUT_MS - (Date.now() - startedAt);
    if (remaining <= 0) {
      warnings.push(`Tempo esgotado antes de ${label}.`);
      return null;
    }
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        work(),
        new Promise<null>((resolve) => {
          timer = setTimeout(() => {
            warnings.push(`Tempo esgotado ao ${label}.`);
            resolve(null);
          }, remaining);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };

  /**
   * Chama um list* do protocolo tolerando "Method not found" (-32601):
   * servidor que não anuncia a capability responde -32601 — isso significa
   * "não tem esse tipo de item", não "a conexão falhou". Timeout continua
   * devolvendo null; qualquer outro erro continua fatal.
   */
  const listOrFallback = async <T>(label: string, fallback: T, work: () => Promise<T>): Promise<T | null> => {
    try {
      return await runWithTimeout(label, work);
    } catch (error) {
      if (error instanceof McpError && error.code === (ErrorCode.MethodNotFound as number)) {
        return fallback;
      }
      throw error;
    }
  };

  try {
    if (ownsClient && transport) {
      await runWithTimeout("conectar ao servidor", () => connectWithTimeout(client, transport));
      if (server === null) {
        try {
          server = serverInfoFromClient(client);
        } catch {
          server = null;
        }
      }
    }

    // tools/list
    const toolsResult = await listOrFallback("listar as tools", { tools: [] }, () =>
      client.listTools(undefined, { timeout: PROTOCOL_TIMEOUT_MS }),
    );
    if (toolsResult) {
      const listed = toolsResult.tools;
      toolsCount = listed.length;
      if (listed.length > MAX_TOOLS_ANALYZED) {
        warnings.push(
          `O servidor anuncia ${String(listed.length)} tools; as primeiras ${String(MAX_TOOLS_ANALYZED)} foram analisadas.`,
        );
      }
      for (const tool of listed.slice(0, MAX_TOOLS_ANALYZED)) {
        const toolFindings = analyzeTool({
          name: tool.name,
          description: tool.description,
          inputSchema: tool.inputSchema,
        });
        findings.push(...toolFindings);
        tools.push(
          summarizeTool(
            tool.name,
            tool.description ?? "",
            detectCapabilities({
              name: tool.name,
              description: tool.description,
              inputSchema: tool.inputSchema,
            }),
            toolFindings,
          ),
        );
      }
      if (listed.length === 0) {
        findings.push({
          id: "T-HYG-02",
          category: "hygiene",
          severity: "low",
          title: "Servidor sem nenhuma tool",
          detail:
            "O servidor não anuncia nenhuma tool. Ou ele só serve recursos/prompts, ou a lista veio vazia por erro de implementação.",
          recommendation:
            "Se o servidor deveria ter tools, revise a implementação do tools/list. Se não deveria, documente o propósito dele.",
          owasp: "OWASP A06 (Design Inseguro)",
        });
      }
    }

    // resources/list
    const resourcesResult = await listOrFallback("listar os recursos", { resources: [] }, () =>
      client.listResources(undefined, { timeout: PROTOCOL_TIMEOUT_MS }),
    );
    if (resourcesResult) {
      const listed = resourcesResult.resources;
      resourcesCount = listed.length;
      if (listed.length > MAX_RESOURCES_ANALYZED) {
        warnings.push(
          `O servidor anuncia ${String(listed.length)} recursos; os primeiros ${String(MAX_RESOURCES_ANALYZED)} foram analisados.`,
        );
      }
      for (const resource of listed.slice(0, MAX_RESOURCES_ANALYZED)) {
        findings.push(
          ...analyzeResource({
            uri: resource.uri,
            name: resource.name,
            description: resource.description,
          }),
        );
      }
    }

    // prompts/list
    const promptsResult = await listOrFallback("listar os prompts", { prompts: [] }, () =>
      client.listPrompts(undefined, { timeout: PROTOCOL_TIMEOUT_MS }),
    );
    if (promptsResult) {
      const listed = promptsResult.prompts;
      promptsCount = listed.length;
      if (listed.length > MAX_PROMPTS_ANALYZED) {
        warnings.push(
          `O servidor anuncia ${String(listed.length)} prompts; os primeiros ${String(MAX_PROMPTS_ANALYZED)} foram analisados.`,
        );
      }
      for (const prompt of listed.slice(0, MAX_PROMPTS_ANALYZED)) {
        findings.push(
          ...analyzePrompt({ name: prompt.name, description: prompt.description }),
        );
      }
    }
  } catch (error) {
    // Erro de conexão/protocolo: relatório com o erro registrado, nunca crash.
    const message = error instanceof Error ? error.message : "Erro desconhecido.";
    throw new ScanError(
      "CONNECTION_FAILED",
      `Não foi possível varrer o servidor: ${sanitizeErrorMessage(message)}`,
    );
  } finally {
    if (ownsClient) {
      await client.close().catch(() => undefined); // cliente próprio encerrado na limpeza, sem mascarar o relatório
    }
  }

  return finish();
}

/** Mensagem de erro sem vazar detalhe interno (baseline A8). */
export function sanitizeErrorMessage(message: string): string {
  const clean = message.replace(/\s+/g, " ").trim().slice(0, 300);
  // Remove caminhos absolutos e eventuais segredos embutidos na mensagem.
  return clean.replace(/\/[^\s]*\/[^\s]*/g, "[caminho]").replace(/(token|key|secret|senha)[=:][^\s]*/gi, "$1=[oculto]");
}
