// CLI do mcp-guard.
//
//   mcp-guard scan --stdio "node servidor.js" [--format table|json|html] [--out arquivo]
//   mcp-guard scan --url https://servidor-mcp.exemplo/mcp [--format ...] [--out arquivo]
//   mcp-guard serve [--port 8787] [--host 127.0.0.1]
//   mcp-guard --help | --version
//
// Saída de erro: mensagem genérica + código, sem stack trace (baseline A8).

import { writeFileSync } from "node:fs";
import { scanTarget, ScanError, SCANNER_VERSION } from "./scanner/scan.js";
import { renderHtml, renderJson, renderTable } from "./scanner/report.js";
import { servePanel } from "./panel/server.js";
import type { ScanReport } from "./scanner/types.js";

const HELP = `mcp-guard ${SCANNER_VERSION} — Scanner de segurança para servidores MCP

USO
  mcp-guard scan --stdio "node servidor.js" [--format table|json|html] [--out arquivo]
  mcp-guard scan --url https://servidor-mcp.exemplo/mcp [--format table|json|html] [--out arquivo]
  mcp-guard serve [--port 8787] [--host 127.0.0.1]

COMANDOS
  scan    Audita um servidor MCP e imprime o relatório de risco.
  serve   Sobe o painel web local para varrer e visualizar relatórios.

OPÇÕES DE scan
  --stdio "comando"   Servidor local via stdio (o comando é dividido em
                      tokens e executado sem shell).
  --url URL           Servidor remoto via Streamable HTTP.
  --format FORMATO    table (padrão), json ou html.
  --out ARQUIVO       Salva o relatório no arquivo em vez de imprimir.

OPÇÕES DE serve
  --port PORTA        Porta do painel (padrão 8787).
  --host HOST         Interface de escuta (padrão 127.0.0.1; só loopback).

O QUE O SCANNER FAZ — e o que ele NÃO faz:
  Faz: conecta ao servidor e lê os metadados (tools, resources, prompts).
  Não faz: nunca chama uma tool, nunca executa nada no alvo, nunca envia
  credencial. A varredura é só leitura.
`;

interface CliArgs {
  command: string | null;
  flags: Map<string, string | true>;
  positionals: string[];
}

function parseArgs(argv: string[]): CliArgs {
  const flags = new Map<string, string | true>();
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? "";
    if (arg.startsWith("--")) {
      const name = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags.set(name, next);
        i += 1;
      } else {
        flags.set(name, true);
      }
    } else {
      positionals.push(arg);
    }
  }
  return { command: positionals[0] ?? null, flags, positionals };
}

function flagValue(flags: Map<string, string | true>, name: string): string | undefined {
  const value = flags.get(name);
  return typeof value === "string" ? value : undefined;
}

function fail(message: string): never {
  process.stderr.write(`Erro: ${message}\nUse: mcp-guard --help\n`);
  process.exit(2);
}

async function cmdScan(flags: Map<string, string | true>): Promise<void> {
  const stdio = flagValue(flags, "stdio");
  const url = flagValue(flags, "url");
  if (stdio !== undefined && url !== undefined) {
    fail("Informe --stdio OU --url, não os dois.");
  }
  if (stdio === undefined && url === undefined) {
    fail("Informe o alvo: --stdio \"comando\" ou --url https://...");
  }
  const format = flagValue(flags, "format") ?? "table";
  if (!["table", "json", "html"].includes(format)) {
    fail("Formato inválido. Use table, json ou html.");
  }
  const out = flagValue(flags, "out");

  let report: ScanReport;
  try {
    report = await scanTarget(
      stdio !== undefined ? { kind: "stdio", command: stdio } : { kind: "http", url: url ?? "" },
    );
  } catch (error) {
    if (error instanceof ScanError) {
      process.stderr.write(`Erro [${error.code}]: ${error.message}\n`);
      process.exit(1);
    }
    if (error instanceof Error && error.name === "ZodError") {
      const first = (error as { issues?: Array<{ message?: string }> }).issues?.[0];
      process.stderr.write(`Entrada inválida: ${first?.message ?? "verifique o alvo informado."}\n`);
      process.exit(2);
    }
    process.stderr.write("Erro interno ao varrer o servidor. Tente novamente.\n");
    process.exit(1);
  }

  const rendered =
    format === "json" ? renderJson(report) : format === "html" ? renderHtml(report) : renderTable(report);

  // Código de saída: 0 = sem achado crítico/alto; 1 = há crítico ou alto.
  // (Útil em CI: falhe o pipeline quando o servidor for arriscado.)
  // Vale com --out também: o relatório é salvo E o código reflete o risco.
  if (report.summary.counts.critical > 0 || report.summary.counts.high > 0) {
    process.exitCode = 1;
  }

  if (out) {
    try {
      writeFileSync(out, rendered, "utf-8");
      process.stdout.write(`Relatório salvo em ${out}\n`);
    } catch {
      process.stderr.write(`Não foi possível escrever em ${out}. Verifique o caminho.\n`);
      process.exit(1);
    }
    return;
  }
  process.stdout.write(`${rendered}\n`);
}

export async function main(argv: string[]): Promise<void> {
  const { command, flags } = parseArgs(argv);

  if (flags.has("help") || command === "help") {
    process.stdout.write(HELP);
    return;
  }
  if (flags.has("version") || command === "version") {
    process.stdout.write(`mcp-guard ${SCANNER_VERSION}\n`);
    return;
  }

  if (command === "scan") {
    await cmdScan(flags);
    return;
  }

  if (command === "serve") {
    const portRaw = flagValue(flags, "port") ?? "8787";
    const port = Number.parseInt(portRaw, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      fail("Porta inválida. Use um número de 1 a 65535.");
    }
    const host = flagValue(flags, "host") ?? "127.0.0.1";
    const allowRemote = flags.has("allow-remote");
    if (host !== "127.0.0.1" && host !== "::1" && host !== "localhost" && !allowRemote) {
      fail(
        "Por segurança, o painel só escuta em loopback (127.0.0.1). " +
          "Para expor na rede, passe --allow-remote: token obrigatorio em /api/scan; quem tiver o token executa comando como voce.",
      );
    }
    await servePanel({ port, host, allowRemote });
    return;
  }

  if (command === null) {
    process.stdout.write(HELP);
    return;
  }
  fail(`Comando desconhecido: ${command}`);
}
