// Painel web do mcp-guard — servidor HTTP local (só loopback).
//
// Serve o painel estático (dist/public) e a API de varredura:
//   GET  /api/health   → { status, version }
//   POST /api/scan     → { kind, url | command, args } → ScanReport (JSON)
//
// Segurança (baseline A7/A8/A9/A20):
// - escuta só em loopback por padrão; --allow-remote é explícito e avisado;
// - headers de segurança em toda resposta (CSP restritiva, nosniff, etc.);
// - body limitado a 64 KB; timeout de 35 s por requisição;
// - entrada validada com Zod; erro genérico + id, sem stack trace;
// - rate limit por operação e por IP: teto de 120/min (janela
//   deslizante, `src/panel/rateLimit.ts`, baseline M2) em /api/scan e
//   /api/health, MAIS o intervalo mínimo anti-rajada de 2 s por IP
//   só para /api/scan (`MIN_SCAN_INTERVAL_MS`);
// - sem CORS: só a mesma origem chama a API (o painel é servido daqui);
// - logs sem dado sensível (só método, rota, status e duração).
// - CSRF/DNS rebinding (A21, passada 4): /api/* exige Origin da mesma
//   origem e Host loopback (salvo --allow-remote, que é risco assumido
//   pelo operador). Sem isso, um site malicioso visitado pelo operador
//   faria POST cross-origin em /api/scan e executaria comandos arbitrários
//   como o operador — o rate limit não impede, porque o scan executa
//   no servidor mesmo sem a resposta ser legível cross-origin.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { scanTarget, ScanError, SCANNER_VERSION } from "../scanner/scan.js";
import {
  RATE_LIMIT_MAX_CALLS,
  rateLimitExceeded,
} from "./rateLimit.js";

export const MAX_BODY_BYTES = 64 * 1024;
export const REQUEST_TIMEOUT_MS = 35_000;
export const MIN_SCAN_INTERVAL_MS = 2_000;

const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "cross-origin-opener-policy": "same-origin",
};

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

const scanRequestSchema = z.union([
  z.object({ kind: z.literal("stdio"), command: z.string().min(1).max(2000) }),
  z.object({ kind: z.literal("http"), url: z.string().min(1).max(2048) }),
  z.object({ kind: z.literal("demo"), demo: z.enum(["vulnerable", "safe"]) }),
]);

export interface ServeOptions {
  port: number;
  host: string;
  /** O operador expôs o painel na rede de propósito (ver CLI). */
  allowRemote?: boolean;
  /** Token exigido em /api/scan quando allowRemote (gerado se ausente). */
  token?: string;
}

/**
 * Token do painel exposto (auditoria 15/12/2026): com --allow-remote,
 * qualquer um na rede executava comando stdio como o operador — a guarda
 * de Origin não barra cliente não-navegador. /api/scan exige o header
 * x-mcp-guard-token (comparação em tempo constante) nesse modo.
 */
export function panelTokenAllowed(
  req: Pick<IncomingMessage, "headers">,
  token: string | undefined,
): boolean {
  if (!token) return true; // modo loopback: guarda de Host/Origin basta
  const sent = req.headers["x-mcp-guard-token"];
  if (typeof sent !== "string" || sent.length !== token.length) return false;
  return timingSafeEqual(Buffer.from(sent), Buffer.from(token));
}

const lastScanByIp = new Map<string, number>();

/** Hostname de loopback: localhost, 127.0.0.0/8 ou ::1. */
export function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "localhost" || h === "::1" || /^127\.\d+\.\d+\.\d+$/.test(h);
}

/** Extrai só o hostname de um Host/Origin (sem porta, sem colchetes). */
function hostnameOf(value: string | undefined): string | null {
  if (value === undefined || value === "") return null;
  try {
    return new URL(value.includes("://") ? value : `http://${value}`).hostname.toLowerCase();
  } catch {
    return null; // host fora do formato de URL não vira origem aceita
  }
}

/**
 * Guarda de CSRF/DNS rebinding para /api/* (A21, passada 4).
 *
 * - Host: sem --allow-remote, o Host tem que ser loopback. Um Host
 *   "evil.example" é o sinal de DNS rebinding (o navegador resolveu o
 *   domínio do atacante para 127.0.0.1) — a requisição nem chega ao scan.
 * - Origin: quando presente (navegador), tem que ser a mesma origem do
 *   Host ou loopback. Site malicioso nenhum passa: o Origin dele difere
 *   do Host do painel. Ausência de Origin (curl, cliente não-navegador)
 *   é legítima e passa.
 * Com --allow-remote a checagem de Host é dispensada (o operador expôs
 * o painel de propósito); a de Origin continua valendo.
 */
export function apiRequestAllowed(req: IncomingMessage, allowRemote = false): boolean {
  const host = hostnameOf(req.headers.host);
  if (host === null) return false;
  if (!allowRemote && !isLoopbackHostname(host)) return false;
  const origin = req.headers.origin;
  if (origin === undefined) return true;
  const originHost = hostnameOf(origin);
  if (originHost === null) return false;
  return originHost === host || (isLoopbackHostname(originHost) && isLoopbackHostname(host));
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(key, value);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function sendError(
  res: ServerResponse,
  status: number,
  message: string,
  retryAfterSeconds?: number,
): void {
  if (retryAfterSeconds !== undefined) {
    res.setHeader("retry-after", String(retryAfterSeconds));
  }
  sendJson(res, status, { error: message, requestId: `req-${Date.now().toString(36)}` });
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buffer = chunk as Buffer;
    total += buffer.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error("Body grande demais.");
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf-8");
}

function publicDir(): string {
  // Em desenvolvimento e nos testes (src/panel) o painel está em
  // src/public; no build (dist/src/panel) está em dist/public. Resolve o
  // diretório que existir — nunca um caminho quebrado em silêncio.
  const here = fileURLToPath(new URL(".", import.meta.url));
  const candidates = [join(here, "..", "public"), join(here, "..", "..", "public")];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return candidates[0] ?? join(here, "..", "public");
}

function demoTarget(demo: "vulnerable" | "safe"): { kind: "stdio"; command: string } {
  const examplesDir = join(fileURLToPath(new URL(".", import.meta.url)), "..", "..", "examples");
  const file = demo === "vulnerable" ? "vulnerable-server.js" : "safe-server.js";
  return { kind: "stdio", command: `node ${join(examplesDir, file)}` };
}

/** Cria o servidor do painel (sem escutar) — usado nos testes. */
export function createPanelServer(options: { allowRemote?: boolean; token?: string } = {}): Server {
  const root = publicDir();
  const allowRemote = options.allowRemote ?? false;
  const panelToken = allowRemote ? options.token : undefined;

  return createServer((req, res) => {
    const startedAt = Date.now();
    const timer = setTimeout(() => {
      if (!res.writableEnded) {
        sendError(res, 408, "Tempo esgotado.");
      }
    }, REQUEST_TIMEOUT_MS);
    timer.unref();
    res.on("finish", () => {
      clearTimeout(timer);
      const method = req.method ?? "?";
      const path = (req.url ?? "?").split("?")[0] ?? "?";
      process.stderr.write(`[painel] ${method} ${path} ${String(res.statusCode)} ${String(Date.now() - startedAt)}ms\n`);
    });

    void (async () => {
      const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
      const path = url.pathname;

      // Guarda de CSRF/DNS rebinding em TODA a API (antes de qualquer
      // rate limit ou execução — um POST cross-origin nem chega ao scan).
      if (path.startsWith("/api/") && !apiRequestAllowed(req, allowRemote)) {
        sendError(res, 403, "Origem não permitida.");
        return;
      }
      // Painel exposto (--allow-remote): /api/scan executa comando como o
      // operador — exige o token impresso na subida (auditoria 15/12/2026).
      if (
        req.method === "POST" &&
        path === "/api/scan" &&
        !panelTokenAllowed(req, panelToken)
      ) {
        sendError(res, 403, "Token do painel ausente ou inválido.");
        return;
      }

      if (req.method === "GET" && path === "/api/health") {
        const ip = req.socket.remoteAddress ?? "desconhecido";
        const retryAfter = rateLimitExceeded(`health:${ip}`);
        if (retryAfter !== null) {
          sendError(
            res,
            429,
            `Limite de ${String(RATE_LIMIT_MAX_CALLS)} requisições por minuto atingido para esta operação. Aguarde ${String(retryAfter)} s e tente novamente.`,
            retryAfter,
          );
          return;
        }
        sendJson(res, 200, { status: "ok", version: SCANNER_VERSION });
        return;
      }

      if (req.method === "POST" && path === "/api/scan") {
        const ip = req.socket.remoteAddress ?? "desconhecido";
        const retryAfter = rateLimitExceeded(`scan:${ip}`);
        if (retryAfter !== null) {
          sendError(
            res,
            429,
            `Limite de ${String(RATE_LIMIT_MAX_CALLS)} varreduras por minuto atingido. Aguarde ${String(retryAfter)} s e tente novamente.`,
            retryAfter,
          );
          return;
        }
        const last = lastScanByIp.get(ip) ?? 0;
        if (Date.now() - last < MIN_SCAN_INTERVAL_MS) {
          sendError(res, 429, "Muitas varreduras. Aguarde um instante e tente de novo.");
          return;
        }
        lastScanByIp.set(ip, Date.now());
        // Poda (passada 4): o mapa não cresce com cada IP distinto —
        // entradas com mais de 60 s são descartadas quando o mapa passa
        // de 1000 IPs (a janela anti-rajada é de 2 s; 60 s é folga).
        if (lastScanByIp.size > 1000) {
          const limite = Date.now() - 60_000;
          for (const [chave, ts] of lastScanByIp) {
            if (ts < limite) lastScanByIp.delete(chave);
          }
        }
        let raw: string;
        try {
          raw = await readBody(req);
        } catch {
          sendError(res, 413, "Requisição grande demais.");
          return;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw);
        } catch {
          sendError(res, 400, "JSON inválido.");
          return;
        }
        const validated = scanRequestSchema.safeParse(parsed);
        if (!validated.success) {
          sendError(res, 400, "Requisição inválida: verifique o alvo informado.");
          return;
        }
        const input = validated.data;
        try {
          const report = await scanTarget(
            input.kind === "demo" ? demoTarget(input.demo) : input,
          );
          sendJson(res, 200, report);
        } catch (error) {
          if (error instanceof ScanError) {
            sendError(res, 502, error.message);
            return;
          }
          if (error instanceof z.ZodError) {
            sendError(res, 400, "Requisição inválida: verifique o alvo informado.");
            return;
          }
          sendError(res, 500, "Erro interno ao varrer o servidor.");
        }
        return;
      }

      if (req.method === "GET") {
        const filePath = path === "/" ? "index.html" : path.replace(/^\/+/, "");
        if (filePath.includes("..") || filePath.includes("\0")) {
          sendError(res, 400, "Caminho inválido.");
          return;
        }
        const full = join(root, filePath);
        try {
          const content = await readFile(full);
          for (const [key, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(key, value);
          res.writeHead(200, {
            "content-type": MIME[extname(full)] ?? "application/octet-stream",
            "cache-control": "no-store",
          });
          res.end(content);
        } catch {
          sendError(res, 404, "Não encontrado.");
        }
        return;
      }

      sendError(res, 405, "Método não permitido.");
    })().catch(() => {
      if (!res.writableEnded) sendError(res, 500, "Erro interno.");
    });
  });
}

export async function servePanel(options: ServeOptions): Promise<void> {
  const { port, host, allowRemote } = options;
  const token = allowRemote ? (options.token ?? randomBytes(24).toString("hex")) : undefined;
  // exactOptionalPropertyTypes: token ausente não pode ir como undefined.
  const server = createPanelServer({
    allowRemote: allowRemote ?? false,
    ...(token ? { token } : {}),
  });
  if (token) {
    process.stderr.write(
      `AVISO: painel exposto na rede (--allow-remote). Sem o token, ` +
        `ninguém executa scan; com ele, qualquer um na rede executa ` +
        `comando como você. Token desta subida: ${token}\n`,
    );
  }

  await new Promise<void>((resolve) => {
    server.listen(port, host, () => {
      process.stderr.write(
        `mcp-guard — painel em http://${host}:${String(port)} (só local; Ctrl+C para parar)\n`,
      );
      resolve();
    });
  });
}
