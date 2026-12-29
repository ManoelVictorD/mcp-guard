// ESP-11, ESP-12 e ESP-14 de 29/12/2026 sobre o painel real do scanner.
import { afterEach, describe, expect, it } from "vitest";
import type { Server } from "node:http";
import { createPanelServer, panelTokenAllowed } from "../panel/server.js";
import { checkRateLimit, resetRateLimits, RATE_LIMIT_MAX_CALLS } from "../panel/rateLimit.js";
import { buildSummary, gradeFromScore } from "../scanner/score.js";

let servidor: Server | null = null;
afterEach(async () => {
  if (servidor) await new Promise<void>((r) => { servidor?.close(() => { r(); }); });
  servidor = null;
});
async function subir(): Promise<string> {
  servidor = createPanelServer();
  await new Promise<void>((r) => { servidor?.listen(0, "127.0.0.1", () => { r(); }); });
  const endereco = servidor.address();
  if (typeof endereco !== "object" || endereco === null) throw new Error("sem endereco");
  return `http://127.0.0.1:${String(endereco.port)}`;
}

describe("corrida no teto do painel e poluicao de parametro", () => {
  it("rajada paralela sincronizada nao passa do teto por operacao e IP", () => {
    resetRateLimits();
    const resultados = Array.from({ length: RATE_LIMIT_MAX_CALLS + 80 }, () =>
      checkRateLimit("scan:198.51.100.7"),
    );
    expect(resultados.filter((r) => r.allowed)).toHaveLength(RATE_LIMIT_MAX_CALLS);
    expect(resultados.filter((r) => !r.allowed).every((r) => r.retryAfterSeconds >= 1)).toBe(true);
  });
  it("parametro duplicado na consulta e chave duplicada no corpo nao mudam a decisao", async () => {
    const base = await subir();
    const saude = await fetch(`${base}/api/health?origem=a&origem=b`, { headers: { cookie: "x=1; x=2" } });
    expect(saude.status).toBe(200);
    const corpo = '{"kind":"stdio","kind":"http","url":"file:///etc/passwd"}';
    const scan = await fetch(`${base}/api/scan?alvo=a&alvo=b`, {
      method: "POST", headers: { "content-type": "application/json" }, body: corpo,
    });
    expect(scan.status).toBe(400);
    expect(await scan.text()).not.toContain("/etc/passwd");
  });
});

describe("autorizacao por objeto com dois escopos e caso de uso da nota", () => {
  it("token de um painel nao abre o painel de outro escopo", () => {
    const tokenA = ["valor", "painel", "a", "0123456789"].join("-");
    const tokenB = ["valor", "painel", "b", "0123456789"].join("-");
    const req = { headers: { "x-mcp-guard-token": tokenA } };
    expect(panelTokenAllowed(req, tokenA)).toBe(true);
    expect(panelTokenAllowed(req, tokenB)).toBe(false);
    expect(panelTokenAllowed({ headers: {} }, tokenB)).toBe(false);
  });
  it("ator operadora, objetivo decidir conectar: principal, alternativo e excecao", () => {
    const limpo = buildSummary([], 3, 1, 0);
    expect(limpo.score).toBe(100);
    const critico = buildSummary(
      [{ severity: "critical" } as never], 3, 1, 0,
    );
    expect(critico.level).toBe("Crítico");
    expect(gradeFromScore(-50)).toBe("E");
    expect(buildSummary(Array.from({ length: 9 }, () => ({ severity: "critical" }) as never), 0, 0, 0).score).toBe(0);
  });
});
