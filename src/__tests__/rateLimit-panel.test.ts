// Teste de integração do rate limit do painel — HTTP real em porta efêmera.
//
// O teto padrão (120/min) é alto demais para esgotar num teste rápido, por
// isso este arquivo fixa `MCP_GUARD_RATE_LIMIT_PER_MINUTE=3` ANTES de
// importar o servidor (o limite é lido do ambiente na importação do
// módulo, como no brasil-mcp) e usa `vi.resetModules()` para garantir
// um módulo novo com o limite baixo. O endpoint usado é /api/health,
// que não tem o intervalo mínimo anti-rajada de 2 s do /api/scan —
// assim o teste prova o teto da janela, sem interferência do outro
// mecanismo.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Server } from "node:http";

let panel: Server | null = null;
let baseUrl = "";

async function startPanel(): Promise<void> {
  const { createPanelServer } = await import("../panel/server.js");
  panel = createPanelServer();
  await new Promise<void>((resolve) => {
    panel?.listen(0, "127.0.0.1", () => {
      resolve();
    });
  });
  const address = panel.address();
  if (typeof address !== "object" || address === null) throw new Error("Sem endereço.");
  baseUrl = `http://127.0.0.1:${String(address.port)}`;
}

beforeEach(() => {
  vi.resetModules();
  process.env.MCP_GUARD_RATE_LIMIT_PER_MINUTE = "3";
});

afterEach(async () => {
  if (panel) {
    await new Promise<void>((resolve) => {
      panel?.close(() => {
        resolve();
      });
    });
    panel = null;
  }
  delete process.env.MCP_GUARD_RATE_LIMIT_PER_MINUTE;
  vi.resetModules();
});

describe("rate limit do painel (integração HTTP)", () => {
  it("a 4ª requisição dentro do teto de 3/min é rejeitada com 429 + Retry-After", async () => {
    await startPanel();
    for (let i = 0; i < 3; i++) {
      const res = await fetch(`${baseUrl}/api/health`);
      expect(res.status).toBe(200);
    }
    const blocked = await fetch(`${baseUrl}/api/health`);
    expect(blocked.status).toBe(429);
    const retryAfter = blocked.headers.get("retry-after");
    expect(retryAfter).not.toBeNull();
    expect(Number(retryAfter)).toBeGreaterThan(0);
    const data = (await blocked.json()) as { error: string };
    expect(data.error).toMatch(/3 requisições por minuto/);
    expect(data.error).toMatch(/Aguarde \d+ s/);
  });

  it("o teto é por operação: esgotar health não bloqueia scan", async () => {
    await startPanel();
    for (let i = 0; i < 3; i++) {
      expect((await fetch(`${baseUrl}/api/health`)).status).toBe(200);
    }
    expect((await fetch(`${baseUrl}/api/health`)).status).toBe(429);
    // Scan tem balde próprio: a requisição passa pelo rate limit (o alvo
    // inalcançável devolve 502 do scanner, não 429 do limitador).
    const scan = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "http", url: "http://127.0.0.1:1/mcp" }),
    });
    expect(scan.status).toBe(502);
  });
});
