// Testes do painel web — HTTP real em porta efêmera.
import { afterEach, describe, expect, it } from "vitest";
import { createPanelServer, MIN_SCAN_INTERVAL_MS } from "../panel/server.js";
import type { Server } from "node:http";

let panel: Server | null = null;
let baseUrl = "";

async function startPanel(): Promise<void> {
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

afterEach(async () => {
  if (panel) {
    await new Promise<void>((resolve) => {
      panel?.close(() => {
        resolve();
      });
    });
    panel = null;
  }
});

describe("painel web", () => {
  it("serve a página inicial com os headers de segurança", async () => {
    await startPanel();
    const res = await fetch(`${baseUrl}/`);
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("mcp-guard");
    expect(res.headers.get("content-security-policy")).toContain("default-src 'self'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("serve CSS e JS do painel", async () => {
    await startPanel();
    const css = await fetch(`${baseUrl}/styles.css`);
    expect(css.status).toBe(200);
    expect(css.headers.get("content-type")).toContain("text/css");
    const js = await fetch(`${baseUrl}/app.js`);
    expect(js.status).toBe(200);
    expect((await js.text()).length).toBeGreaterThan(1000);
  });

  it("responde /api/health", async () => {
    await startPanel();
    const res = await fetch(`${baseUrl}/api/health`);
    expect(res.status).toBe(200);
    const data = (await res.json()) as { status: string; version: string };
    expect(data.status).toBe("ok");
    expect(data.version).toBe("1.0.0");
  });

  it("rejeita corpo inválido com 400 genérico (sem detalhe interno)", async () => {
    await startPanel();
    const res = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "http", url: "file:///etc/passwd" }),
    });
    expect(res.status).toBe(400);
    const data = (await res.json()) as { error: string };
    expect(data.error).not.toContain("file://");
    expect(data.error).not.toContain("stack");
  });

  it("retorna 404 para rota desconhecida e 405 para método não permitido", async () => {
    await startPanel();
    expect((await fetch(`${baseUrl}/rota-que-nao-existe`)).status).toBe(404);
    expect((await fetch(`${baseUrl}/api/health`, { method: "DELETE" })).status).toBe(405);
  });

  it("limita varreduras em rajada (429 na segunda chamada imediata)", async () => {
    await startPanel();
    // O teste anterior também varreu a partir do mesmo IP: esperar a
    // janela do rate limit antes da primeira varredura deste teste.
    await new Promise((resolve) => setTimeout(resolve, MIN_SCAN_INTERVAL_MS + 100));
    const first = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "http", url: "http://127.0.0.1:1/mcp" }),
    });
    // Alvo inalcançável → 502 (erro de conexão do scanner, sem detalhe interno).
    expect(first.status).toBe(502);
    const second = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "http", url: "http://127.0.0.1:1/mcp" }),
    });
    expect(second.status).toBe(429);
  }, 30_000);
});
