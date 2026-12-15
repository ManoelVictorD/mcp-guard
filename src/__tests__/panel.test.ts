// Testes do painel web — HTTP real em porta efêmera.
import { afterEach, describe, expect, it } from "vitest";
import { request as httpRequest } from "node:http";
import { createPanelServer, MIN_SCAN_INTERVAL_MS } from "../panel/server.js";
import type { Server } from "node:http";

let panel: Server | null = null;
let panelRemote: Server | null = null;
let baseUrl = "";
let baseUrlRemote = "";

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

async function startPanelRemote(): Promise<void> {
  panelRemote = createPanelServer({ allowRemote: true });
  await new Promise<void>((resolve) => {
    panelRemote?.listen(0, "127.0.0.1", () => {
      resolve();
    });
  });
  const address = panelRemote.address();
  if (typeof address !== "object" || address === null) throw new Error("Sem endereço.");
  baseUrlRemote = `http://127.0.0.1:${String(address.port)}`;
}

/** Requisição HTTP crua (o fetch não permite fixar Host/Origin). */
function rawRequest(
  url: string,
  headers: Record<string, string>,
  body?: string,
): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(url, { method: "POST", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => {
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf-8") });
      });
    });
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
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
  if (panelRemote) {
    await new Promise<void>((resolve) => {
      panelRemote?.close(() => {
        resolve();
      });
    });
    panelRemote = null;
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

  // A21, passada 4 — CSRF/DNS rebinding: sem Origin/Host da mesma origem,
  // a API nem chega a executar o scan (um POST cross-origin executaria
  // comandos arbitrários como o operador, mesmo sem ler a resposta).
  it("rejeita /api/scan com Origin de site malicioso (403, sem executar)", async () => {
    await startPanel();
    const res = await rawRequest(
      `${baseUrl}/api/scan`,
      {
        "content-type": "application/json",
        origin: "https://site-malicioso.example",
      },
      JSON.stringify({ kind: "stdio", command: "id" }),
    );
    expect(res.status).toBe(403);
  });

  it("rejeita /api/health com Origin de site malicioso (403)", async () => {
    await startPanel();
    const res = await rawRequest(`${baseUrl}/api/health`, {
      origin: "https://site-malicioso.example",
    });
    expect(res.status).toBe(403);
  });

  it("rejeita /api/scan com Host de DNS rebinding (403)", async () => {
    await startPanel();
    const res = await rawRequest(
      `${baseUrl}/api/scan`,
      {
        "content-type": "application/json",
        host: "evil.example",
        origin: "http://evil.example",
      },
      JSON.stringify({ kind: "stdio", command: "id" }),
    );
    expect(res.status).toBe(403);
  });

  it("aceita /api/scan com Origin da mesma origem (passa da guarda)", async () => {
    await startPanel();
    await new Promise((resolve) => setTimeout(resolve, MIN_SCAN_INTERVAL_MS + 100));
    const res = await rawRequest(
      `${baseUrl}/api/scan`,
      {
        "content-type": "application/json",
        origin: baseUrl,
      },
      JSON.stringify({ kind: "http", url: "file:///etc/passwd" }),
    );
    // 400 = passou da guarda e caiu na validação do alvo (não 403).
    expect(res.status).toBe(400);
  });

  it("com --allow-remote, a guarda de Origin continua valendo", async () => {
    await startPanelRemote();
    const port = new URL(baseUrlRemote).port;
    // Host remoto + Origin de outro site → 403 (CSRF continua bloqueado).
    const cross = await rawRequest(
      `${baseUrlRemote}/api/scan`,
      {
        "content-type": "application/json",
        host: `192.168.1.5:${port}`,
        origin: "https://site-malicioso.example",
      },
      JSON.stringify({ kind: "stdio", command: "id" }),
    );
    expect(cross.status).toBe(403);
    // Host remoto + mesma origem → passa da guarda (400 = validação).
    await new Promise((resolve) => setTimeout(resolve, MIN_SCAN_INTERVAL_MS + 100));
    const same = await rawRequest(
      `${baseUrlRemote}/api/scan`,
      {
        "content-type": "application/json",
        host: `192.168.1.5:${port}`,
        origin: `http://192.168.1.5:${port}`,
      },
      JSON.stringify({ kind: "http", url: "file:///etc/passwd" }),
    );
    expect(same.status).toBe(400);
  });
});

// Regressão auditoria quíntupla 15/12/2026: --allow-remote sem token
// deixava qualquer cliente de rede executar comando stdio.
import { panelTokenAllowed } from "../panel/server.js";

describe("panelTokenAllowed", () => {
  it("modo loopback (sem token) não exige header", () => {
    expect(panelTokenAllowed({ headers: {} }, undefined)).toBe(true);
  });
  it("modo exposto exige o token exato", () => {
    const token = "a".repeat(48);
    expect(panelTokenAllowed({ headers: {} }, token)).toBe(false);
    expect(
      panelTokenAllowed({ headers: { "x-mcp-guard-token": "b".repeat(48) } }, token),
    ).toBe(false);
    expect(
      panelTokenAllowed({ headers: { "x-mcp-guard-token": token } }, token),
    ).toBe(true);
  });
});
