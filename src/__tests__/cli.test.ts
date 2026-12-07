// Testes da CLI como processo real (código de saída e --out).
//
// Estes testes executam o CLI compilado (dist/src/index.js). Se o projeto
// ainda não foi compilado (npm run build), a suíte é pulada — o CI compila
// antes de testar, então lá ela sempre roda.
//
// Regressão (A21, 2026-12-07): com --out, o CLI retornava exit 0 mesmo
// com achados críticos/altos, porque o `return` do ramo --out pulava a
// lógica do código de saída. O caso 3 abaixo cobre exatamente isso.

import { describe, expect, it, afterAll } from "vitest";
import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = "dist/src/index.js";
const SAFE = "dist/examples/safe-server.js";
const VULN = "dist/examples/vulnerable-server.js";
const hasBuild = existsSync(CLI) && existsSync(SAFE) && existsSync(VULN);

const tmp = mkdtempSync(join(tmpdir(), "mcp-guard-cli-"));
afterAll(() => {
  rmSync(tmp, { recursive: true, force: true });
});

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

function runCli(args: string[]): Promise<RunResult> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [CLI, ...args],
      { timeout: 30_000, maxBuffer: 1024 * 1024 },
      (error, stdout, stderr) => {
        resolve({
          code: error === null ? 0 : typeof error.code === "number" ? error.code : -1,
          stdout,
          stderr,
        });
      },
    );
  });
}

describe.skipIf(!hasBuild)("CLI (processo real)", () => {
  it("servidor seguro via stdio → exit 0", async () => {
    const r = await runCli(["scan", "--stdio", `node ${SAFE}`]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("100/100");
    expect(r.stdout).toContain("nota A");
  });

  it("servidor vulnerável via stdio → exit 1", async () => {
    const r = await runCli(["scan", "--stdio", `node ${VULN}`]);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("0/100");
    expect(r.stdout).toContain("nota E");
  });

  it("servidor vulnerável com --out → exit 1 E relatório salvo (regressão A21)", async () => {
    const out = join(tmp, "vuln.json");
    const r = await runCli(["scan", "--stdio", `node ${VULN}`, "--format", "json", "--out", out]);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain(`Relatório salvo em ${out}`);
    const report = JSON.parse(readFileSync(out, "utf-8")) as {
      summary: { score: number; counts: { critical: number } };
    };
    expect(report.summary.score).toBe(0);
    expect(report.summary.counts.critical).toBeGreaterThan(0);
  });

  it("servidor seguro com --out → exit 0 e relatório salvo", async () => {
    const out = join(tmp, "safe.json");
    const r = await runCli(["scan", "--stdio", `node ${SAFE}`, "--format", "json", "--out", out]);
    expect(r.code).toBe(0);
    const report = JSON.parse(readFileSync(out, "utf-8")) as {
      summary: { score: number };
    };
    expect(report.summary.score).toBe(100);
  });

  it("--help → exit 0 e mostra o uso", async () => {
    const r = await runCli(["--help"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("mcp-guard");
    expect(r.stdout).toContain("scan");
    expect(r.stdout).toContain("serve");
  });

  it("comando desconhecido → exit 2", async () => {
    const r = await runCli(["comando-inexistente"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("Comando desconhecido");
  });

  it("scan sem alvo → exit 2", async () => {
    const r = await runCli(["scan"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("Informe o alvo");
  });
});
