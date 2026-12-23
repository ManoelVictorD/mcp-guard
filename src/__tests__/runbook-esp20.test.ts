import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// Gate ESP-20 (2026-12-23): runbook de operacao com secoes
// obrigatorias e taxa de queima numerica do orcamento de erro.
const RAIZ = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const runbook = readFileSync(join(RAIZ, "docs", "RUNBOOK.md"), "utf8");
const especialistas = readFileSync(
  join(RAIZ, "docs", "ESPECIALISTAS.md"), "utf8");

const SECOES = [
  "## Subida", "## Saude", "## Sintomas e primeiros sinais",
  "## Onde olhar: logs, métricas e health",
  "## Diagnóstico passo a passo", "## Mitigação", "## Rollback",
  "## Alerta por taxa de queima do orçamento de erro",
  "## Escalação", "## Pós-incidente",
];

describe("runbook ESP-20", () => {
  it("tem todas as secoes obrigatorias", () => {
    for (const secao of SECOES) expect(runbook, secao).toContain(secao);
  });
  it("aponta rollback e SLO, com queima numerica e sem travessao", () => {
    expect(runbook).toContain("docs/ROLLBACK.md");
    expect(runbook).toContain("docs/SLO.md");
    for (const trecho of ["14,4x", "6x", "1 h", "5 min", "6 h", "30 min"]) {
      expect(runbook).toContain(trecho);
    }
    expect(especialistas).toContain("RUNBOOK.md");
    expect(runbook).not.toContain("\u2014");
  });
});
