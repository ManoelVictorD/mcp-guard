// A46 — fuzzing (fast-check) da validação de alvo do scanner (baseline v2.9).
//
// Alvo real: src/scanner/validate.ts — splitCommand/parseTarget
// processam o alvo informado pelo operador (comando stdio ou URL do
// servidor MCP) ANTES de qualquer conexão. O property falha em exceção
// inesperada e só aceita os erros documentados: splitCommand lança
// Error("Aspas sem fechamento no comando.") ou Error("Barra invertida
// solta no fim do comando."); parseTarget lança erro de validação
// (ZodError ou o Error do transform) ou devolve o alvo normalizado.
//
// Roda só no job `fuzz` (fuzz/vitest.fuzz.config.ts); o `npm test`
// padrão não pega este arquivo (sem sufixo .test).
import { describe, expect, it } from "vitest";
import * as fc from "fast-check";
import { parseTarget, splitCommand, targetLabel } from "../src/scanner/validate.js";

const NUM_RUNS = Number(process.env.FUZZ_RUNS ?? "1000");

const SPLIT_COMMAND_ERRORS = new Set([
  "Aspas sem fechamento no comando.",
  "Barra invertida solta no fim do comando.",
]);

describe("fuzz: validação de alvo (splitCommand/parseTarget)", () => {
  it("splitCommand: só retorna tokens ou lança o erro documentado", () => {
    fc.assert(
      fc.property(fc.string(), (input) => {
        try {
          const tokens = splitCommand(input);
          expect(Array.isArray(tokens)).toBe(true);
          for (const token of tokens) {
            expect(typeof token).toBe("string");
            expect(token.length).toBeGreaterThan(0);
          }
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
          expect(SPLIT_COMMAND_ERRORS.has((err as Error).message)).toBe(true);
        }
      }),
      { numRuns: NUM_RUNS },
    );
  });

  it("parseTarget: devolve alvo normalizado ou lança erro de validação", () => {
    fc.assert(
      fc.property(fc.anything(), (input) => {
        try {
          const target = parseTarget(input);
          expect(target.kind === "stdio" || target.kind === "http").toBe(true);
          if (target.kind === "stdio") {
            expect(typeof target.command).toBe("string");
            expect(target.command.length).toBeGreaterThan(0);
            expect(Array.isArray(target.args)).toBe(true);
          } else {
            expect(typeof target.url).toBe("string");
            expect(target.url.startsWith("http://") || target.url.startsWith("https://")).toBe(true);
            const parsed = new URL(target.url);
            expect(parsed.username).toBe("");
            expect(parsed.password).toBe("");
          }
          expect(typeof targetLabel(target)).toBe("string");
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
        }
      }),
      { numRuns: NUM_RUNS },
    );
  });

  it("parseTarget: idempotente sobre o alvo normalizado", () => {
    fc.assert(
      fc.property(fc.anything(), (input) => {
        let first;
        try {
          first = parseTarget(input);
        } catch {
          return;
        }
        const second = parseTarget(first);
        expect(JSON.stringify(second)).toBe(JSON.stringify(first));
      }),
      { numRuns: NUM_RUNS },
    );
  });
});
