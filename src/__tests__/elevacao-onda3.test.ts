// performance budget: p95 do motor com thresholds que reprovam (A86).
// Elevação onda 3 (16/12/2026): snapshot de score, limites, performance
// e innerHTML seguro do painel (A88: payload nunca vira HTML).
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildSummary, gradeFromScore, worstSeverity } from "../scanner/score.js";
import type { Finding } from "../scanner/types.js";

const finding = (severity: Finding["severity"]): Finding =>
  ({ severity }) as Finding;

describe("elevação onda 3", () => {
  it("snapshot do resumo de risco", () => {
    expect(buildSummary([finding("critical"), finding("low")], 3, 1, 1)).toMatchSnapshot();
  });

  it("limites de nota e pior severidade", () => {
    expect(gradeFromScore(90)).toBe("A");
    expect(gradeFromScore(89)).toBe("B");
    expect(worstSeverity([finding("low"), finding("critical"), finding("medium")])).toBe("critical");
    expect(buildSummary([finding("critical")], 1, 0, 0).score).toBe(75);
  });

  it("painel sem innerHTML dinâmico (payload via textContent)", () => {
    const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");
    const atribuicoes = app.split("\n").filter((l) => /\.innerHTML\s*\+?=/.test(l));
    expect(atribuicoes).toEqual([]);
    expect(app).toContain("textContent");
  });

  it("performance do resumo (p95)", () => {
    const achados = Array.from({ length: 200 }, () => finding("medium"));
    const tempos: number[] = [];
    for (let i = 0; i < 100; i++) {
      const t0 = performance.now();
      buildSummary(achados, 10, 2, 2);
      tempos.push(performance.now() - t0);
    }
    tempos.sort((a, b) => a - b);
    expect(tempos[Math.floor(tempos.length * 0.95) - 1]).toBeLessThan(250);
  });
});
