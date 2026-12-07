import { describe, expect, it } from "vitest";
import { buildSummary, gradeFromScore, riskLevelFromWorst, worstSeverity } from "../scanner/score.js";
import type { Finding } from "../scanner/types.js";

function finding(severity: Finding["severity"]): Finding {
  return {
    id: "T-TEST",
    category: "capability",
    severity,
    title: "t",
    detail: "d",
    recommendation: "r",
  };
}

describe("worstSeverity / riskLevelFromWorst", () => {
  it("pior severidade vence; vazio é Baixo", () => {
    expect(worstSeverity([finding("low"), finding("high"), finding("medium")])).toBe("high");
    expect(worstSeverity([finding("critical")])).toBe("critical");
    expect(worstSeverity([])).toBeNull();
    expect(riskLevelFromWorst("critical")).toBe("Crítico");
    expect(riskLevelFromWorst("high")).toBe("Alto");
    expect(riskLevelFromWorst("medium")).toBe("Médio");
    expect(riskLevelFromWorst("low")).toBe("Baixo");
    expect(riskLevelFromWorst(null)).toBe("Baixo");
  });
});

describe("gradeFromScore", () => {
  it("bandas A–E", () => {
    expect(gradeFromScore(100)).toBe("A");
    expect(gradeFromScore(90)).toBe("A");
    expect(gradeFromScore(89)).toBe("B");
    expect(gradeFromScore(75)).toBe("B");
    expect(gradeFromScore(74)).toBe("C");
    expect(gradeFromScore(60)).toBe("C");
    expect(gradeFromScore(59)).toBe("D");
    expect(gradeFromScore(40)).toBe("D");
    expect(gradeFromScore(39)).toBe("E");
    expect(gradeFromScore(0)).toBe("E");
  });
});

describe("buildSummary", () => {
  it("sem achados: 100, A, Baixo", () => {
    const s = buildSummary([], 2, 0, 0);
    expect(s.score).toBe(100);
    expect(s.grade).toBe("A");
    expect(s.level).toBe("Baixo");
    expect(s.counts).toEqual({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  });
  it("um crítico derruba a nota e o nível", () => {
    const s = buildSummary([finding("critical")], 1, 0, 0);
    expect(s.score).toBe(75);
    expect(s.grade).toBe("B");
    expect(s.level).toBe("Crítico");
    expect(s.counts.critical).toBe(1);
  });
  it("nota nunca abaixo de zero", () => {
    const many = Array.from({ length: 10 }, () => finding("critical"));
    expect(buildSummary(many, 0, 0, 0).score).toBe(0);
  });
  it("conta tools, recursos e prompts", () => {
    const s = buildSummary([], 5, 3, 2);
    expect(s.toolsCount).toBe(5);
    expect(s.resourcesCount).toBe(3);
    expect(s.promptsCount).toBe(2);
  });
});
