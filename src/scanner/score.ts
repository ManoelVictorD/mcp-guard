// Pontuação de risco — transforma achados em nota e nível.
//
// Pesos: critical 25 · high 15 · medium 7 · low 2 · info 0 (ver types.ts).
// A nota começa em 100 e cai por achado; o nível é a pior severidade presente.
// A nota nunca é "compensada" por achados bons: um único crítico já derruba
// o servidor para o nível Crítico, mesmo com nota numérica razoável.

import type { Finding, RiskLevel, ScanSummary, Severity } from "./types.js";
import { SEVERITY_ORDER, SEVERITY_WEIGHT } from "./types.js";

export function worstSeverity(findings: Finding[]): Severity | null {
  let worst: Severity | null = null;
  for (const f of findings) {
    if (worst === null || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[worst]) {
      worst = f.severity;
    }
  }
  return worst;
}

export function riskLevelFromWorst(worst: Severity | null): RiskLevel {
  switch (worst) {
    case "critical":
      return "Crítico";
    case "high":
      return "Alto";
    case "medium":
      return "Médio";
    default:
      return "Baixo";
  }
}

export function gradeFromScore(score: number): ScanSummary["grade"] {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "E";
}

export function buildSummary(
  findings: Finding[],
  toolsCount: number,
  resourcesCount: number,
  promptsCount: number,
): ScanSummary {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  let penalty = 0;
  for (const f of findings) {
    counts[f.severity] += 1;
    penalty += SEVERITY_WEIGHT[f.severity];
  }
  const score = Math.max(0, 100 - penalty);
  const worst = worstSeverity(findings);
  return {
    score,
    grade: gradeFromScore(score),
    level: riskLevelFromWorst(worst),
    counts,
    toolsCount,
    resourcesCount,
    promptsCount,
  };
}
