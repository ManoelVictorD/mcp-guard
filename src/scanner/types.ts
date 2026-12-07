// Tipos públicos do mcp-guard — o contrato do relatório de risco.
// Tudo o que o scanner devolve (CLI, painel e JSON) passa por aqui.

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type CheckCategory =
  | "auth"
  | "injection"
  | "secrets"
  | "capability"
  | "schema"
  | "resource"
  | "prompt"
  | "hygiene"
  | "connection";

export interface Finding {
  /** Identificador estável do achado (ex.: "T-INJ-01"). */
  id: string;
  /** Categoria da verificação. */
  category: CheckCategory;
  severity: Severity;
  /** Título curto, em pt-BR. */
  title: string;
  /** Explicação do risco, em pt-BR. */
  detail: string;
  /** O que fazer a respeito, em pt-BR. */
  recommendation: string;
  /** Nome da tool / recurso / prompt envolvido, quando houver. */
  subject?: string;
  /** Trecho que disparou a regra — truncado e sem dado sensível. */
  evidence?: string;
  /** Mapeamento OWASP (Top 10:2025 web / LLM Top 10 / Agentic 2026). */
  owasp?: string;
}

export interface ToolSummary {
  name: string;
  description: string;
  /** Capacidades detectadas na descrição e no esquema. */
  capabilities: string[];
  /** Maior severidade entre os achados desta tool. */
  worstSeverity: Severity | null;
  findingsCount: number;
}

export type RiskLevel = "Baixo" | "Médio" | "Alto" | "Crítico";

export interface ScanSummary {
  /** Pontuação de 0 (pior) a 100 (melhor). */
  score: number;
  /** Nota A (melhor) a E (pior). */
  grade: "A" | "B" | "C" | "D" | "E";
  level: RiskLevel;
  counts: Record<Severity, number>;
  toolsCount: number;
  resourcesCount: number;
  promptsCount: number;
}

export interface ServerInfo {
  name: string;
  version: string;
  protocolVersion: string;
  /** Capacidades anunciadas pelo servidor (tools, resources, prompts...). */
  capabilities: string[];
}

export type TargetKind = "stdio" | "http";

export interface ScanTarget {
  kind: TargetKind;
  /** Comando stdio (ex.: "node servidor.js") — só para kind=stdio. */
  command?: string;
  /** Argumentos do comando — só para kind=stdio. */
  args?: string[];
  /** URL do servidor MCP remoto — só para kind=http. */
  url?: string;
}

export interface ScanReport {
  scanner: "mcp-guard";
  scannerVersion: string;
  scannedAt: string;
  target: ScanTarget;
  /** Descrição legível do alvo — sem expor segredo (nunca há segredo no alvo). */
  targetLabel: string;
  server: ServerInfo | null;
  summary: ScanSummary;
  findings: Finding[];
  tools: ToolSummary[];
  /** Quanto tempo a varredura levou, em ms. */
  durationMs: number;
  /** Avisos não bloqueantes (ex.: listagem parcial que falhou). */
  warnings: string[];
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Crítico",
  high: "Alto",
  medium: "Médio",
  low: "Baixo",
  info: "Informativo",
};

/** Peso de cada severidade na pontuação (0–100). */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
  info: 0,
};
