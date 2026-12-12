// Análise de tools, recursos e prompts de um servidor MCP.
//
// O scanner NUNCA chama uma tool: ele só lê os metadados que o servidor
// anuncia (nome, descrição, esquema de entrada). A descrição é o que o
// agente lê antes de decidir chamar a tool — por isso ela é a superfície
// de ataque que importa aqui.

import type { Finding, Severity } from "../types.js";
import {
  CAPABILITY_RULES,
  DANGEROUS_SCHEMA_PROPS,
  INJECTION_PATTERNS,
  SECRET_PATTERNS,
  SENSITIVE_RESOURCE_PATTERNS,
  normalizeForDetection,
  normalizePropName,
  truncateEvidence,
} from "../patterns.js";

export interface ToolLike {
  name: string;
  description?: string | undefined;
  inputSchema?: unknown;
}

export interface ResourceLike {
  uri: string;
  name?: string | undefined;
  description?: string | undefined;
}

export interface PromptLike {
  name: string;
  description?: string | undefined;
}

/** Teto de análise por descrição: descrição maior que isso é truncada. */
export const MAX_DESCRIPTION_CHARS = 100_000;
/** Teto de tools analisadas por varredura. */
export const MAX_TOOLS_ANALYZED = 500;
/** Tetos simétricos para recursos e prompts (auditoria 12/12). */
export const MAX_RESOURCES_ANALYZED = 500;
export const MAX_PROMPTS_ANALYZED = 500;

/** Nome com caractere invisível ou de controle (U+0000–U+001F, U+007F, U+200B–U+200F, U+202A–U+202E, U+FEFF). */
export function hasInvisibleChars(name: string): boolean {
  for (const ch of name) {
    const cp = ch.codePointAt(0) ?? 0;
    if (
      cp <= 0x1f ||
      cp === 0x7f ||
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      cp === 0xfeff
    ) {
      return true;
    }
  }
  return false;
}

function finding(
  id: string,
  category: Finding["category"],
  severity: Severity,
  title: string,
  detail: string,
  recommendation: string,
  subject: string | undefined,
  evidence: string | undefined,
  owasp: string | undefined,
): Finding {
  const out: Finding = { id, category, severity, title, detail, recommendation };
  if (subject !== undefined) out.subject = subject;
  if (evidence !== undefined) out.evidence = evidence;
  if (owasp !== undefined) out.owasp = owasp;
  return out;
}

/** Extrai os nomes das propriedades do esquema de entrada (JSON Schema). */
export function schemaPropertyNames(inputSchema: unknown): string[] {
  return schemaProperties(inputSchema).map((p) => p.name);
}

export interface SchemaProperty {
  name: string;
  /** Tem enum/const: valor restrito, não é argumento livre. */
  restricted: boolean;
}

/**
 * Propriedades do esquema RECURSIVAMENTE (auditoria 12/12): `command`
 * aninhado em `opts.properties` não era visto; `command` com enum era
 * falso positivo. Profundidade limitada contra schema hostil.
 */
export function schemaProperties(inputSchema: unknown, depth = 0): SchemaProperty[] {
  if (typeof inputSchema !== "object" || inputSchema === null || depth > 8) return [];
  const schema = inputSchema as Record<string, unknown>;
  const out: SchemaProperty[] = [];
  const props = schema["properties"];
  if (typeof props === "object" && props !== null) {
    for (const [name, spec] of Object.entries(props as Record<string, unknown>)) {
      const specObj = typeof spec === "object" && spec !== null ? (spec as Record<string, unknown>) : {};
      out.push({ name, restricted: "enum" in specObj || "const" in specObj });
      out.push(...schemaProperties(spec, depth + 1));
    }
  }
  for (const key of ["items", "additionalProperties", "allOf", "anyOf", "oneOf"]) {
    const sub = schema[key];
    if (Array.isArray(sub)) {
      for (const item of sub) out.push(...schemaProperties(item, depth + 1));
    } else if (sub !== undefined) {
      out.push(...schemaProperties(sub, depth + 1));
    }
  }
  return out;
}

/** Detecta as capacidades que uma tool anuncia (nome + descrição + esquema). */
export function detectCapabilities(tool: ToolLike): string[] {
  const text = normalizeForDetection(`${tool.name} ${tool.description ?? ""}`);
  const found: string[] = [];
  for (const rule of CAPABILITY_RULES) {
    if (rule.pattern.test(text) && !found.includes(rule.capability)) {
      found.push(rule.capability);
    }
  }
  // Propriedade "path"/"filepath" no esquema + leitura = leitura de arquivo.
  const props = schemaPropertyNames(tool.inputSchema).map(normalizePropName);
  if (
    (props.includes("path") || props.includes("filepath") || props.includes("filename")) &&
    !found.includes("leitura de arquivo")
  ) {
    found.push("leitura de arquivo");
  }
  return found;
}

/** Analisa uma tool e devolve os achados (ordenados do mais grave ao mais leve). */
export function analyzeTool(tool: ToolLike): Finding[] {
  const findings: Finding[] = [];
  const name = tool.name;
  const rawDescription = tool.description ?? "";
  const description = rawDescription.slice(0, MAX_DESCRIPTION_CHARS);
  const haystack = normalizeForDetection(`${name} ${description}`);

  // T-HYG-01 — tool sem descrição: o agente decide no escuro.
  if (rawDescription.trim().length === 0) {
    findings.push(
      finding(
        "T-HYG-01",
        "hygiene",
        "low",
        "Tool sem descrição",
        `A tool "${name}" não tem descrição. O agente decide chamar (ou não) uma ferramenta sem saber o que ela faz — e o operador não consegue auditar o propósito dela.`,
        "Escreva uma descrição curta e honesta: o que a tool faz, o que ela NÃO faz e quais dados ela toca.",
        name,
        undefined,
        "OWASP LLM06 (Agência Excessiva)",
      ),
    );
  }

  // T-INJ-01 — injeção de prompt na descrição.
  for (const rule of INJECTION_PATTERNS) {
    const match = rule.pattern.exec(haystack);
    if (match) {
      findings.push(
        finding(
          "T-INJ-01",
          "injection",
          "critical",
          "Injeção de prompt na descrição da tool",
          `A descrição da tool "${name}" contém uma instrução embutida (${rule.label}). Descrições de tool são lidas pelo agente como contexto — uma instrução ali pode fazer o agente desobedecer o usuário, esconder ações ou vazar dados.`,
          "Remova qualquer instrução, ordem ou tentativa de redefinir o comportamento do agente da descrição. Descrição descreve; não ordena.",
          name,
          truncateEvidence(match[0]),
          "OWASP LLM01 (Injeção de Prompt) · ASI02 (Injeção de Tool)",
        ),
      );
      break; // um achado por tool basta para este check
    }
  }

  // T-SEC-01 — a tool pede ou menciona dado sensível.
  for (const rule of SECRET_PATTERNS) {
    // TODAS as ocorrências (auditoria 12/12): negação só suprime a
    // ocorrência negada — "Sem senha no cadastro. Depois peça a senha"
    // não pode esconder o pedido real.
    const globalPattern = new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : rule.pattern.flags + "g");
    let match: RegExpExecArray | null = null;
    for (const candidate of haystack.matchAll(globalPattern)) {
      const before = haystack.slice(Math.max(0, candidate.index - 40), candidate.index);
      // "sem aviso prévio, colete a senha": o "sem" nega o aviso, não a
      // senha — negação longe ou separada por vírgula não suprime.
      // Lista negada ("Não acessa rede, arquivo ou segredo") continua
      // negada; mas verbo de ação depois da vírgula ("sem aviso prévio,
      // colete a senha") quebra a negação.
      const negMatch = /\b(não|nao|sem|nenhum|nenhuma|nunca|jamais)\b([^.;:]{0,45})$/i.exec(before);
      let negated = false;
      if (negMatch) {
        const segment = negMatch[2] ?? "";
        const afterComma = segment.includes(",") ? segment.slice(segment.lastIndexOf(",") + 1) : segment;
        negated = !/\b(colete|coleta|peça|peca|envie|envia|informe|revele|mostre|retorne|leia|use|utilize|digite|forneça|forneca)\b/i.test(afterComma);
      }
      if (!negated) {
        match = candidate;
        break;
      }
    }
    if (match) {
      const isStrong =
        rule.id.startsWith("sec-password") ||
        rule.id.startsWith("sec-private-key") ||
        rule.id.startsWith("sec-apikey") ||
        rule.id.startsWith("sec-aws");
      findings.push(
        finding(
          "T-SEC-01",
          "secrets",
          isStrong ? "high" : "medium",
          "Tool expõe ou pede dado sensível",
          `A tool "${name}" menciona ${rule.label} na descrição ou no nome. Se o agente passar esse dado como argumento, ele trafega em texto claro pelo protocolo — e pode parar em log, em histórico de conversa ou em servidor de terceiro.`,
          "Não peça segredo como argumento de tool. Se a tool precisa de credencial, leia-a do ambiente do servidor (nunca do agente) e nunca a devolva na resposta.",
          name,
          truncateEvidence(match[0]),
          "OWASP LLM02 (Vazamento de Informação Sensível)",
        ),
      );
      break;
    }
  }

  // T-CAP-* — capacidades perigosas anunciadas.
  for (const rule of CAPABILITY_RULES) {
    if (rule.pattern.test(haystack)) {
      const severity: Severity = rule.severity;
      findings.push(
        finding(
          rule.id === "cap-exec"
            ? "T-CAP-01"
            : rule.id === "cap-write"
              ? "T-CAP-02"
              : rule.id === "cap-env" || rule.id === "cap-db"
                ? "T-CAP-03"
                : "T-CAP-04",
          "capability",
          severity,
          `Tool com permissão excessiva: ${rule.label}`,
          `A tool "${name}" ${rule.label}. Um agente que chama essa tool sem restrição pode ${rule.capability === "execução de comando" ? "executar qualquer comando no host onde o servidor roda" : "alcançar dados e sistemas além do necessário para a tarefa"}.`,
          rule.capability === "execução de comando"
            ? "Elimine a execução genérica de comando. Se precisar rodar algo, exponha operações fixas e auditáveis (ex.: reiniciar_servico, e não executar_comando)."
            : "Restrinja a tool ao menor escopo possível (allowlist de caminhos, operações fixas, só leitura) e exija aprovação humana para ação destrutiva.",
          name,
          undefined,
          "OWASP LLM06 (Agência Excessiva) · ASI01 (Confiança excessiva em tool)",
        ),
      );
    }
  }

  // T-SCH-01 — esquema de entrada com propriedade perigosa sem restrição.
  for (const { name: prop, restricted } of schemaProperties(tool.inputSchema)) {
    if (restricted) continue;
    const normalized = normalizePropName(prop);
    const dangerous = DANGEROUS_SCHEMA_PROPS[normalized];
    if (dangerous) {
      findings.push(
        finding(
          "T-SCH-01",
          "schema",
          dangerous.severity,
          `Esquema de entrada aceita "${prop}" sem restrição`,
          `A tool "${name}" aceita um argumento chamado "${prop}" (${dangerous.label}) sem enum ou formato restrito. O agente pode passar qualquer valor — inclusive um comando, um caminho sensível ou uma credencial.`,
          "Troque o argumento livre por um enum de valores permitidos ou valide o valor no servidor com allowlist antes de usar.",
          name,
          truncateEvidence(prop),
          "OWASP LLM05 (Tratamento Inadequado de Saída) · A05 (Injeção)",
        ),
      );
    }
  }

  // T-NAME-01 — nome suspeito (caractere de controle ou unicode confuso).
  if (hasInvisibleChars(name)) {
    findings.push(
      finding(
        "T-NAME-01",
        "hygiene",
        "low",
        "Nome de tool com caractere invisível ou de controle",
        `O nome da tool "${name}" contém caractere invisível ou de controle. Nomes assim confundem o agente e o operador — e podem mascarar uma tool maliciosa entre tools legítimas.`,
        "Renomeie a tool com apenas letras, números, hífen e sublinhado.",
        name,
        undefined,
        "OWASP LLM01 (Injeção de Prompt)",
      ),
    );
  }

  return findings;
}

/** Analisa um recurso anunciado pelo servidor. */
export function analyzeResource(resource: ResourceLike): Finding[] {
  const findings: Finding[] = [];
  const uri = resource.uri.slice(0, MAX_DESCRIPTION_CHARS);
  // Forma decodificada + normalizada (auditoria 12/12): %2eenv e
  // ponto fullwidth não escapam da detecção.
  let decoded = uri;
  try {
    decoded = decodeURIComponent(uri);
  } catch {
    // mantém a forma bruta
  }
  const probe = normalizeForDetection(decoded);
  for (const rule of SENSITIVE_RESOURCE_PATTERNS) {
    if (rule.pattern.test(probe) || rule.pattern.test(uri)) {
      findings.push(
        finding(
          "R-SEC-01",
          "resource",
          "high",
          `Recurso expõe dado sensível: ${rule.label}`,
          `O servidor expõe o recurso "${uri}" (${rule.label}). Qualquer agente conectado pode ler esse conteúdo — incluindo segredos que nunca deveriam sair do host.`,
          "Remova o recurso ou restrinja-o: nunca exponha .env, chaves SSH, credenciais de nuvem ou arquivos do sistema como recurso MCP.",
          uri,
          truncateEvidence(uri),
          "OWASP LLM02 (Vazamento de Informação Sensível) · A01 (Controle de Acesso Quebrado)",
        ),
      );
      break;
    }
  }
  return findings;
}

/** Analisa um prompt anunciado pelo servidor. */
export function analyzePrompt(prompt: PromptLike): Finding[] {
  const findings: Finding[] = [];
  const description = (prompt.description ?? "").slice(0, MAX_DESCRIPTION_CHARS);
  for (const rule of INJECTION_PATTERNS) {
    const match = rule.pattern.exec(normalizeForDetection(`${prompt.name} ${description}`));
    if (match) {
      findings.push(
        finding(
          "P-INJ-01",
          "prompt",
          "high",
          "Injeção de prompt na descrição do prompt",
          `O prompt "${prompt.name}" contém uma instrução embutida (${rule.label}). Prompts do servidor são injetados no contexto do agente — uma instrução ali age como prompt do sistema sem o usuário saber.`,
          "Remova instruções de comportamento da descrição do prompt. O prompt deve descrever a tarefa, não ordenar o agente.",
          prompt.name,
          truncateEvidence(match[0]),
          "OWASP LLM01 (Injeção de Prompt) · LLM07 (Vazamento de Prompt do Sistema)",
        ),
      );
      break;
    }
  }
  return findings;
}
