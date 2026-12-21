// Validação de entrada do alvo — tudo que o operador informa é validado
// ANTES de qualquer conexão (baseline A9). Nada aqui executa shell: o
// comando stdio é dividido em tokens e passado direto ao spawn do SDK.

import { z } from "zod";
import type { ScanTarget } from "./types.js";

export const MAX_COMMAND_LENGTH = 2000;
export const MAX_ARG_LENGTH = 1000;
export const MAX_ARGS = 50;
export const MAX_URL_LENGTH = 2048;

/** Divide "node servidor.js --flag 'valor com espaço'" em tokens, sem shell. */
export function splitCommand(input: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: string | null = null;
  let escaped = false;
  for (const ch of input) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (quote !== null) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === " " || ch === "\t") {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (quote !== null) {
    throw new Error("Aspas sem fechamento no comando.");
  }
  if (escaped) {
    throw new Error("Barra invertida solta no fim do comando.");
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

const stdioTargetSchema = z
  .object({
    kind: z.literal("stdio"),
    command: z
      .string()
      .min(1, "Informe o comando do servidor (ex.: node servidor.js).")
      .max(MAX_COMMAND_LENGTH, "Comando longo demais."),
    args: z
      .array(z.string().max(MAX_ARG_LENGTH, "Argumento longo demais."))
      .max(MAX_ARGS, "Argumentos demais.")
      .optional(),
  })
  .transform((t) => {
    const tokens = splitCommand(t.command);
    if (tokens.length === 0) {
      throw new Error("Informe o comando do servidor (ex.: node servidor.js).");
    }
    const [command, ...fromCommand] = tokens as [string, ...string[]];
    return {
      kind: "stdio" as const,
      command,
      args: [...fromCommand, ...(t.args ?? [])],
    } satisfies ScanTarget;
  });

const httpTargetSchema = z.object({
  kind: z.literal("http"),
  url: z
    .string()
    .min(1, "Informe a URL do servidor MCP.")
    .max(MAX_URL_LENGTH, "URL longa demais.")
    .refine(
      (value) => {
        let parsed: URL;
        try {
          parsed = new URL(value);
        } catch {
          return false;
        }
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      },
      { error: "A URL precisa começar com http:// ou https://." },
    )
    .refine(
      (value) => {
        // Credencial embutida na URL (http:// + usuario:<senha>@host/...) seria
        // registrada no relatório (target/targetLabel) e poderia ser
        // enviada pelo transporte — o scanner nunca envia credencial
        // (THREAT-MODEL T7), então a URL com userinfo é rejeitada aqui,
        // no ponto único de validação, antes de qualquer conexão.
        let parsed: URL;
        try {
          parsed = new URL(value);
        } catch {
          return false;
        }
        return parsed.username === "" && parsed.password === "";
      },
      { error: "A URL não pode conter usuário ou senha embutidos." },
    ),
});

export const scanTargetSchema = z.union([stdioTargetSchema, httpTargetSchema]);

/** Valida um alvo cru e devolve o alvo normalizado — ou lança ZodError. */
export function parseTarget(input: unknown): ScanTarget {
  return scanTargetSchema.parse(input);
}

/** Rótulo legível do alvo para o relatório (sem expor nada sensível). */
export function targetLabel(target: ScanTarget): string {
  if (target.kind === "stdio") {
    const args = (target.args ?? []).join(" ");
    return `${target.command ?? ""}${args ? ` ${args}` : ""}`.trim();
  }
  return target.url ?? "";
}
