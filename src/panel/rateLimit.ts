/**
 * Rate limiting por operação do painel (janela deslizante, em processo).
 *
 * O mcp-guard é um scanner: ele nunca chama tools de um servidor MCP
 * (só lista metadados) e não expõe tools próprias — por isso o "por
 * tool" da baseline M2 mapeia aqui para "por operação do painel":
 * cada operação (`scan`, `health`) tem seu próprio teto, por IP de
 * origem. Sem teto, um loop (ou um cliente comprometido) poderia
 * martelar `POST /api/scan` e usar o scanner para martelar o alvo —
 * o painel viraria amplificador de varredura contra terceiros.
 *
 * Limite padrão: 120 requisições por minuto por operação e por IP.
 * Uso legítimo fica ordens de magnitude abaixo (o painel é local e
 * operado por uma pessoa); o teto só corta abuso/loop infinito. O
 * limite pode ser ajustado por variável de ambiente (sem segredo, só
 * número): `MCP_GUARD_RATE_LIMIT_PER_MINUTE`.
 *
 * Este teto é o guarda de taxa SUSTENTADA. Além dele, o `POST
 * /api/scan` mantém o intervalo mínimo anti-rajada de 2 s por IP
 * (`MIN_SCAN_INTERVAL_MS` em `server.ts`): rajada curta e abuso
 * longo são cortados por mecanismos diferentes.
 *
 * Quando o limite estoura, o painel devolve HTTP 429 com o header
 * `Retry-After` e uma mensagem com o tempo de espera — nunca executa
 * a varredura e nunca toca na rede.
 */

export const RATE_LIMIT_WINDOW_MS = 60_000;

const DEFAULT_MAX_CALLS_PER_MINUTE = 120;

function readLimitFromEnv(): number {
  const raw = process.env.MCP_GUARD_RATE_LIMIT_PER_MINUTE;
  if (raw === undefined) return DEFAULT_MAX_CALLS_PER_MINUTE;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    return DEFAULT_MAX_CALLS_PER_MINUTE;
  }
  return parsed;
}

export const RATE_LIMIT_MAX_CALLS = readLimitFromEnv();

/** Timestamps (ms) das chamadas recentes, por chave `operação:ip`. */
const callsByKey = new Map<string, number[]>();

export interface RateLimitCheck {
  allowed: boolean;
  /** Segundos até a janela liberar (0 quando permitido). */
  retryAfterSeconds: number;
  maxCalls: number;
}

/**
 * Registra uma chamada da `key` (ex.: `scan:127.0.0.1`) e diz se ela
 * cabe no limite. Chamadas fora da janela (60 s) são descartadas.
 */
export function checkRateLimit(key: string): RateLimitCheck {
  const now = Date.now();
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  const previous = callsByKey.get(key) ?? [];
  const recent = previous.filter((t) => t > windowStart);
  if (recent.length >= RATE_LIMIT_MAX_CALLS) {
    const oldest = recent[0] ?? now;
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((oldest + RATE_LIMIT_WINDOW_MS - now) / 1000),
    );
    callsByKey.set(key, recent);
    return {
      allowed: false,
      retryAfterSeconds,
      maxCalls: RATE_LIMIT_MAX_CALLS,
    };
  }
  recent.push(now);
  callsByKey.set(key, recent);
  return { allowed: true, retryAfterSeconds: 0, maxCalls: RATE_LIMIT_MAX_CALLS };
}

/** Só para testes (e para desligamento limpo): zera os contadores. */
export function resetRateLimits(): void {
  callsByKey.clear();
}

/**
 * Guarda de rate limit para o início de um handler do painel: devolve
 * `null` quando a chamada cabe no limite, ou o número de segundos de
 * espera (`retryAfterSeconds`) quando o limite estourou.
 */
export function rateLimitExceeded(key: string): number | null {
  const check = checkRateLimit(key);
  if (check.allowed) return null;
  return check.retryAfterSeconds;
}
