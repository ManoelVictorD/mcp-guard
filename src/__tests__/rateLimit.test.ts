import { describe, expect, it, beforeEach } from "vitest";
import {
  checkRateLimit,
  rateLimitExceeded,
  resetRateLimits,
  RATE_LIMIT_MAX_CALLS,
  RATE_LIMIT_WINDOW_MS,
} from "../panel/rateLimit.js";

describe("rate limit por operação do painel (120/min por padrão)", () => {
  beforeEach(() => {
    resetRateLimits();
  });

  it("permite chamadas dentro do limite", () => {
    for (let i = 0; i < RATE_LIMIT_MAX_CALLS; i++) {
      expect(checkRateLimit("scan:127.0.0.1").allowed).toBe(true);
    }
  });

  it("barra a chamada seguinte ao limite, com tempo de espera", () => {
    for (let i = 0; i < RATE_LIMIT_MAX_CALLS; i++) {
      checkRateLimit("scan:127.0.0.1");
    }
    const check = checkRateLimit("scan:127.0.0.1");
    expect(check.allowed).toBe(false);
    expect(check.retryAfterSeconds).toBeGreaterThan(0);
    expect(check.retryAfterSeconds).toBeLessThanOrEqual(
      RATE_LIMIT_WINDOW_MS / 1000,
    );
    expect(rateLimitExceeded("scan:127.0.0.1")).not.toBeNull();
  });

  it("o limite é por operação: estourar scan não afeta health", () => {
    for (let i = 0; i < RATE_LIMIT_MAX_CALLS; i++) {
      checkRateLimit("scan:127.0.0.1");
    }
    expect(checkRateLimit("scan:127.0.0.1").allowed).toBe(false);
    expect(checkRateLimit("health:127.0.0.1").allowed).toBe(true);
  });

  it("o limite é por IP: estourar um IP não afeta outro", () => {
    for (let i = 0; i < RATE_LIMIT_MAX_CALLS; i++) {
      checkRateLimit("scan:127.0.0.1");
    }
    expect(checkRateLimit("scan:127.0.0.1").allowed).toBe(false);
    expect(checkRateLimit("scan:127.0.0.2").allowed).toBe(true);
  });

  it("rateLimitExceeded() devolve os segundos de espera", () => {
    for (let i = 0; i < RATE_LIMIT_MAX_CALLS; i++) {
      checkRateLimit("health:127.0.0.1");
    }
    const retryAfter = rateLimitExceeded("health:127.0.0.1");
    expect(retryAfter).not.toBeNull();
    expect(retryAfter ?? 0).toBeGreaterThan(0);
    expect(retryAfter ?? 0).toBeLessThanOrEqual(RATE_LIMIT_WINDOW_MS / 1000);
  });

  it("resetRateLimits() zera os contadores", () => {
    for (let i = 0; i < RATE_LIMIT_MAX_CALLS; i++) {
      checkRateLimit("scan:127.0.0.1");
    }
    expect(checkRateLimit("scan:127.0.0.1").allowed).toBe(false);
    resetRateLimits();
    expect(checkRateLimit("scan:127.0.0.1").allowed).toBe(true);
  });
});
