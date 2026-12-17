// Regressão AUD-04 (auditoria especializada 17/12/2026): axe serious
// color-contrast 3,55:1 do laranja #ea580c em texto sobre branco.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("auditoria especializada 17/12 — contraste", () => {
  it("laranja de texto tem contraste AA sobre branco", () => {
    const css = readFileSync("src/public/styles.css", "utf8");
    expect(css).toContain("--laranja: #c2410c");
    expect(css).not.toContain("--laranja: #ea580c");
  });
});
