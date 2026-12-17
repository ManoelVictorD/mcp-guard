// Estados da UI (A95) — guarda; exercício real no qa-visual (CI).
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
const html = readFileSync("src/public/index.html", "utf8");
const qa = JSON.parse(readFileSync("scripts/qa-visual.json", "utf8"));
describe("estados-ui: carregando, vazio, erro", () => {
  it("carregando: skeleton removido pelo app", () => {
    expect(html).toContain('data-estado="carregando"');
    expect(qa.estados.bloquear.length).toBeGreaterThan(0);
  });
  it("vazio: nenhuma varredura ainda", () => {
    expect(html).toContain('data-estado="vazio"');
    expect(qa.estados.vazio.esperarTexto).toContain("Nenhuma varredura");
  });
  it("erro: comando ausente com recuperação", () => {
    expect(html).toContain('data-estado="erro"');
    expect(qa.estados.erro.esperarTexto).toContain("Informe o comando");
  });
});
