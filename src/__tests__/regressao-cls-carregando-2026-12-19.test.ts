// Regressão CLS do estado de carregamento (auditoria quíntupla 19/12/2026).
// Erro: o skeleton de boot ficava em fluxo antes do hero; quando o app.js
// o removia, o hero subia 244px, com CLS mobile 0,244 e desktop 0,112
// medidos servindo src/public localmente. Correção: overlay fixo fora do
// fluxo, removido do mesmo jeito, sem deslocar nenhum conteúdo.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync("src/public/styles.css", "utf8");
const html = readFileSync("src/public/index.html", "utf8");
const app = readFileSync("src/public/app.js", "utf8");

describe("regressão CLS carregando 2026-12-19", () => {
  it("estado de carregando é overlay fixo fora do fluxo", () => {
    const regra = css.match(/\.estado-carregando\{([^}]+)\}/)?.[1] ?? "";
    expect(regra).toContain("position:fixed");
    expect(regra).not.toContain("min-height:180px");
    expect(regra).not.toContain("margin:2rem auto");
  });

  it("skeleton segue presente no HTML e removido pelo app", () => {
    expect(html).toContain('data-estado="carregando"');
    expect(app).toContain("data-estado=\"carregando\"");
    expect(app).toContain(".remove()");
  });
});
