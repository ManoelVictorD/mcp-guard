import { describe, expect, it } from "vitest";
import { parseTarget, splitCommand, targetLabel } from "../scanner/validate.js";

describe("splitCommand", () => {
  it("divide comando simples", () => {
    expect(splitCommand("node servidor.js")).toEqual(["node", "servidor.js"]);
  });
  it("respeita aspas simples e duplas", () => {
    expect(splitCommand(`node "meu servidor.js" --flag 'valor com espaço'`)).toEqual([
      "node",
      "meu servidor.js",
      "--flag",
      "valor com espaço",
    ]);
  });
  it("rejeita aspas sem fechamento", () => {
    expect(() => splitCommand('node "servidor.js')).toThrow();
  });
  it("ignora espaços repetidos", () => {
    expect(splitCommand("  node   servidor.js  ")).toEqual(["node", "servidor.js"]);
  });
});

describe("parseTarget", () => {
  it("aceita stdio e separa comando de argumentos", () => {
    const t = parseTarget({ kind: "stdio", command: "node servidor.js --porta 3000" });
    expect(t.kind).toBe("stdio");
    if (t.kind === "stdio") {
      expect(t.command).toBe("node");
      expect(t.args).toEqual(["servidor.js", "--porta", "3000"]);
    }
  });
  it("aceita URL http/https", () => {
    const t = parseTarget({ kind: "http", url: "https://servidor.exemplo/mcp" });
    expect(t.kind).toBe("http");
    if (t.kind === "http") expect(t.url).toBe("https://servidor.exemplo/mcp");
  });
  it("rejeita esquema que não é http/https", () => {
    expect(() => parseTarget({ kind: "http", url: "file:///etc/passwd" })).toThrow();
    expect(() => parseTarget({ kind: "http", url: "ftp://servidor.exemplo/x" })).toThrow();
    expect(() => parseTarget({ kind: "http", url: "javascript:alert(1)" })).toThrow();
  });
  it("rejeita comando vazio e URL vazia", () => {
    expect(() => parseTarget({ kind: "stdio", command: "" })).toThrow();
    expect(() => parseTarget({ kind: "stdio", command: "   " })).toThrow();
    expect(() => parseTarget({ kind: "http", url: "" })).toThrow();
  });
  it("rejeita tipo desconhecido e entrada não-objeto", () => {
    expect(() => parseTarget({ kind: "tcp", url: "x" })).toThrow();
    expect(() => parseTarget(null)).toThrow();
    expect(() => parseTarget("node x.js")).toThrow();
  });
  it("rejeita comando e URL gigantes", () => {
    expect(() => parseTarget({ kind: "stdio", command: "x".repeat(5000) })).toThrow();
    expect(() => parseTarget({ kind: "http", url: `https://a.b/${"x".repeat(5000)}` })).toThrow();
  });
});

describe("targetLabel", () => {
  it("rotula stdio e http sem expor nada além do informado", () => {
    expect(targetLabel({ kind: "stdio", command: "node", args: ["srv.js"] })).toBe("node srv.js");
    expect(targetLabel({ kind: "http", url: "https://a.b/mcp" })).toBe("https://a.b/mcp");
  });
});
