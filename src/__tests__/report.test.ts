import { describe, expect, it } from "vitest";
import { renderHtml, renderJson, renderTable } from "../scanner/report.js";
import type { ScanReport } from "../scanner/types.js";

function fakeReport(): ScanReport {
  return {
    scanner: "mcp-guard",
    scannerVersion: "1.0.0",
    scannedAt: "2026-12-07T10:00:00.000Z",
    target: { kind: "stdio", command: "node srv.js" },
    targetLabel: "node srv.js",
    server: { name: "teste", version: "1.0.0", protocolVersion: "x", capabilities: ["tools"] },
    summary: {
      score: 60,
      grade: "C",
      level: "Alto",
      counts: { critical: 0, high: 1, medium: 0, low: 0, info: 1 },
      toolsCount: 1,
      resourcesCount: 0,
      promptsCount: 0,
    },
    findings: [
      {
        id: "T-CAP-01",
        category: "capability",
        severity: "high",
        title: "Tool com permissão excessiva",
        detail: "A tool faz X.",
        recommendation: "Restrinja.",
        subject: "executar_comando",
        evidence: "exec",
        owasp: "OWASP LLM06",
      },
      {
        id: "A-AUTH-00",
        category: "auth",
        severity: "info",
        title: "Transporte local",
        detail: "Info.",
        recommendation: "Ok.",
      },
    ],
    tools: [
      {
        name: "executar_comando",
        description: "Executa comandos.",
        capabilities: ["execução de comando"],
        worstSeverity: "high",
        findingsCount: 1,
      },
    ],
    durationMs: 123,
    warnings: [],
  };
}

describe("renderTable", () => {
  it("inclui nota, nível e achados", () => {
    const out = renderTable(fakeReport());
    expect(out).toContain("60/100");
    expect(out).toContain("ALTO");
    expect(out).toContain("T-CAP-01");
    expect(out).toContain("executar_comando");
  });
  it("relata ausência de achados", () => {
    const r = fakeReport();
    r.findings = [];
    r.summary.counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    expect(renderTable(r)).toContain("Nenhum achado");
  });
});

describe("renderJson", () => {
  it("é JSON válido com o relatório inteiro", () => {
    const parsed = JSON.parse(renderJson(fakeReport())) as ScanReport;
    expect(parsed.scanner).toBe("mcp-guard");
    expect(parsed.summary.score).toBe(60);
    expect(parsed.findings).toHaveLength(2);
  });
});

describe("renderHtml", () => {
  it("inclui nota e achados; escapa texto vindo do alvo", () => {
    const r = fakeReport();
    r.findings[0] = {
      ...r.findings[0],
      title: "<script>alert(1)</script>",
      detail: '"><img src=x onerror=alert(1)>',
    } as ScanReport["findings"][number];
    const html = renderHtml(r);
    expect(html).toContain("60");
    expect(html).toContain("&lt;script&gt;");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain('"><img src=x');
  });
  it("relata ausência de achados", () => {
    const r = fakeReport();
    r.findings = [];
    expect(renderHtml(r)).toContain("Nenhum achado");
  });
});
