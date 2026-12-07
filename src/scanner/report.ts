// Formatos de saída do relatório: tabela (terminal), JSON e HTML.
//
// O HTML é autossuficiente (sem dependência externa) e usa a identidade
// visual do mcp-guard: roxo #581C87 + laranja-alerta #EA580C + branco #F8FAFC.
// Todo texto vindo do servidor alvo é escapado antes de ir para o HTML.

import type { ScanReport, Severity } from "./types.js";
import { SEVERITY_LABEL } from "./types.js";

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#DC2626",
  high: "#EA580C",
  medium: "#D97706",
  low: "#6D28D9",
  info: "#475569",
};

export function renderTable(report: ScanReport): string {
  const lines: string[] = [];
  const s = report.summary;
  lines.push("");
  lines.push("  ╔══════════════════════════════════════════════════════════╗");
  lines.push("  ║  MCP-GUARD — Relatório de risco de servidor MCP          ║");
  lines.push("  ╚══════════════════════════════════════════════════════════╝");
  lines.push("");
  lines.push(`  Alvo:      ${report.targetLabel}`);
  if (report.server) {
    lines.push(`  Servidor:  ${report.server.name} ${report.server.version}`);
  }
  lines.push(`  Varrido em: ${report.scannedAt}`);
  lines.push(`  Duração:   ${String(report.durationMs)} ms`);
  lines.push("");
  lines.push(`  PONTUAÇÃO: ${String(s.score)}/100  (nota ${s.grade})  —  NÍVEL: ${s.level.toUpperCase()}`);
  lines.push(
    `  Achados:   ${String(s.counts.critical)} críticos · ${String(s.counts.high)} altos · ${String(s.counts.medium)} médios · ${String(s.counts.low)} baixos · ${String(s.counts.info)} informativos`,
  );
  lines.push(`  Tools:     ${String(s.toolsCount)}  ·  Recursos: ${String(s.resourcesCount)}  ·  Prompts: ${String(s.promptsCount)}`);
  lines.push("");
  if (report.findings.length === 0) {
    lines.push("  Nenhum achado. O servidor passou em todas as verificações desta varredura.");
  } else {
    for (const f of report.findings) {
      lines.push(`  [${SEVERITY_LABEL[f.severity].toUpperCase()}] ${f.id} — ${f.title}`);
      if (f.subject) lines.push(`         Alvo: ${f.subject}`);
      lines.push(`         ${f.detail}`);
      lines.push(`         Recomendação: ${f.recommendation}`);
      if (f.evidence) lines.push(`         Evidência: "${f.evidence}"`);
      if (f.owasp) lines.push(`         ${f.owasp}`);
      lines.push("");
    }
  }
  if (report.warnings.length > 0) {
    lines.push("  Avisos:");
    for (const w of report.warnings) lines.push(`   - ${w}`);
    lines.push("");
  }
  lines.push("  O scanner só lê metadados — nenhuma tool foi chamada e nada foi executado no alvo.");
  lines.push("");
  return lines.join("\n");
}

export function renderJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function renderHtml(report: ScanReport): string {
  const s = report.summary;
  const levelColor =
    s.level === "Crítico" ? "#DC2626" : s.level === "Alto" ? "#EA580C" : s.level === "Médio" ? "#D97706" : "#581C87";
  const findingsHtml = report.findings
    .map((f) => {
      const color = SEVERITY_COLOR[f.severity];
      return `<article class="finding" style="border-left-color:${color}">
        <header><span class="badge" style="background:${color}">${escapeHtml(SEVERITY_LABEL[f.severity])}</span>
        <strong>${escapeHtml(f.id)} — ${escapeHtml(f.title)}</strong></header>
        ${f.subject ? `<p class="subject">Alvo: <code>${escapeHtml(f.subject)}</code></p>` : ""}
        <p>${escapeHtml(f.detail)}</p>
        <p><strong>Recomendação:</strong> ${escapeHtml(f.recommendation)}</p>
        ${f.evidence ? `<p class="evidence">Evidência: “${escapeHtml(f.evidence)}”</p>` : ""}
        ${f.owasp ? `<p class="owasp">${escapeHtml(f.owasp)}</p>` : ""}
      </article>`;
    })
    .join("\n");
  const toolsHtml = report.tools
    .map(
      (t) =>
        `<tr><td><code>${escapeHtml(t.name)}</code></td><td>${escapeHtml(t.description || "—")}</td><td>${t.capabilities.map((c) => escapeHtml(c)).join(", ") || "—"}</td><td>${String(t.findingsCount)}</td></tr>`,
    )
    .join("\n");
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcp-guard — Relatório de risco</title>
<style>
:root{--roxo:#581C87;--laranja:#EA580C;--fundo:#F8FAFC;--texto:#1E1B2E;--muted:#64748B;--borda:#E2E8F0}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--fundo);color:var(--texto)}
header.top{background:linear-gradient(135deg,#581C87,#3B0764);color:#fff;padding:28px 24px}
header.top h1{margin:0;font-size:26px;letter-spacing:.02em}
header.top p{margin:6px 0 0;color:#E9D5FF}
main{max-width:960px;margin:0 auto;padding:24px}
.score{display:flex;gap:24px;align-items:center;background:#fff;border:1px solid var(--borda);border-radius:16px;padding:20px 24px;box-shadow:0 4px 24px rgba(88,28,135,.08)}
.score .num{font-size:56px;font-weight:800;color:${levelColor};line-height:1}
.score .level{font-size:20px;font-weight:700}
.meta{color:var(--muted);font-size:14px;margin-top:4px}
.counts{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}
.count{flex:1;min-width:120px;background:#fff;border:1px solid var(--borda);border-radius:12px;padding:12px 16px;text-align:center}
.count b{display:block;font-size:28px}
.count span{font-size:13px;color:var(--muted)}
h2{color:var(--roxo);margin:28px 0 12px}
.finding{background:#fff;border:1px solid var(--borda);border-left:5px solid #999;border-radius:12px;padding:16px 18px;margin:12px 0}
.finding header{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.badge{color:#fff;font-size:12px;font-weight:700;padding:3px 10px;border-radius:999px;text-transform:uppercase;letter-spacing:.04em}
.subject code,.finding code{background:#F1F5F9;padding:1px 6px;border-radius:6px}
.evidence{color:var(--muted);font-style:italic}
.owasp{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--borda);font-size:14px}
th{background:#581C87;color:#fff}
footer{color:var(--muted);font-size:13px;margin:28px 0;text-align:center}
</style>
</head>
<body>
<header class="top"><h1>🛡 mcp-guard — Relatório de risco</h1><p>Audite antes de conectar seu agente · ${escapeHtml(report.scannedAt)}</p></header>
<main>
<section class="score"><div class="num">${String(s.score)}<span style="font-size:22px;color:var(--muted)">/100</span></div>
<div><div class="level">Nível ${escapeHtml(s.level)} · Nota ${escapeHtml(s.grade)}</div>
<div class="meta">Alvo: <code>${escapeHtml(report.targetLabel)}</code>${report.server ? ` · Servidor: ${escapeHtml(report.server.name)} ${escapeHtml(report.server.version)}` : ""} · ${String(report.durationMs)} ms</div></div></section>
<section class="counts">
<div class="count"><b style="color:#DC2626">${String(s.counts.critical)}</b><span>críticos</span></div>
<div class="count"><b style="color:#EA580C">${String(s.counts.high)}</b><span>altos</span></div>
<div class="count"><b style="color:#D97706">${String(s.counts.medium)}</b><span>médios</span></div>
<div class="count"><b style="color:#6D28D9">${String(s.counts.low)}</b><span>baixos</span></div>
<div class="count"><b style="color:#475569">${String(s.counts.info)}</b><span>informativos</span></div>
</section>
<h2>Achados (${String(report.findings.length)})</h2>
${findingsHtml || "<p>Nenhum achado. O servidor passou em todas as verificações desta varredura.</p>"}
<h2>Tools analisadas (${String(report.tools.length)})</h2>
<table><thead><tr><th>Tool</th><th>Descrição</th><th>Capacidades</th><th>Achados</th></tr></thead><tbody>${toolsHtml || '<tr><td colspan="4">Nenhuma tool anunciada.</td></tr>'}</tbody></table>
${report.warnings.length > 0 ? `<h2>Avisos</h2><ul>${report.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul>` : ""}
<footer>O scanner só lê metadados — nenhuma tool foi chamada e nada foi executado no alvo. Gerado por mcp-guard ${escapeHtml(report.scannerVersion)}.</footer>
</main>
</body>
</html>`;
}
