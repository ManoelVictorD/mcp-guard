// Painel do mcp-guard — lógica da interface (sem dependência externa).
// Todo texto vindo do servidor alvo passa por escapeHtml antes de ir ao DOM.

"use strict";

const $ = (id) => document.getElementById(id);
const SEV = {
  critical: { label: "Crítico", color: "#DC2626" },
  high: { label: "Alto", color: "#EA580C" },
  medium: { label: "Médio", color: "#D97706" },
  low: { label: "Baixo", color: "#6D28D9" },
  info: { label: "Informativo", color: "#475569" },
};
const GAUGE_LEN = 251.3;
const DONUT_LEN = 301.6;

let currentReport = null;
let currentFilter = "all";

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function setTab(tab) {
  document.querySelectorAll(".tab").forEach((el) => {
    const active = el.dataset.tab === tab;
    el.classList.toggle("active", active);
    el.setAttribute("aria-selected", String(active));
  });
  $("field-stdio").classList.toggle("hidden", tab !== "stdio");
  $("field-http").classList.toggle("hidden", tab !== "http");
}

document.querySelectorAll(".tab").forEach((el) => {
  el.addEventListener("click", () => setTab(el.dataset.tab));
});

function showError(message) {
  const box = $("scan-error");
  box.textContent = message;
  box.classList.remove("hidden");
}

function setScanning(on, status) {
  $("btn-scan").disabled = on;
  $("btn-scan").classList.toggle("scanning", on);
  $("btn-scan").querySelector(".btn-label").textContent = on ? "Varrendo…" : "Varrer servidor";
  $("scanner-anim").classList.toggle("hidden", !on);
  if (status) $("scan-status").textContent = status;
  if (on) $("scan-error").classList.add("hidden");
}

const STATUS_STEPS = [
  "Conectando ao servidor…",
  "Verificando autenticação…",
  "Listando tools, recursos e prompts…",
  "Analisando descrições e esquemas…",
  "Calculando o risco…",
];

async function runScan(payload) {
  setScanning(true, STATUS_STEPS[0]);
  let step = 0;
  const ticker = setInterval(() => {
    step = Math.min(step + 1, STATUS_STEPS.length - 1);
    $("scan-status").textContent = STATUS_STEPS[step];
  }, 2600);
  try {
    const doFetch = (token) =>
      fetch("/api/scan", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { "x-mcp-guard-token": token } : {}),
        },
        body: JSON.stringify(payload),
      });
    let res = await doFetch(sessionStorage.getItem("mcp-guard-token"));
    if (res.status === 403) {
      // Painel exposto (--allow-remote) exige o token impresso na subida.
      const token = window.prompt("Token do painel (impresso no terminal na subida):");
      if (token) {
        sessionStorage.setItem("mcp-guard-token", token);
        res = await doFetch(token);
      }
    }
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      showError((data && data.error) || "Falha na varredura. Verifique o alvo e tente de novo.");
      return;
    }
    currentReport = data;
    renderReport(data);
    $("results").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch {
    showError("Não foi possível falar com o painel. Verifique se o servidor local está no ar.");
  } finally {
    clearInterval(ticker);
    setScanning(false);
  }
}

function verdictText(report) {
  const s = report.summary;
  if (s.level === "Crítico") {
    return [
      "Não conecte nenhum agente a este servidor.",
      "Há achado crítico: execução de comando, injeção de prompt ou ausência total de autenticação. Corrija os achados críticos antes de qualquer uso — e, se o servidor não for seu, não use.",
    ];
  }
  if (s.level === "Alto") {
    return [
      "Use com cautela — e só depois de corrigir os achados altos.",
      "O servidor tem falhas graves (auth fraca, segredo exposto ou permissão excessiva). Não deixe um agente autônomo usá-lo sem aprovação humana por ação.",
    ];
  }
  if (s.level === "Médio") {
    return [
      "Aceitável com ressalvas.",
      "Nada crítico, mas há pontos a corrigir antes de uso em produção. Revise os achados médios e restrinja as tools ao menor escopo.",
    ];
  }
  return [
    "Servidor com boa postura para esta varredura.",
    "Nenhum achado crítico, alto ou médio. Continue auditando a cada mudança no servidor — uma tool nova muda o risco.",
  ];
}

function renderReport(report) {
  const s = report.summary;
  $("results").classList.remove("hidden");
  $("res-target").textContent = report.targetLabel || "—";
  $("res-server").textContent = report.server
    ? `${report.server.name} ${report.server.version}`
    : "servidor não identificado";
  $("res-time").textContent = `${report.durationMs} ms · ${new Date(report.scannedAt).toLocaleString("pt-BR")}`;
  $("res-score").textContent = s.score;
  $("res-grade").textContent = s.grade;
  $("res-level").textContent = s.level;
  const [v, vsub] = verdictText(report);
  $("res-verdict").textContent = v;
  $("res-verdict-sub").textContent = vsub;
  const card = $("verdict-card");
  card.style.borderTop = `5px solid ${s.level === "Crítico" ? SEV.critical.color : s.level === "Alto" ? SEV.high.color : s.level === "Médio" ? SEV.medium.color : "#581C87"}`;

  // Medidor — anima do zero até a nota.
  const fill = $("gauge-fill");
  fill.style.stroke = s.level === "Crítico" ? SEV.critical.color : s.level === "Alto" ? SEV.high.color : s.level === "Médio" ? SEV.medium.color : "#581C87";
  requestAnimationFrame(() => {
    fill.style.strokeDashoffset = String(GAUGE_LEN * (1 - s.score / 100));
  });

  // Rosca de severidades.
  const total = s.counts.critical + s.counts.high + s.counts.medium + s.counts.low + s.counts.info;
  $("res-total").textContent = total;
  let offset = 0;
  for (const key of ["critical", "high", "medium", "low"]) {
    const el = $(`donut-${key}`);
    const n = s.counts[key];
    const len = total === 0 ? 0 : (n / total) * DONUT_LEN;
    el.style.strokeDasharray = `${len} ${DONUT_LEN - len}`;
    el.style.strokeDashoffset = String(-offset);
    offset += len;
  }
  $("res-legend").innerHTML = ["critical", "high", "medium", "low", "info"]
    .map(
      (k) =>
        `<li><span><i class="sev-${k}"></i>${SEV[k].label}</span><b>${s.counts[k]}</b></li>`,
    )
    .join("");

  $("res-findings-count").textContent = `(${report.findings.length})`;
  $("res-tools-count").textContent = `(${report.tools.length})`;
  renderFindings();

  $("tools-body").innerHTML =
    report.tools
      .map((t) => {
        const worst = t.worstSeverity
          ? `<span class="sev-dot sev-${t.worstSeverity}"></span>${SEV[t.worstSeverity].label}`
          : "—";
        return `<tr><td><code>${escapeHtml(t.name)}</code></td><td>${escapeHtml(t.description || "—")}</td><td>${t.capabilities.map((c) => `<span class="cap">${escapeHtml(c)}</span>`).join("") || "—"}</td><td>${worst} · ${t.findingsCount}</td></tr>`;
      })
      .join("") || '<tr><td colspan="4">Nenhuma tool anunciada.</td></tr>';

  const warnBox = $("res-warnings");
  if (report.warnings && report.warnings.length > 0) {
    warnBox.classList.remove("hidden");
    $("res-warnings-list").innerHTML = report.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("");
  } else {
    warnBox.classList.add("hidden");
  }
}

function renderFindings() {
  const report = currentReport;
  if (!report) return;
  const list = report.findings.filter((f) => currentFilter === "all" || f.severity === currentFilter);
  if (list.length === 0) {
    $("findings-list").innerHTML =
      '<p class="empty">Nenhum achado nesta severidade. O servidor passou em todas as verificações desta varredura.</p>';
    return;
  }
  $("findings-list").innerHTML = list
    .map((f) => {
      const sev = SEV[f.severity];
      return `<article class="finding sev-${f.severity}">
        <header><span class="badge sev-${f.severity}">${sev.label}</span>
        <strong>${escapeHtml(f.id)} — ${escapeHtml(f.title)}</strong></header>
        ${f.subject ? `<p class="subject">Alvo: <code>${escapeHtml(f.subject)}</code></p>` : ""}
        <p>${escapeHtml(f.detail)}</p>
        <p><strong>Recomendação:</strong> ${escapeHtml(f.recommendation)}</p>
        ${f.evidence ? `<p class="evidence">Evidência: “${escapeHtml(f.evidence)}”</p>` : ""}
        ${f.owasp ? `<p class="owasp">${escapeHtml(f.owasp)}</p>` : ""}
      </article>`;
    })
    .join("");
}

$("filters").addEventListener("click", (event) => {
  const btn = event.target.closest(".chip");
  if (!btn) return;
  document.querySelectorAll(".chip").forEach((el) => el.classList.toggle("active", el === btn));
  currentFilter = btn.dataset.filter;
  renderFindings();
});

$("scan-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const activeTab = document.querySelector(".tab.active").dataset.tab;
  if (activeTab === "stdio") {
    const command = $("input-command").value.trim();
    if (!command) {
      showError("Informe o comando do servidor (ex.: node servidor-mcp.js).");
      return;
    }
    runScan({ kind: "stdio", command });
  } else {
    const url = $("input-url").value.trim();
    if (!url) {
      showError("Informe a URL do servidor MCP.");
      return;
    }
    runScan({ kind: "http", url });
  }
});

$("btn-demo-vuln").addEventListener("click", () => runScan({ kind: "demo", demo: "vulnerable" }));
$("btn-demo-safe").addEventListener("click", () => runScan({ kind: "demo", demo: "safe" }));

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

$("btn-export-json").addEventListener("click", () => {
  if (!currentReport) return;
  download("mcp-guard-relatorio.json", JSON.stringify(currentReport, null, 2), "application/json");
});
$("btn-export-html").addEventListener("click", () => {
  if (!currentReport) return;
  const s = currentReport.summary;
  const rows = currentReport.findings
    .map(
      (f) =>
        `<tr><td>${escapeHtml(SEV[f.severity].label)}</td><td>${escapeHtml(f.id)}</td><td>${escapeHtml(f.title)}</td><td>${escapeHtml(f.recommendation)}</td></tr>`,
    )
    .join("");
  const html = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>mcp-guard — relatório</title><style>body{font-family:system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 20px;color:#1e1b2e}h1{color:#581c87}table{border-collapse:collapse;width:100%}td,th{border:1px solid #e2e8f0;padding:8px;text-align:left}</style></head><body><h1>mcp-guard — relatório de risco</h1><p>Alvo: ${escapeHtml(currentReport.targetLabel)} · Nota ${s.score}/100 (${s.grade}) · Nível ${escapeHtml(s.level)}</p><table><tr><th>Severidade</th><th>ID</th><th>Achado</th><th>Recomendação</th></tr>${rows}</table></body></html>`;
  download("mcp-guard-relatorio.html", html, "text/html");
});

// Saúde do painel ao carregar (falha silenciosa — o painel continua útil).
fetch("/api/health").catch(() => undefined);
