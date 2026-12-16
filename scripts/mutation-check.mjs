/* global process, console */
// mutation-check.mjs — mutação dirigida (elevação onda 3, 16/12/2026).
// Lê mutation.config.json: mutantes reais em código de produção (troca de
// operador/constante/comparação). Cada mutante é aplicado, o comando de
// teste alvo roda e TEM que falhar (mutante morto); o arquivo é restaurado
// e o hash conferido. Mutante sobrevivente reprova o check.
// Uso: node scripts/mutation-check.mjs [--config mutation.config.json]
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const configPath = args.includes("--config") ? args[args.indexOf("--config") + 1] : "mutation.config.json";
const config = JSON.parse(readFileSync(configPath, "utf8"));
const sha = (buf) => createHash("sha256").update(buf).digest("hex");
let sobreviventes = 0;
for (const mutante of config.mutantes) {
  const original = readFileSync(mutante.arquivo);
  const texto = original.toString("utf8");
  const ocorrencias = texto.split(mutante.de).length - 1;
  if (ocorrencias !== 1) {
    console.error(`ERRO: mutante "${mutante.nome}": padrão ocorre ${ocorrencias}x em ${mutante.arquivo} (esperado 1).`);
    process.exit(2);
  }
  try {
    writeFileSync(mutante.arquivo, texto.replace(mutante.de, mutante.para));
    const r = spawnSync(mutante.comando[0], mutante.comando.slice(1), {
      encoding: "utf8", timeout: 300000, shell: false,
    });
    if (r.status === 0) {
      console.log(`SOBREVIVEU: ${mutante.nome} (${mutante.arquivo}) — teste alvo passou com o mutante.`);
      sobreviventes += 1;
    } else {
      console.log(`morto: ${mutante.nome} (${mutante.arquivo})`);
    }
  } finally {
    writeFileSync(mutante.arquivo, original);
    if (sha(readFileSync(mutante.arquivo)) !== sha(original)) {
      console.error(`ERRO: restauração de ${mutante.arquivo} divergiu do original.`);
      process.exit(2);
    }
  }
}
const score = ((config.mutantes.length - sobreviventes) / config.mutantes.length) * 100;
const scoreBreak = config.score_break ?? 100;
console.log(`score de mutação: ${score.toFixed(1)}% (break ${scoreBreak}%)`);
if (score < scoreBreak) {
  console.error(`MUTAÇÃO NÃO PASSA: score ${score.toFixed(1)}% abaixo do break ${scoreBreak}% (${sobreviventes} sobrevivente(s)).`);
  process.exit(1);
}
console.log(`OK: ${config.mutantes.length}/${config.mutantes.length} mutantes mortos, arquivos restaurados e conferidos por hash.`);
