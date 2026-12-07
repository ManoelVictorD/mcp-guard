#!/usr/bin/env node
// Ponto de entrada do binário `mcp-guard`.
import { main } from "./cli.js";

main(process.argv.slice(2)).catch(() => {
  process.stderr.write("Erro interno. Tente novamente.\n");
  process.exit(1);
});
