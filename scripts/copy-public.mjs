// Copia o painel web (src/public) para dist/public no build.
// Sem dependência externa: só fs/path/url da biblioteca padrão.
import { cpSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const from = join(root, "src", "public");
const to = join(root, "dist", "public");

if (!existsSync(from)) {
  throw new Error(`Pasta do painel não encontrada: ${from}`);
}
cpSync(from, to, { recursive: true });
