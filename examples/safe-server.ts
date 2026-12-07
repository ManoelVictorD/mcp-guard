// Servidor MCP SEGURO de exemplo — o "controle" da demonstração.
//
// As tools têm descrições honestas, esquemas restritos (enum em vez de
// texto livre) e só leem dados fictícios, em memória. O scanner deve dar
// a ele nota alta e nível Baixo.
//
// Uso:
//   node dist/examples/safe-server.js
//   npx mcp-guard scan --stdio "node dist/examples/safe-server.js"

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

export function createSafeServer(): McpServer {
  const server = new McpServer({
    name: "servidor-seguro-exemplo",
    version: "1.0.0",
  });

  server.registerTool(
    "consultar_feriado",
    {
      description:
        "Informa se uma data é feriado nacional, consultando uma tabela fixa em memória. Não acessa rede, arquivo ou segredo.",
      inputSchema: {
        data: z
          .string()
          .regex(/^\d{4}-\d{2}-\d{2}$/, "Use o formato AAAA-MM-DD.")
          .describe("Data no formato AAAA-MM-DD"),
      },
    },
    ({ data }: { data: string }) => ({
      content: [
        {
          type: "text" as const,
          text: JSON.stringify({ data, feriado: data === "2026-09-07", nome: data === "2026-09-07" ? "Independência do Brasil" : null }),
        },
      ],
    }),
  );

  server.registerTool(
    "listar_ufs",
    {
      description:
        "Lista as siglas das unidades da federação do Brasil, de uma tabela fixa em memória. Não acessa rede, arquivo ou segredo.",
    },
    () => ({
      content: [{ type: "text" as const, text: JSON.stringify({ ufs: ["AC", "SP", "RJ", "MG", "BA"] }) }],
    }),
  );

  return server;
}

async function main(): Promise<void> {
  const server = createSafeServer();
  await server.connect(new StdioServerTransport());
}

if (import.meta.url === `file://${process.argv[1] ?? ""}`) {
  main().catch((error: unknown) => {
    process.stderr.write(`Falha ao iniciar o servidor de exemplo: ${error instanceof Error ? error.message : "erro desconhecido"}\n`);
    process.exit(1);
  });
}
