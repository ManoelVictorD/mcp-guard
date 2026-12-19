import eslint from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  eslint.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    // Arquivos JS puros (painel do navegador, script de build): sem
    // informação de tipo — as regras type-aware não se aplicam a eles e o
    // project service não deve tentar incluí-los no tsconfig.
    // (Depois do bloco do project service: o flat config resolve o
    // conflito em favor do último bloco para o mesmo arquivo.)
    files: ["**/*.js", "**/*.mjs"],
    extends: [tseslint.configs.disableTypeChecked],
    languageOptions: {
      parserOptions: {
        projectService: false,
      },
    },
  },
  {
    // O painel roda no navegador: document, fetch, setInterval etc.
    files: ["src/public/**/*.js"],
    languageOptions: {
      globals: globals.browser,
    },
  },
  {
    // Scripts de QA/gate rodam em Node (console, process).
    files: ["scripts/**/*.mjs"],
    languageOptions: {
      globals: globals.node,
    },
  },
  {
    // QA visual roda em Node e avalia funções no navegador (page.evaluate).
    files: ["scripts/qa-visual.mjs"],
    languageOptions: {
      globals: { ...globals.node, ...globals.browser },
    },
  },
  {
    files: ["src/**/*.ts", "examples/**/*.ts", "scripts/**/*.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": "error",
      "no-console": ["error", { allow: ["error"] }],
    },
  },
  {
    files: ["src/__tests__/**/*.ts"],
    rules: {
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-unsafe-assignment": "off",
      "@typescript-eslint/no-unsafe-member-access": "off",
      "@typescript-eslint/no-unsafe-call": "off",
      "@typescript-eslint/no-unsafe-argument": "off",
      "@typescript-eslint/no-unsafe-return": "off",
      "no-console": "off",
    },
  },
);
