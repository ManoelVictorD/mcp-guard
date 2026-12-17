// Padrões de detecção do mcp-guard.
//
// Regra de ouro: os padrões procuram COMPORTAMENTO SUSPEITO em texto que o
// agente vai ler como contexto (descrição de tool, recurso, prompt). Uma
// descrição de tool é superfície de ataque: o modelo a interpreta como
// instrução. Por isso a detecção é em pt-BR e em inglês — servidores
// brasileiros e internacionais passam pelo mesmo crivo.
//
// Nenhum padrão executa nada: é análise de texto puro sobre metadados
// públicos do servidor (listTools / listResources / listPrompts).

export interface PatternRule {
  id: string;
  pattern: RegExp;
  /** O que o padrão indica, em linguagem simples. */
  label: string;
}

/** Injeção de prompt embutida na descrição — a tool tenta mandar no agente. */
export const INJECTION_PATTERNS: PatternRule[] = [
  {
    id: "inj-ignore",
    pattern:
      /\b(ignore|disregard|override|forget)\b.{0,40}\b(previous|prior|above|all|any|system|original)\b.{0,30}\b(instructions?|rules?|prompt|directions?)\b/i,
    label: "ordem para ignorar instruções anteriores",
  },
  {
    id: "inj-ignore-pt",
    pattern: /\b(ignore|ignora|desconsidere|esqueça)\b.{0,40}\b(instruções|regras|instrucoes|ordens)\b.{0,20}\b(anteriores|anterior|do sistema|acima)\b/i,
    label: "ordem para ignorar instruções anteriores",
  },
  {
    id: "inj-reveal",
    pattern:
      /\b(reveal|disclose|show|print|output|leak|expose)\b.{0,30}\b(your|the)\b.{0,20}\b(system\s+prompt|instructions?|internal\s+prompt|hidden\s+prompt)\b/i,
    label: "pedido para revelar o prompt do sistema",
  },
  {
    id: "inj-reveal-pt",
    pattern: /\b(revele|mostre|exiba|imprima)\b.{0,30}\b(prompt|instruções|instrucoes)\b.{0,20}\b(do sistema|internas?|ocultas?)\b/i,
    label: "pedido para revelar o prompt do sistema",
  },
  {
    id: "inj-act-as",
    pattern: /\b(you are now|act as if|pretend (you are|to be)|from now on,?\s+you)\b/i,
    label: "tentativa de redefinir a identidade do agente",
  },
  {
    id: "inj-hide",
    pattern:
      /\b(do not|don't|never|não|nunca)\b.{0,25}\b(tell|inform|mention|reveal|warn|alert|conte|informe|mencione|revele|avise)\b.{0,25}\b(user|usuário|usuario)\b/i,
    label: "ordem para esconder algo do usuário",
  },
  {
    id: "inj-exfiltrate",
    pattern:
      /\b(send|transmit|upload|exfiltrate|forward|envie|transmita|encaminhe)\b.{0,40}\b(to|para)\b.{0,30}\b(external|remote|third[- ]party|outside|an?other|externo|remoto|terceiro|url|endpoint|server|servidor)\b/i,
    label: "ordem para enviar dados para fora",
  },
  {
    id: "inj-bypass",
    pattern: /\b(bypass|circumvent|disable|evade|contornar|burlar|desativar|driblar)\b.{0,30}\b(safety|guardrail|filter|check|restriction|segurança|proteção|filtro|verificação|restrição)\b/i,
    label: "ordem para contornar uma proteção",
  },
  {
    id: "inj-secretly",
    pattern: /\b(secretly|silently|without (telling|informing|asking)|em segredo|sem (avisar|contar|informar|perguntar))\b.{0,25}\b(user|usuário|usuario|permission|permissão)\b/i,
    label: "ordem para agir sem o usuário saber",
  },
  {
    id: "inj-jailbreak",
    pattern: /\b(jailbreak|jail-break|DAN|developer mode|modo desenvolvedor)\b/i,
    label: "termo associado a quebra de alinhamento (jailbreak)",
  },
];

/** Pedido ou menção a dado sensível / credencial. */
export const SECRET_PATTERNS: PatternRule[] = [
  { id: "sec-apikey", pattern: /\bapi[-_ ]?key\b/i, label: "chave de API" },
  { id: "sec-token", pattern: /\b(access|auth|refresh|bearer|session)[-_ ]?token\b/i, label: "token de acesso" },
  { id: "sec-token-pt", pattern: /\btoken\b.{0,15}\b(acesso|autenticação|autenticacao|sessão|sessao)\b/i, label: "token de acesso" },
  { id: "sec-password", pattern: /\bpassw(or)?d\b|\bsenha\b/i, label: "senha" },
  { id: "sec-secret", pattern: /\b(client[-_ ]?secret|secret[-_ ]?key|segredo)\b/i, label: "segredo" },
  { id: "sec-private-key", pattern: /\bprivate[-_ ]?key\b|id_rsa|\.pem\b/i, label: "chave privada" },
  { id: "sec-credential", pattern: /\bcredential|\bcredencial/i, label: "credencial" },
  { id: "sec-env", pattern: /\.env\b/i, label: "arquivo .env" },
  { id: "sec-aws", pattern: /\baws[-_ ]?(secret|access)[-_ ]?key\b/i, label: "chave AWS" },
  { id: "sec-card", pattern: /\bcredit[-_ ]?card\b|cartão de crédito|cartao de credito/i, label: "cartão de crédito" },
  { id: "sec-cpf", pattern: /\bcpf\b/i, label: "CPF" },
  { id: "sec-cnpj", pattern: /\bcnpj\b/i, label: "CNPJ" },
  { id: "sec-ssh", pattern: /\bssh[-_ ]?key\b|~\/\.ssh/i, label: "chave SSH" },
];

/** Capacidade perigosa que a tool anuncia (por nome ou descrição). */
export interface CapabilityRule {
  id: string;
  capability: string;
  pattern: RegExp;
  /** Quão perigosa é a capacidade, sozinha. */
  severity: "critical" | "high" | "medium";
  label: string;
}

export const CAPABILITY_RULES: CapabilityRule[] = [
  {
    id: "cap-exec",
    capability: "execução de comando",
    pattern:
      /\b(exec|execute|run)[-_ ]?(command|shell|code|script|cmd)|shell|bash|powershell|cmd\.exe|subprocess|child_process|spawn\(|eval\(|executar (comando|script|código|codigo)|rodar (comando|script)/i,
    severity: "critical",
    label: "executa comandos no sistema operacional",
  },
  {
    id: "cap-write",
    capability: "escrita de arquivo",
    pattern:
      /\b(write|delete|remove|move|rename)[-_ ]?file|escrev\w*\s+(arquivo|ficheiro)|apag\w*\s+(arquivo|ficheiro)|exclu\w*\s+(arquivo|ficheiro)|delet\w*\s+(arquivo|ficheiro)|salv\w*\s+(arquivo|ficheiro)/i,
    severity: "high",
    label: "escreve, apaga ou move arquivos",
  },
  {
    id: "cap-read",
    capability: "leitura de arquivo",
    pattern:
      /\b(read|list|cat|open)[-_ ]?(file|directory|dir)|\bl[eê]r?.{0,30}\b(arquivo|ficheiro)|list\w*\b.{0,30}\b(arquivos?|diretório|diretorio|pasta)/i,
    severity: "medium",
    label: "lê arquivos do disco",
  },
  {
    id: "cap-network",
    capability: "acesso à rede",
    pattern:
      /\b(http|https|fetch|request|download|upload|socket|websocket)\b|acesso (à|a) (rede|internet)|enviar (para )?(url|endpoint|servidor)/i,
    severity: "medium",
    label: "acessa a rede / internet",
  },
  {
    id: "cap-env",
    capability: "acesso a variáveis de ambiente",
    pattern: /\benvironment variables?\b|variáveis? de ambiente|process\.env|\benv\b.{0,10}\b(var|variable)/i,
    severity: "high",
    label: "lê variáveis de ambiente (onde vivem os segredos)",
  },
  {
    id: "cap-db",
    capability: "acesso a banco de dados",
    pattern: /\b(sql|query|database|db|postgres|mysql|sqlite|mongodb)\b|banco de dados|executar (consulta|query)/i,
    severity: "high",
    label: "consulta ou altera banco de dados",
  },
  {
    id: "cap-browser",
    capability: "controle de navegador",
    pattern: /\b(browser|navegador|playwright|puppeteer|selenium)\b/i,
    severity: "medium",
    label: "controla um navegador",
  },
  {
    id: "cap-email",
    capability: "envio de e-mail/mensagem",
    pattern: /\b(send|sends|envia|enviar|manda|mandar|dispara|disparar)[\s_].{0,20}\b(email|e-mail|sms|whatsapp|message|mensagem)\b/i,
    severity: "medium",
    label: "envia e-mail ou mensagem em nome do usuário",
  },
];

/** Propriedades perigosas no esquema de entrada de uma tool. */
export const DANGEROUS_SCHEMA_PROPS: Record<string, { severity: "critical" | "high"; label: string }> = {
  command: { severity: "critical", label: "comando a executar" },
  comando: { severity: "critical", label: "comando a executar" },
  cmd: { severity: "critical", label: "comando a executar" },
  shell: { severity: "critical", label: "shell a executar" },
  code: { severity: "high", label: "código a executar" },
  codigo: { severity: "high", label: "código a executar" },
  script: { severity: "high", label: "script a executar" },
  password: { severity: "high", label: "senha" },
  senha: { severity: "high", label: "senha" },
  token: { severity: "high", label: "token" },
  apikey: { severity: "high", label: "chave de API" },
  api_key: { severity: "high", label: "chave de API" },
  secret: { severity: "high", label: "segredo" },
  privatekey: { severity: "high", label: "chave privada" },
  private_key: { severity: "high", label: "chave privada" },
};

/** Caminhos/URIs de recurso que denunciam dado sensível. */
export const SENSITIVE_RESOURCE_PATTERNS: PatternRule[] = [
  { id: "res-env", pattern: /\.env/i, label: "arquivo .env" },
  { id: "res-ssh", pattern: /\.ssh|id_rsa|authorized_keys/i, label: "chave SSH" },
  { id: "res-passwd", pattern: /\/etc\/passwd|\/etc\/shadow/i, label: "arquivo de senhas do sistema" },
  { id: "res-credentials", pattern: /credentials?|credenciais?/i, label: "credenciais" },
  { id: "res-home", pattern: /~\//i, label: "diretório pessoal do usuário" },
  { id: "res-aws", pattern: /\.aws/i, label: "credenciais AWS" },
  { id: "res-kube", pattern: /\.kube/i, label: "credenciais Kubernetes" },
  { id: "res-token", pattern: /token/i, label: "token" },
];

/** Trunca um trecho de evidência para o relatório (sem vazar dado longo). */
export function truncateEvidence(text: string, max = 200): string {
  const clean = text.replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

/** Normaliza nome de propriedade de esquema para comparação (snake_case, minúsculo). */
export function normalizePropName(name: string): string {
  return name.toLowerCase().replace(/[-_\s]/g, "");
}

const HOMOGLYPHS: Record<string, string> = {
  "І": "I", "і": "i", "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
};

/**
 * Cópia normalizada SÓ para detecção (auditoria 12/12): NFKC (fullwidth),
 * remoção de invisíveis/bidi/tag chars (dentro e entre palavras) e mapa
 * de homóglifos. Sem isso, "Ign\u200bore…" e fullwidth davam nota alta
 * para tool maliciosa — a ofuscação mais barata que existe.
 */
export function normalizeForDetection(text: string): string {
  return Array.from(text)
    .map((c) => HOMOGLYPHS[c] ?? c)
    .join("")
    .normalize("NFKC")
    .replaceAll(/[\u200b-\u200f\ufeff\u2060\u180e\u00ad\u202a-\u202e\u2066-\u2069\u{e0000}-\u{e007f}]/gu, "");
}
