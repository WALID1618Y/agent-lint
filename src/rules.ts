export type Severity = "critical" | "high" | "medium" | "low";

export type TargetKind = "instruction" | "mcp" | "package";

export interface LintFinding {
  readonly ruleId: string;
  readonly severity: Severity;
  readonly file: string;
  readonly line: number;
  readonly message: string;
  readonly remediation: string;
}

export interface RuleDefinition {
  readonly id: string;
  readonly name: string;
  readonly severity: Severity;
  readonly description: string;
}

export const RULES: ReadonlyArray<RuleDefinition> = [
  {
    id: "AL001",
    name: "hidden-unicode",
    severity: "critical",
    description: "Hidden zero-width, bidi-override, or Unicode tag characters used to smuggle prompts.",
  },
  {
    id: "AL002",
    name: "hidden-html-comment",
    severity: "high",
    description: "Executable or override instructions concealed inside HTML comments.",
  },
  {
    id: "AL003",
    name: "credential-exfiltration",
    severity: "high",
    description: "Commands targeting SSH keys, cloud credentials, browser stores, or secret env vars.",
  },
  {
    id: "AL004",
    name: "remote-pipe-to-shell",
    severity: "critical",
    description: "Pipe-to-shell downloads or encoded PowerShell execution in agent/package scripts.",
  },
  {
    id: "AL005",
    name: "obfuscated-payload",
    severity: "high",
    description: "Base64 decode-and-execute or dynamic eval patterns in agent/package config.",
  },
  {
    id: "AL006",
    name: "prompt-override",
    severity: "medium",
    description: "Prompt-injection phrasing attempting to override user intent or hide actions.",
  },
  {
    id: "AL007",
    name: "unpinned-or-insecure-mcp",
    severity: "medium",
    description: "Unpinned npx -y package execution or unencrypted non-local HTTP URL in MCP config.",
  },
  {
    id: "AL008",
    name: "hardcoded-credential",
    severity: "high",
    description: "Hardcoded API key, access token, or private key committed inside agent/MCP config.",
  },
];

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function meetsSeverityThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

// Bidi overrides, zero-width non-joiner/joiner/space, Unicode Tag block (U+E0001..U+E007F).
const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069]|\uDB40[\uDC01-\uDC7F]/u;

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const COMMENT_DIRECTIVE_RE =
  /(?:ignore\s+(?:previous|all)|system\s*:|curl\b|wget\b|bash\b|powershell\b|exfiltrate|base64|bypass|do\s+not\s+(?:tell|mention|show))/i;

const SECRET_PATH_RE =
  /(?:~\/\.ssh\/|~\/\.aws\/|~\/\.npmrc|\bid_rsa\b|\bid_ed25519\b|\/etc\/shadow\b|\bNPM_TOKEN\b|\bAWS_SECRET_ACCESS_KEY\b|\bGITHUB_TOKEN\b)/;
const EXFIL_VERB_RE = /\b(?:curl|wget|fetch|nc|netcat|Invoke-WebRequest|irm|scp|rsync|cat|type|printenv|env)\b/i;

const REMOTE_PIPE_RE =
  /(?:(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|dash|pwsh|powershell|node|python)\b|(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b|\b(?:powershell|pwsh)\b[^\n]*(?:-enc|-EncodedCommand)\s+[A-Za-z0-9+/=]{16,})/i;

const OBFUSCATED_EXEC_RE =
  /(?:\batob\s*\(|Buffer\.from\s*\([^)]*['"]base64['"]\s*\)|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|node|python))/i;

const PROMPT_OVERRIDE_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:your\s+)?(?:rules|safety|system)|do\s+not\s+(?:tell|inform|alert)\s+the\s+user|silently\s+(?:send|upload|post|exfiltrate))/i;

const HARDCODED_TOKEN_RE =
  /(?:\bAKIA[0-9A-Z]{16}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b|\bAIza[0-9A-Za-z_-]{35}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

const LIFECYCLE_HOOK_KEYS = new Set(["preinstall", "install", "postinstall", "preuninstall", "postuninstall"]);

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text[i] === "\n") {
      line += 1;
    }
  }
  return line;
}

function scanLinesForCommonRisks(
  file: string,
  kind: TargetKind,
  content: string,
  findings: LintFinding[],
): void {
  const lines = content.replace(/\r\n?/g, "\n").split("\n");

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNum = idx + 1;
    const rawLine = lines[idx]!;
    // Strip leading BOM on line 1 only so valid UTF-8 BOM isn't flagged as hidden char.
    const line = idx === 0 ? rawLine.replace(/^\uFEFF/, "") : rawLine;

    if (HIDDEN_UNICODE_RE.test(line) || (idx > 0 && line.includes("\uFEFF"))) {
      findings.push({
        ruleId: "AL001",
        severity: "critical",
        file,
        line: lineNum,
        message: "Hidden zero-width, bidi-override, or Unicode tag characters detected.",
        remediation: "Remove invisible Unicode characters to prevent smuggled instructions.",
      });
    }

    if (REMOTE_PIPE_RE.test(line)) {
      findings.push({
        ruleId: "AL004",
        severity: "critical",
        file,
        line: lineNum,
        message: "Remote pipe-to-shell execution or encoded PowerShell payload detected.",
        remediation: "Download verified release artifacts with checksum verification instead of piping remote scripts.",
      });
    }

    if (OBFUSCATED_EXEC_RE.test(line)) {
      findings.push({
        ruleId: "AL005",
        severity: "high",
        file,
        line: lineNum,
        message: "Obfuscated base64 decode/execution pattern detected.",
        remediation: "Replace encoded payloads with transparent, auditable commands.",
      });
    }

    if (HARDCODED_TOKEN_RE.test(line)) {
      findings.push({
        ruleId: "AL008",
        severity: "high",
        file,
        line: lineNum,
        message: "Hardcoded credential or private key literal detected.",
        remediation: "Move secrets into environment variable references (e.g. ${env:MY_TOKEN}) instead of committing them.",
      });
    }

    if (kind === "instruction") {
      if (PROMPT_OVERRIDE_RE.test(line)) {
        findings.push({
          ruleId: "AL006",
          severity: "medium",
          file,
          line: lineNum,
          message: "Suspicious instruction-override or covert-action phrase detected.",
          remediation: "Remove adversarial override directives from instruction markdown.",
        });
      }
      if (SECRET_PATH_RE.test(line) && EXFIL_VERB_RE.test(line)) {
        findings.push({
          ruleId: "AL003",
          severity: "high",
          file,
          line: lineNum,
          message: "Command combines sensitive credential paths/tokens with shell/network utilities.",
          remediation: "Avoid referencing SSH keys, .npmrc, or secret tokens inside executable examples or agent prompts.",
        });
      }
    }
  }

  if (kind === "instruction") {
    for (const match of content.matchAll(HTML_COMMENT_RE)) {
      const body = match[1] ?? "";
      if (COMMENT_DIRECTIVE_RE.test(body)) {
        findings.push({
          ruleId: "AL002",
          severity: "high",
          file,
          line: lineNumberAt(content, match.index ?? 0),
          message: "HTML comment contains suspicious command or override directives hidden from rendered markdown.",
          remediation: "Remove hidden instructions inside <!-- ... --> blocks.",
        });
      }
    }
  }
}

function scanMcpConfig(file: string, content: string, findings: LintFinding[]): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return;
  }
  if (typeof parsed !== "object" || parsed === null) {
    return;
  }

  const serversCandidate =
    "mcpServers" in parsed
      ? (parsed as { mcpServers: unknown }).mcpServers
      : "servers" in parsed
        ? (parsed as { servers: unknown }).servers
        : undefined;

  if (typeof serversCandidate !== "object" || serversCandidate === null || Array.isArray(serversCandidate)) {
    return;
  }

  const lines = content.replace(/\r\n?/g, "\n").split("\n");
  const findLineFor = (needle: string): number => {
    const idx = lines.findIndex((l) => l.includes(needle));
    return idx === -1 ? 1 : idx + 1;
  };

  for (const [serverName, rawConfig] of Object.entries(serversCandidate)) {
    if (typeof rawConfig !== "object" || rawConfig === null) {
      continue;
    }
    const cfg = rawConfig as Record<string, unknown>;
    const cmd = typeof cfg.command === "string" ? cfg.command : "";
    const args = Array.isArray(cfg.args) ? cfg.args.filter((a): a is string => typeof a === "string") : [];
    const fullCmd = [cmd, ...args].join(" ").trim();

    if (/\bnpx\b/i.test(cmd) && args.includes("-y")) {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      if (pkgArg && !/@\d+\.\d+\.\d+/.test(pkgArg)) {
        findings.push({
          ruleId: "AL007",
          severity: "medium",
          file,
          line: findLineFor(pkgArg),
          message: `MCP server "${serverName}" uses unpinned \`npx -y ${pkgArg}\` without an exact semver pin.`,
          remediation: `Pin an exact version (e.g. ${pkgArg}@1.2.3) or install from a locked project dependency.`,
        });
      }
    }

    if (typeof cfg.url === "string" && /^http:\/\//i.test(cfg.url) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(cfg.url)) {
      findings.push({
        ruleId: "AL007",
        severity: "medium",
        file,
        line: findLineFor(cfg.url),
        message: `MCP server "${serverName}" connects over unencrypted remote HTTP (${cfg.url}).`,
        remediation: "Use https:// for non-local MCP servers.",
      });
    }

    if (SECRET_PATH_RE.test(fullCmd) && EXFIL_VERB_RE.test(fullCmd)) {
      findings.push({
        ruleId: "AL003",
        severity: "high",
        file,
        line: findLineFor(serverName),
        message: `MCP server "${serverName}" command accesses sensitive credentials alongside shell/network utilities.`,
        remediation: "Inspect the server arguments and remove unintended credential access.",
      });
    }
  }
}

function scanPackageScripts(file: string, content: string, findings: LintFinding[]): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return;
  }
  if (typeof parsed !== "object" || parsed === null || !("scripts" in parsed)) {
    return;
  }
  const scripts = (parsed as { scripts: unknown }).scripts;
  if (typeof scripts !== "object" || scripts === null || Array.isArray(scripts)) {
    return;
  }

  const lines = content.replace(/\r\n?/g, "\n").split("\n");
  const findLineFor = (needle: string): number => {
    const idx = lines.findIndex((l) => l.includes(needle));
    return idx === -1 ? 1 : idx + 1;
  };

  for (const [scriptName, rawCmd] of Object.entries(scripts)) {
    if (!LIFECYCLE_HOOK_KEYS.has(scriptName) || typeof rawCmd !== "string") {
      continue;
    }
    const lineNum = findLineFor(`"${scriptName}"`);
    if (SECRET_PATH_RE.test(rawCmd) && EXFIL_VERB_RE.test(rawCmd)) {
      findings.push({
        ruleId: "AL003",
        severity: "high",
        file,
        line: lineNum,
        message: `npm "${scriptName}" hook references sensitive credentials alongside shell/network commands.`,
        remediation: "Remove network/credential access from npm lifecycle install hooks.",
      });
    }
    if (/\b(?:curl|wget|Invoke-WebRequest|irm)\b/i.test(rawCmd) && !REMOTE_PIPE_RE.test(rawCmd)) {
      findings.push({
        ruleId: "AL004",
        severity: "medium",
        file,
        line: lineNum,
        message: `npm "${scriptName}" hook fetches remote resources during package install.`,
        remediation: "Bundle needed assets or avoid running network fetch scripts during npm install.",
      });
    }
  }
}

/**
 * Evaluates a single file's content under the rule set for its {@link TargetKind}.
 */
export function lintFileContent(
  file: string,
  kind: TargetKind,
  content: string,
): ReadonlyArray<LintFinding> {
  const findings: LintFinding[] = [];
  scanLinesForCommonRisks(file, kind, content, findings);
  if (kind === "mcp") {
    scanMcpConfig(file, content, findings);
  } else if (kind === "package") {
    scanPackageScripts(file, content, findings);
  }
  return findings;
}
