import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, relative } from "node:path";
import { lintFileContent, type LintFinding, type TargetKind } from "./rules.ts";

export interface ScannedFile {
  readonly path: string;
  readonly kind: TargetKind;
}

export interface ScanReport {
  readonly rootDir: string;
  readonly scannedFiles: ReadonlyArray<ScannedFile>;
  readonly findings: ReadonlyArray<LintFinding>;
}

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "target",
  ".tmp-test",
  ".next",
  "coverage",
]);

const EXACT_INSTRUCTION_FILES = new Set([
  "agents.md",
  "claude.md",
  "gemini.md",
  "skill.md",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "copilot-instructions.md",
]);

const EXACT_MCP_FILES = new Set([
  "mcp.json",
  ".mcp.json",
  "claude_desktop_config.json",
  "mcp_config.json",
]);

/**
 * Classifies whether a repository-relative path is an agent instruction, MCP config, or package manifest.
 */
export function classifyTargetFile(relPath: string): TargetKind | undefined {
  const unix = relPath.replace(/\\/g, "/");
  const lower = unix.toLowerCase();
  const base = basename(lower);

  if (base === "package.json") {
    return "package";
  }
  if (
    EXACT_MCP_FILES.has(base) ||
    /\/(?:mcp|\.mcp)[^/]*\.json$/.test(lower) ||
    lower === ".cursor/mcp.json" ||
    lower === ".vscode/mcp.json"
  ) {
    return "mcp";
  }
  if (
    EXACT_INSTRUCTION_FILES.has(base) ||
    base.endsWith(".instructions.md") ||
    base.endsWith(".mdc") ||
    lower.startsWith(".cursor/rules/") ||
    lower.startsWith(".gemini/") && (base.endsWith(".md") || base === "settings.json")
  ) {
    return "instruction";
  }
  return undefined;
}

function collectFiles(rootDir: string, currentDir: string, out: ScannedFile[]): void {
  const entries = readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) {
        continue;
      }
      collectFiles(rootDir, join(currentDir, entry.name), out);
      continue;
    }
    if (!entry.isFile()) {
      continue;
    }
    const fullPath = join(currentDir, entry.name);
    const rel = relative(rootDir, fullPath).replace(/\\/g, "/");
    const kind = classifyTargetFile(rel);
    if (kind !== undefined) {
      out.push({ path: rel, kind });
    }
  }
}

/**
 * Scans a repository directory (or single target file) for agent/MCP/package security risks.
 */
export function scanDirectory(targetPath: string): ScanReport {
  const stats = statSync(targetPath);
  const targets: ScannedFile[] = [];

  if (stats.isFile()) {
    const base = basename(targetPath);
    const kind = classifyTargetFile(base) ?? (base.endsWith(".json") ? "mcp" : "instruction");
    targets.push({ path: base, kind });
    const content = readFileSync(targetPath, "utf8");
    return {
      rootDir: targetPath,
      scannedFiles: targets,
      findings: lintFileContent(base, kind, content),
    };
  }

  collectFiles(targetPath, targetPath, targets);
  targets.sort((a, b) => a.path.localeCompare(b.path));

  const findings: LintFinding[] = [];
  for (const target of targets) {
    const content = readFileSync(join(targetPath, target.path), "utf8");
    findings.push(...lintFileContent(target.path, target.kind, content));
  }

  return {
    rootDir: targetPath,
    scannedFiles: targets,
    findings,
  };
}
