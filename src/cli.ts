#!/usr/bin/env node
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { formatReport, type ReportFormat } from "./report.ts";
import { meetsSeverityThreshold, type Severity } from "./rules.ts";
import { scanDirectory } from "./scanner.ts";

const HELP_TEXT = `agent-lint — Security & prompt-injection scanner for AI configs, SKILL.md, MCP & npm scripts

Usage:
  agent-lint [scan] [path] [options]

Options:
  --format <fmt>       Output format: text | json | github | sarif (default: text)
  --fail-on <sev>      Minimum severity causing exit 1: low | medium | high | critical (default: high)
  -h, --help           Show this help message
`;

export interface AgentLintOptions {
  readonly help: boolean;
  readonly target: string;
  readonly format: ReportFormat;
  readonly failOn: Severity;
}

export function parseCliArgs(argv: ReadonlyArray<string>): AgentLintOptions {
  let format: ReportFormat = "text";
  let failOn: Severity = "high";
  let target = ".";
  let sawTarget = false;

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    if (token === "-h" || token === "--help") {
      return { help: true, target, format, failOn };
    }
    if (token === "scan" && !sawTarget && i === 0) {
      continue;
    }
    if (token.startsWith("--")) {
      const rawName = token.slice(2);
      const eqIdx = rawName.indexOf("=");
      const name = eqIdx === -1 ? rawName : rawName.slice(0, eqIdx);
      const nextVal = eqIdx === -1 ? argv[++i] : rawName.slice(eqIdx + 1);
      if (nextVal === undefined) {
        throw new Error(`Flag --${name} requires a value.`);
      }
      if (name === "format") {
        if (nextVal !== "text" && nextVal !== "json" && nextVal !== "github" && nextVal !== "sarif") {
          throw new Error(`Unsupported --format "${nextVal}". Use text, json, github, or sarif.`);
        }
        format = nextVal;
      } else if (name === "fail-on") {
        if (nextVal !== "low" && nextVal !== "medium" && nextVal !== "high" && nextVal !== "critical") {
          throw new Error(`Unsupported --fail-on "${nextVal}". Use low, medium, high, or critical.`);
        }
        failOn = nextVal;
      } else {
        throw new Error(`Unknown option "--${name}".`);
      }
      continue;
    }
    target = token;
    sawTarget = true;
  }

  return { help: false, target, format, failOn };
}

/**
 * Runs the `agent-lint` CLI and returns `0` (clean), `1` (findings >= failOn), or `2` (usage/IO error).
 */
export function runCli(
  argv: ReadonlyArray<string>,
  io: {
    readonly cwd: string;
    readonly stdout: (chunk: string) => void;
    readonly stderr: (chunk: string) => void;
  } = {
    cwd: process.cwd(),
    stdout: (chunk) => process.stdout.write(chunk),
    stderr: (chunk) => process.stderr.write(chunk),
  },
): number {
  let opts: AgentLintOptions;
  try {
    opts = parseCliArgs(argv);
  } catch (error) {
    io.stderr(`Error: ${error instanceof Error ? error.message : String(error)}\n\n${HELP_TEXT}`);
    return 2;
  }

  if (opts.help) {
    io.stdout(HELP_TEXT);
    return 0;
  }

  const absTarget = resolve(io.cwd, opts.target);
  if (!existsSync(absTarget)) {
    io.stderr(`Error: target path not found: ${opts.target}\n`);
    return 2;
  }

  const report = scanDirectory(absTarget);
  io.stdout(`${formatReport(report, opts.format)}\n`);
  const shouldFail = report.findings.some((f) => meetsSeverityThreshold(f.severity, opts.failOn));
  return shouldFail ? 1 : 0;
}

const isEntrypoint =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isEntrypoint) {
  process.exitCode = runCli(process.argv.slice(2));
}
