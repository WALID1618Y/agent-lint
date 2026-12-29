import { RULES, type LintFinding, type Severity } from "./rules.ts";
import type { ScanReport } from "./scanner.ts";

export type ReportFormat = "text" | "json" | "github" | "sarif";

function toSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") {
    return "error";
  }
  if (severity === "medium") {
    return "warning";
  }
  return "note";
}

function toGitHubLevel(severity: Severity): "error" | "warning" {
  return severity === "critical" || severity === "high" ? "error" : "warning";
}

/**
 * Renders an {@link ScanReport} in `text`, `json`, `github`, or `sarif` (v2.1.0) format.
 */
export function formatReport(report: ScanReport, format: ReportFormat): string {
  if (format === "json") {
    return JSON.stringify(
      {
        scannedFiles: report.scannedFiles.length,
        findingsCount: report.findings.length,
        findings: report.findings,
      },
      null,
      2,
    );
  }

  if (format === "github") {
    if (report.findings.length === 0) {
      return `::notice ::agent-lint scanned ${report.scannedFiles.length} agent/MCP/package file(s) with 0 findings.`;
    }
    return report.findings
      .map(
        (f) =>
          `::${toGitHubLevel(f.severity)} file=${f.file},line=${f.line}::[${f.ruleId}/${f.severity}] ${f.message}`,
      )
      .join("\n");
  }

  if (format === "sarif") {
    const sarif = {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "agent-lint",
              informationUri: "https://github.com/WALID1618Y/agent-lint",
              rules: RULES.map((rule) => ({
                id: rule.id,
                name: rule.name,
                shortDescription: { text: rule.description },
                defaultConfiguration: { level: toSarifLevel(rule.severity) },
              })),
            },
          },
          results: report.findings.map((f: LintFinding) => ({
            ruleId: f.ruleId,
            level: toSarifLevel(f.severity),
            message: { text: `${f.message} Remediation: ${f.remediation}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: { startLine: f.line },
                },
              },
            ],
          })),
        },
      ],
    };
    return JSON.stringify(sarif, null, 2);
  }

  const lines: string[] = [
    `agent-lint — scanned ${report.scannedFiles.length} file(s), found ${report.findings.length} issue(s)`,
  ];

  if (report.findings.length === 0) {
    lines.push("PASS: no suspicious prompt-injection, MCP, or install-script risks detected.");
    return lines.join("\n");
  }

  lines.push("");
  for (const f of report.findings) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`);
    lines.push(`    fix: ${f.remediation}`);
  }
  return lines.join("\n");
}
