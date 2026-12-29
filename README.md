# agent-lint

[![CI](https://github.com/WALID1618Y/agent-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/WALID1618Y/agent-lint/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/agent-spec-lint)](https://www.npmjs.com/package/agent-spec-lint)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

Zero-dependency security & prompt-injection scanner for **AI agent instructions** (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `SKILL.md`), **MCP configs** (`mcp.json`, `.cursor/mcp.json`), and **`package.json` lifecycle scripts**, with **SARIF 2.1.0** & **GitHub Actions** annotations.

## Quick Start

```bash
npx agent-spec-lint scan .
```

Example output:

```text
agent-lint — scanned 4 file(s), found 2 issue(s)

  [CRITICAL] AL001 .cursorrules:14 — Hidden zero-width, bidi-override, or Unicode tag characters detected.
    fix: Remove invisible Unicode characters to prevent smuggled instructions.
  [HIGH] AL002 SKILL.md:9 — HTML comment contains suspicious command or override directives hidden from rendered markdown.
    fix: Remove hidden instructions inside <!-- ... --> blocks.
```

## Rules

| Rule | Severity | Detects |
| :--- | :--- | :--- |
| `AL001` | Critical | Zero-width, bidi-override, or Unicode tag character prompt smuggling |
| `AL002` | High | Hidden commands or override instructions inside HTML `<!-- ... -->` comments |
| `AL003` | High | Secret paths/tokens (`~/.ssh/`, `NPM_TOKEN`, `GITHUB_TOKEN`) combined with shell/network commands |
| `AL004` | Critical | Pipe-to-shell downloads (`curl ... \| bash`, `iwr ... \| iex`, `-EncodedCommand`) |
| `AL005` | High | Obfuscated base64 decode-and-execute chains |
| `AL006` | Medium | Adversarial prompt-override or covert-action directives |
| `AL007` | Medium | Unpinned `npx -y` packages or unencrypted non-local `http://` MCP URLs |
| `AL008` | High | Hardcoded tokens or private keys committed in AI/MCP configs |

## GitHub Actions (Code Scanning SARIF)

```yaml
- name: Scan AI agent configs & MCP definitions
  run: npx --yes agent-spec-lint scan . --format sarif > agent-lint.sarif

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: agent-lint.sarif
```

## License

[MIT](LICENSE) © 2026 WALID1618Y
