# AgentRules & MCP Guard

Real-time security linter, quick-fixes, and CLI scanner for AI coding agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.github/copilot-instructions.md`) and MCP configurations (`mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `mcp_config.json`).

**100% local execution. Zero telemetry. Zero code or secrets leave your machine.**

---

## Why

AI coding agents read repository rule files and launch MCP servers automatically. Four failure modes happen in real repositories today:

1. **Invisible prompt injection**: Unicode Tag block characters (`U+E0000–U+E007F`), Trojan Source bidi overrides (`U+202E`, `U+2066–U+2069`), zero-width obfuscation, and hidden HTML comment directives embedded in `.cursorrules` / `AGENTS.md` / `CONTRIBUTING.md`.
2. **Plaintext credentials in MCP configs**: API keys (`sk-ant-...`, `sk-proj-...`, `ghp_...`, `AKIA...`, Bearer tokens) committed directly into `mcp.json` instead of `${env:...}` references.
3. **Unpinned MCP supply chain**: `"command": "npx", "args": ["-y", "@org/mcp-server"]` pulls and executes whatever version is published as `latest` on every launch.
4. **Rule drift & context bloat**: divergent `AGENTS.md` / `CLAUDE.md` / `.cursorrules` files giving contradictory instructions or injecting >4,000–10,000 tokens on every turn.

---

## Rules (18 Built-in Checks)

| Rule | Severity | What it catches | Quick-Fix |
|---|---|---|---|
| `AR001` | Error | Unicode bidirectional control characters (Trojan Source) | Strip bidi controls |
| `AR002` | Error | Invisible Unicode Tag block (`U+E0000–U+E007F`) prompt smuggling (decodes preview) | Strip tag payload |
| `AR003` | Warning | Zero-width / invisible formatting characters (`U+200B–U+200D`, `U+2060`, mid-file `U+FEFF`) | Strip zero-width chars |
| `AR004` | Error | Hidden HTML comments containing prompt-override or exfiltration directives | Remove comment |
| `AR005` | Error | Credential theft / exfiltration / system-override directives in rule text | — |
| `AR006` | Warning/Error | Rule file exceeds context token budget (`> 4,000` warn / `> 10,000` error, configurable) | — |
| `AR007` | Warning | Missing or malformed YAML frontmatter in `.cursor/rules/*.mdc` | — |
| `AR008` | Warning | Large `.mdc` file (`> 1,500` tokens) with `alwaysApply: true` and no globs | — |
| `AR009` | Info/Warning | Multi-file rule drift & conflicting package-manager directives across instruction files | — |
| `MCP001` | Error | Invalid JSON syntax in MCP configuration | — |
| `MCP002` | Error | Hardcoded API keys, tokens, or high-entropy secrets in `env` / `headers` | Replace with `${env:KEY}` |
| `MCP003` | Warning | Unpinned `npx` / `bunx` / `uvx` / `pnpx` package in MCP server args | — |
| `MCP004` | Error | Remote MCP server over unencrypted `http://` (localhost excluded) | Upgrade to `https://` |
| `MCP005` | Error | Dangerous shell payloads (`rm -rf`, `curl \| sh`, `chmod 777`) in MCP args | — |
| `MCP006` | Warning | MCP filesystem server granted broad access (`/`, `~`, `$HOME`, `/etc`, `/Users`) | — |
| `MCP007` | Warning | `autoApprove` / `alwaysAllow` wildcard `*` or high-risk exec/shell tools | Remove `*` |
| `MCP008` | Warning | Duplicate server keys, missing `command`/`url`, or server outside `allowedMcpServers` | — |
| `MCP009` | Info | Literal credential embedded in MCP server URL query string | — |

---

## Install

### IDE Extension (VS Code, Cursor, Windsurf, VSCodium, Antigravity)
- **Open VSX Registry**: search `AgentRules & MCP Guard` (`yannabadie.agentrules-mcp-guard`)
- **GitHub Releases**: download `agentrules-mcp-guard-1.0.0.vsix` from [Releases](https://github.com/yannabadie/agentrules-mcp-guard/releases) and run:
  ```bash
  code --install-extension agentrules-mcp-guard-1.0.0.vsix
  # or in Cursor / Windsurf:
  cursor --install-extension agentrules-mcp-guard-1.0.0.vsix
  ```

### CLI Usage
```bash
node bin/agentrules-guard.mjs .
node bin/agentrules-guard.mjs --format json --fail-on error .
```

---

## Pro and Team Licenses

The real-time IDE linter, all 18 rules, 1-click Quick-Fixes, status-bar token meter, and CLI `text`/`json` scanning are **free forever**.

**Pro (`29 €` one-time, 1-year single-seat license)** and **Team (`99 €` one-time, 1-year up to 10 seats)** unlock CI/CD & governance tooling via an **offline Ed25519 signed license key** (`AGMG1.<payload>.<signature>`) — no phone-home, no cloud account:

- **SARIF 2.1.0 export** (`--format sarif` / `Export SARIF 2.1.0 Report`) for GitHub Code Scanning & CI pipelines
- **Pinned MCP Lockfile generator** (`--lockfile` / `Generate Pinned MCP Lockfile`) with deterministic SHA-256 config digests
- **Pre-commit hook generator** (`--init-hook` / `Generate Pre-Commit Hook`)
- **Self-contained HTML & Markdown audit reports** (`--format html` / `--format markdown`)
- **Team MCP allowlist enforcement & policy packs** (`agentrulesGuard.allowedMcpServers`)

Activate inside your IDE via Command Palette: **`AgentRules & MCP Guard: Activate Pro / Team License Key`**, or in CI via `AGENTRULES_LICENSE_KEY`.

Stripe checkout links can be configured via `agentrulesGuard.checkoutProUrl` and `agentrulesGuard.checkoutTeamUrl` (direct Stripe Checkout links for `29 €` Pro and `99 €` Team will be linked here upon activation).

---

## Development & Tests

```bash
npm install
npm run typecheck
npm test
npm run package
```

License: [MIT](LICENSE)
