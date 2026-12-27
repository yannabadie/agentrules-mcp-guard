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

### Editor Extension (VS Code, Cursor, Windsurf, VSCodium, Antigravity)

Download `agentrules-mcp-guard-1.0.1.vsix` from the [latest release](https://github.com/yannabadie/agentrules-mcp-guard/releases/latest), then:

```bash
code --install-extension agentrules-mcp-guard-1.0.1.vsix
# or in Cursor / Windsurf:
cursor --install-extension agentrules-mcp-guard-1.0.1.vsix
```

The extension is not listed on Open VSX or the VS Code Marketplace yet.

### CLI Usage

Needs Node.js 18 or later.

```bash
npm install --global --allow-remote=root https://github.com/yannabadie/agentrules-mcp-guard/releases/download/v1.0.1/agentrules-mcp-guard-1.0.1.tgz

agentrules-mcp-guard .                                  # free: text output
agentrules-mcp-guard --format json --fail-on error .    # free: JSON output

export AGENTRULES_LICENSE_KEY="AGMG1...."               # Pro / Team
agentrules-mcp-guard --format sarif --out agentrules.sarif .
agentrules-mcp-guard --lockfile mcp-guard.lock.json .
agentrules-mcp-guard --init-hook .git/hooks/pre-commit .
```

In GitHub Actions, with the key stored as a repository secret:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: npx --yes --allow-remote=root https://github.com/yannabadie/agentrules-mcp-guard/releases/download/v1.0.1/agentrules-mcp-guard-1.0.1.tgz --format sarif --out agentrules.sarif --fail-on none .
    env:
      AGENTRULES_LICENSE_KEY: ${{ secrets.AGENTRULES_LICENSE_KEY }}
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: agentrules.sarif
```

---

## Pro and Team Licenses

The editor linter, all 18 rules, the quick-fixes, the status-bar token meter, the `allowedMcpServers` allowlist and the CLI `text` / `json` output are **free forever**.

A license adds the outputs you need for CI and audits, in the editor and in the CLI:

- **SARIF 2.1.0 export** (`--format sarif` / `Export SARIF 2.1.0 Report`) for GitHub Code Scanning and CI pipelines
- **Pinned MCP lockfile** (`--lockfile` / `Generate Pinned MCP Lockfile`) with a SHA-256 digest of each server's configuration
- **Pre-commit hook** (`--init-hook` / `Generate Pre-Commit Hook`)
- **Self-contained HTML and Markdown audit reports** (`--format html` / `--format markdown`)

| | Pro | Team |
|---|---|---|
| For | 1 person | up to 10 people |
| Price | 29 €, paid once | 99 €, paid once |
| Duration | 1 year, no automatic renewal | 1 year, no automatic renewal |
| | **[Buy Pro on Stripe](https://buy.stripe.com/4gMeVc7VqdCz8Hp7zj2cg0h)** | **[Buy Team on Stripe](https://buy.stripe.com/00weVc8Zubur6zh9Hr2cg0i)** |

1. Pay on Stripe, which issues your invoice (TVA non applicable, art. 293 B du CGI).
2. Your license key appears on the next page. Save that page: its address is your way back to the key.
3. In the editor, run **`AgentRules & MCP Guard: Activate Pro / Team License Key`**. In CI, set `AGENTRULES_LICENSE_KEY`.

The key (`AGMG1.<payload>.<signature>`) is an Ed25519 signature checked on your machine: no phone-home, no account. It works with version 1.0.1 and later.

---

## Development & Tests

```bash
npm install
npm run typecheck
npm test
npm run package
```

License: [MIT](LICENSE)
