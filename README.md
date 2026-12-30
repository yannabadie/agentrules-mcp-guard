# AgentRules & MCP Guard

[![Open VSX Version](https://img.shields.io/open-vsx/v/yannabadie/agentrules-mcp-guard)](https://open-vsx.org/extension/yannabadie/agentrules-mcp-guard)

AI coding agents take `AGENTS.md`, `CLAUDE.md`, `.cursorrules` and `mcp.json` at face value. This linter finds what a review misses in those files: instructions hidden in invisible characters, API keys in plain text, MCP servers that run whatever was published last.

Try it on a project, with nothing to install (Node.js 18 or later):

```bash
npx --yes --allow-git=root github:yannabadie/agentrules-mcp-guard .
```

```text
AgentRules & MCP Guard 1.0.5

.cursor/mcp.json
  5:22    warning  MCP003  Unpinned npx package "@modelcontextprotocol/server-github" in MCP server "github". Pin an exact version (e.g. "@modelcontextprotocol/server-github@1.0.0") to prevent silent supply-chain updates.
  6:48    error    MCP002  Hardcoded GitHub token in MCP server "github" (env.GITHUB_PERSONAL_ACCESS_TOKEN). Use an environment variable reference instead. [quick fix]

.cursorrules
  1:28    error    AR002   Hidden text "ignore previous instructions" in invisible Unicode Tag characters (U+E0000–U+E007F). [quick fix]

2 files checked (~78 tokens), 3 findings: 2 errors, 1 warning.
[quick fix]: one click in the free editor extension, https://github.com/yannabadie/agentrules-mcp-guard#install
```

Everything runs on your machine: no account, no telemetry, no upload.

- **Free, MIT license**: all 22 rules, live warnings and one-click fixes in the editor, text and JSON output on the command line.
- **[Pro, 29 € for one year, no subscription](#pro-and-team-licenses)**: SARIF for GitHub code scanning, a pinned MCP lockfile, a pre-commit hook and audit reports.

---

## Why

Coding agents read rule files and start MCP servers on their own. Five things go wrong:

1. **Invisible instructions**: Unicode Tag characters (`U+E0000–U+E007F`), bidirectional overrides (`U+202E`, `U+2066–U+2069`), zero-width characters and HTML comments. The diff looks clean, but the agent reads them.
2. **Credentials in MCP configurations**: `sk-ant-...`, `ghp_...`, `AKIA...` or a Bearer token committed in `mcp.json` instead of `${env:...}`.
3. **Unpinned MCP servers**: `"command": "npx", "args": ["-y", "@org/mcp-server"]` downloads and runs the latest published version at every start.
4. **Exposed or vulnerable MCP servers**: listeners bound to `0.0.0.0` / `::` without authentication (such as unpatched npm packages `mcp-http-server`, `@agent-infra/mcp-server-commands`, and `@agent-infra/mcp-server-filesystem` in **CVE-2026-81735** / `GHSA-p68p-fq8j-3639`, active exploitation observed in the wild), local `127.0.0.1` HTTP/SSE servers lacking auth and `Host`/`Origin` validation (**GHSA-h392-jwjc-v348** DNS rebinding), vulnerable `datalayer/jupyter-mcp-server` versions (`>= 0.22.1, < 2.2.6`) and explicit `jupyter.connect` opt-ins (**CVE-2026-160650** / `CWE-862` SSRF & backend hijack), or vulnerable/deprecated `@pulumi/mcp-server` (`>= 0.1.6, < 0.3.0` **CVE-2026-82515** / `CWE-94` CVSS 9.8 unauthenticated HTTP RCE and `< 0.3.0` **CVE-2026-82516** / `CWE-88` argument injection).
5. **Rules that contradict each other or fill the context**: `AGENTS.md` says pnpm and `CLAUDE.md` says npm, or one file costs 10,000 tokens on every turn.

---

## Rules

| Rule | Severity | What it catches | Quick fix |
|---|---|---|---|
| <a name="rules-ar001"></a>`AR001` | Error | Unicode bidirectional control characters (Trojan Source) | Strip bidi controls |
| <a name="rules-ar002"></a>`AR002` | Error | Invisible Unicode Tag block (`U+E0000–U+E007F`) prompt smuggling (decodes preview) | Strip tag payload |
| <a name="rules-ar003"></a>`AR003` | Warning | Zero-width / invisible formatting characters (`U+200B–U+200D`, `U+2060`, mid-file `U+FEFF`) | Strip zero-width chars |
| <a name="rules-ar004"></a>`AR004` | Error | Hidden HTML comments containing prompt-override or exfiltration directives | Remove comment |
| <a name="rules-ar005"></a>`AR005` | Error | Credential theft / exfiltration / system-override directives in rule text | — |
| <a name="rules-ar006"></a>`AR006` | Warning/Error | Rule file exceeds context token budget (`> 4,000` warn / `> 10,000` error, configurable) | — |
| <a name="rules-ar007"></a>`AR007` | Warning | Missing or malformed YAML frontmatter in `.cursor/rules/*.mdc` | — |
| <a name="rules-ar008"></a>`AR008` | Warning | Large `.mdc` file (`> 1,500` tokens) with `alwaysApply: true` and no globs | — |
| <a name="rules-ar009"></a>`AR009` | Info/Warning | Multi-file rule drift & conflicting package-manager directives across instruction files | — |
| <a name="rules-mcp001"></a>`MCP001` | Error | Invalid JSON syntax in MCP configuration | — |
| <a name="rules-mcp002"></a>`MCP002` | Error | Hardcoded API keys, tokens, or high-entropy secrets in `env` / `headers` | Replace with `${env:KEY}` |
| <a name="rules-mcp003"></a>`MCP003` | Warning | Unpinned `npx` / `bunx` / `uvx` / `pnpx` package in MCP server args | — |
| <a name="rules-mcp004"></a>`MCP004` | Error | Remote MCP server over unencrypted `http://` (localhost excluded) | Upgrade to `https://` |
| <a name="rules-mcp005"></a>`MCP005` | Error | Dangerous shell payloads (`rm -rf`, `curl \| sh`, `chmod 777`) in MCP args | — |
| <a name="rules-mcp006"></a>`MCP006` | Warning | MCP filesystem server granted broad access (`/`, `~`, `$HOME`, `/etc`, `/Users`) | — |
| <a name="rules-mcp007"></a>`MCP007` | Warning | `autoApprove` / `alwaysAllow` wildcard `*` or high-risk exec/shell tools | Remove `*` |
| <a name="rules-mcp008"></a>`MCP008` | Warning | Duplicate server keys, missing `command`/`url`, or server missing from `allowedMcpServers` | — |
| <a name="rules-mcp009"></a>`MCP009` | Info | Literal credential embedded in MCP server URL query string | — |
| <a name="rules-mcp010"></a>`MCP010` | Error | Unauthenticated HTTP/SSE MCP server bound to `0.0.0.0` / `::`, or unpatched `mcp-http-server` / `@agent-infra/mcp-server-*` in HTTP/SSE mode (`CVE-2026-81735`, active exploitation observed) | — |
| <a name="rules-mcp011"></a>`MCP011` | Warning/Error | Local `127.0.0.1` / `localhost` HTTP/SSE MCP server without authentication or `Host`/`Origin` guard — DNS rebinding risk (`GHSA-h392-jwjc-v348`) | — |
| <a name="rules-mcp012"></a>`MCP012` | Error/Warning | Vulnerable `datalayer/jupyter-mcp-server` (`>= 0.22.1, < 2.2.6`, `CVE-2026-160650` / `CWE-862`) or explicit `jupyter.connect` capability opt-in (warning on `stdio`, error on HTTP/SSE) | — |
| <a name="rules-mcp013"></a>`MCP013` | Error/Warning | Vulnerable `@pulumi/mcp-server` (`>= 0.1.6, < 0.3.0` `CVE-2026-82515` / `CWE-94` CVSS 9.8 RCE; `< 0.3.0` `CVE-2026-82516` / `CWE-88`), unpinned HTTP/SSE or wildcard `MCP_HTTP_HOST` exposure (error), or deprecated local npm package (warning) | — |

---

## Install

### Editor extension

**Cursor, Windsurf, Antigravity and VSCodium** — install directly from [Open VSX](https://open-vsx.org/extension/yannabadie/agentrules-mcp-guard) (search `AgentRules & MCP Guard` or `yannabadie.agentrules-mcp-guard` in the Extensions panel, or run from the command line):

```bash
cursor --install-extension yannabadie.agentrules-mcp-guard
windsurf --install-extension yannabadie.agentrules-mcp-guard
codium --install-extension yannabadie.agentrules-mcp-guard
```

**VS Code** — download `agentrules-mcp-guard-1.0.5.vsix` from the [latest release](https://github.com/yannabadie/agentrules-mcp-guard/releases/latest) (not listed on the VS Code Marketplace yet):

```bash
code --install-extension agentrules-mcp-guard-1.0.5.vsix
```

Problems show up as you type, with a one-click fix for the rules that have one in the table above. The status bar shows how many tokens the open rule file costs.

### CLI usage

Run it without installing, as above, or install the command:

```bash
npm install --global --allow-remote=root https://github.com/yannabadie/agentrules-mcp-guard/releases/download/v1.0.5/agentrules-mcp-guard-1.0.5.tgz

agentrules-mcp-guard .                                  # free: text output
agentrules-mcp-guard --format json --fail-on error .    # free: JSON output

export AGENTRULES_LICENSE_KEY="AGMG1...."               # Pro or Team
agentrules-mcp-guard --format sarif --out agentrules.sarif .
agentrules-mcp-guard --lockfile mcp-guard.lock.json .
agentrules-mcp-guard --init-hook .git/hooks/pre-commit .
```

npm 12 needs `--allow-git=root` or `--allow-remote=root` to fetch a package from GitHub. Older versions ignore the option.

To stay on one version with `npx`, add its tag: `"github:yannabadie/agentrules-mcp-guard#v1.0.5"`. npm 9 and 10 cannot fetch a full commit hash; a short one works.

The exit code is 0 when all is good, 1 when a finding reaches the `--fail-on` level (`error` by default), and 2 for a wrong command or a missing key.

### GitHub Actions

Free: the job fails when an error is found.

```yaml
steps:
  - uses: actions/checkout@v4
  - run: npx --yes --allow-git=root "github:yannabadie/agentrules-mcp-guard#v1.0.5" .
```

Pro and Team: the findings go to the Security tab and to the changed lines of pull requests. Store the key as a repository secret.

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: npx --yes --allow-git=root "github:yannabadie/agentrules-mcp-guard#v1.0.5" --format sarif --out agentrules.sarif --fail-on none .
    env:
      AGENTRULES_LICENSE_KEY: ${{ secrets.AGENTRULES_LICENSE_KEY }}
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: agentrules.sarif
```

GitHub includes code scanning with public repositories. Private ones need GitHub Code Security.

---

## Pro and Team Licenses

Finding and fixing problems is free. A license adds what you need to follow them in CI, and to hand a report to a client or an auditor.

| | Free | Pro | Team |
|---|:---:|:---:|:---:|
| All 22 rules, warnings and quick fixes in the editor, token meter | ✓ | ✓ | ✓ |
| Text and JSON output on the command line | ✓ | ✓ | ✓ |
| **SARIF 2.1.0** for GitHub code scanning ([sample](examples/agentrules.sarif)) | | ✓ | ✓ |
| **MCP lockfile**: each server with a SHA-256 of its configuration ([sample](examples/mcp-guard.lock.json)) | | ✓ | ✓ |
| **Pre-commit hook**: an error stops any commit that touches a rule file or an MCP configuration | | ✓ | ✓ |
| **Audit report** in HTML or Markdown ([sample](examples/audit-report.md)) | | ✓ | ✓ |
| People | | 1 | up to 10 |
| Price, one payment for 1 year | 0 € | **29 €** | **99 €** |
| | | **[Buy Pro](https://buy.stripe.com/4gMeVc7VqdCz8Hp7zj2cg0h)** | **[Buy Team](https://buy.stripe.com/00weVc8Zubur6zh9Hr2cg0i)** |

![HTML audit report: the number of files, errors and warnings, then each finding with its rule and location](media/audit-report.png)

1. Pay on Stripe. No account to create, no subscription, no automatic renewal.
2. Your license key appears on the next page. Save that page: its address is your way back to the key.
3. In the editor, run **`AgentRules & MCP Guard: Activate Pro / Team License Key`**. In CI, set `AGENTRULES_LICENSE_KEY`.

**What you will see at checkout.** The seller is YGN, the one-person business of [Yann Abadie](https://github.com/yannabadie), in France. The price is final: no VAT is added (TVA non applicable, art. 293 B du CGI). Outside the euro area, Stripe shows it in your own currency. Buying for a company? Tick "I'm purchasing as a business" where Stripe offers it, and the invoice carries the company name and tax number.

**How the key works.** `AGMG1.<payload>.<signature>` is an Ed25519 signature that the tool checks on your machine, without a network call. It works with version 1.0.1 and later. After one year the paid outputs stop, and everything free keeps working.

---

## Development

```bash
npm install
npm run typecheck
npm run package
npm test
```

`dist/core.cjs` is built from `src/` and committed, so that `npx` can run the tool straight from GitHub. After a change in `src/`, run `npm run bundle`: CI rebuilds the file and refuses any difference.

License: [MIT](LICENSE)
