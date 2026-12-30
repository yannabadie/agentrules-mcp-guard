# Changelog

All notable changes to **AgentRules & MCP Guard** are documented in this file.

## [1.0.5] - 2026-12-30

### Added
- **`MCP013` (`PulumiMcpServerVulnerableOrDeprecated`)**:
  - **Error** when an MCP config explicitly pins a vulnerable `@pulumi/mcp-server` version (via `npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, or Docker `mcp/pulumi:<tag>` / `pulumi/mcp-server:<tag>`):
    - `>= 0.1.6, < 0.3.0`: covers **CVE-2026-82515** (`GHSA-3g65-p4gg-326m`, `CWE-94`, CVSS v3.1 9.8 / v4.0 9.3 — unauthenticated HTTP/SSE transport bound to `0.0.0.0` enabling arbitrary provider code execution with Pulumi token and cloud credentials) and **CVE-2026-82516** (`GHSA-fxcf-mmj9-m9rg`, `CWE-88`, CVSS v3.1 6.5 / v4.0 6.9 — argument injection in registry tools);
    - `< 0.1.6` (`< 0.3.0`): covers **CVE-2026-82516** (`GHSA-fxcf-mmj9-m9rg`, `CWE-88`, CVSS 6.5) without falsely claiming `CVE-2026-82515`.
  - **Error** when unpinned `@pulumi/mcp-server` (or local `node .../node_modules/@pulumi/mcp-server/...`) invokes HTTP/SSE transport (`http` / `sse` subcommand, `--port`, `--transport http|sse`, or `MCP_HTTP_HOST`), or when `>= 0.3.0` overrides the `127.0.0.1` loopback default to a wildcard host (`0.0.0.0` / `::`) via `MCP_HTTP_HOST` or `--host`.
  - **Warning** when `@pulumi/mcp-server` is invoked on a patched (`>= 0.3.0`) or unpinned `stdio` config, alerting that the npm package is officially deprecated in favor of the hosted Pulumi MCP server (`https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/`). Zero false positives on the hosted Pulumi MCP server URL or unrelated MCP servers.
- Enriched SARIF 2.1.0 rule metadata (`fullDescription`, `properties.tags`, `properties.cwe`, `properties.references`) for `MCP013` (`CWE-94`, `CWE-88`, `CVE-2026-82515`, `CVE-2026-82516`, `GHSA-3g65-p4gg-326m`, `GHSA-fxcf-mmj9-m9rg`).
- Total rule count: **22 rules** (`AR001`–`AR009`, `MCP001`–`MCP013`).

### Notes
- **`CVE-2026-81735` (`MCP010`, shipped in `v1.0.3`)**: active exploitation in the wild observed and cataloged (VulnCheck KEV, Dec 30, 2026) against unpatched UI-TARS `mcp-http-server 1.2.4` / `@agent-infra/mcp-server-*` HTTP/SSE listeners.

## [1.0.4] - 2026-12-29

### Added
- **`MCP012` (`JupyterMcpConnectAuthorizationBypass`)**:
  - **Error** when an MCP config explicitly pins a vulnerable `datalayer/jupyter-mcp-server` version in `>= 0.22.1, < 2.2.6` (`uvx`, `pipx`, `uv tool run`, `--from`, `python -m jupyter_mcp_server`, or Docker `datalayer/jupyter-mcp-server:<tag>` with optional registry prefix), covering **CVE-2026-160650** (`GHSA-rvjm-7hvp-f868` / `GHSA-m6qm-2v92-7wx4`, `CWE-862`: `connect_to_jupyter` authorization bypass enabling SSRF and dynamic Jupyter backend hijack; fixed in `v2.2.6`, current `v2.3.9`). Zero false positives on `@latest` / `:latest` / unpinned (covered by `MCP003`), `< 0.22.1`, or `>= 2.2.6`.
  - **Warning** (escalated to **Error** on HTTP/SSE or network-exposed transports) when a `jupyter-mcp-server` entry explicitly opts into the `jupyter.connect` capability via `--capability`, `--capability=...`, `env.JUPYTER_MCP_CAPABILITIES`, or Docker `-e JUPYTER_MCP_CAPABILITIES=...`.
- Enriched SARIF 2.1.0 rule metadata (`fullDescription`, `properties.tags`, `properties.cwe`, `properties.references`) for `MCP012` (`CWE-862`, `CVE-2026-160650`, `GHSA-rvjm-7hvp-f868`, `GHSA-m6qm-2v92-7wx4`).
- `MCP003` now recognizes pinned `uvx --from=<pkg>==<ver>` specs without false-positive warnings.
- Total rule count: **21 rules** (`AR001`–`AR009`, `MCP001`–`MCP012`).

## [1.0.3] - 2026-12-29

### Added
- **`MCP010` (`ExposedUnauthenticatedMcpServer`, error)**: detects unauthenticated HTTP/SSE MCP listeners bound to `0.0.0.0` / `::` and unpatched `CVE-2026-81735` / `GHSA-p68p-fq8j-3639` packages (`mcp-http-server`, `@agent-infra/mcp-server-*`).
- **`MCP011` (`LocalHttpMcpDnsRebinding`, warning/error)**: detects local `127.0.0.1` / `localhost` HTTP/SSE MCP servers lacking authentication or `Host`/`Origin` validation (`GHSA-h392-jwjc-v348` DNS rebinding).

## [1.0.2] - 2026-12-28

### Fixed
- Committed `dist/core.cjs` so `npx --yes --allow-git=root github:yannabadie/agentrules-mcp-guard .` works out of the box across Node 18–24 and npm 8–12.
- Published live on Open VSX (`yannabadie.agentrules-mcp-guard`).

## [1.0.1] - 2026-12-27

### Added
- Offline Ed25519 Pro & Team license verification (`AGMG1.*`) and Cloudflare Worker Stripe fulfillment.

## [1.0.0] - 2026-12-27

### Added
- Initial release with 18 rules (`AR001`–`AR009`, `MCP001`–`MCP009`), quick-fixes, CLI, SARIF 2.1.0, MCP lockfile, pre-commit hook, and HTML/Markdown reports.
