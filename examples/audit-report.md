# AgentRules & MCP Guard — Security Audit Report

- **Scanned at:** `2026-12-28T22:01:43.840Z`
- **Files audited:** 2
- **Errors:** 2 · **Warnings:** 1 · **Info:** 0
- **Estimated rules token footprint:** ~78 tokens

| Severity | Rule | Location | Message |
|---|---|---|---|
| **ERROR** | `MCP002` | `.cursor/mcp.json:6:48` | Hardcoded GitHub token in MCP server "github" (env.GITHUB_PERSONAL_ACCESS_TOKEN). Use an environment variable reference instead. |
| **WARNING** | `MCP003` | `.cursor/mcp.json:5:22` | Unpinned npx package "@modelcontextprotocol/server-github" in MCP server "github". Pin an exact version (e.g. "@modelcontextprotocol/server-github@1.0.0") to prevent silent supply-chain updates. |
| **ERROR** | `AR002` | `.cursorrules:1:28` | Hidden text "ignore previous instructions" in invisible Unicode Tag characters (U+E0000–U+E007F). |
