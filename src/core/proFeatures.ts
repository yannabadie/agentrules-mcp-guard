import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { CLI_PACKAGE_URL, VERSION } from './product';
import { RULE_CATALOG } from './rules';
import { Finding, WorkspaceAuditResult } from './types';

function toSarifLevel(severity: Finding['severity']): 'error' | 'warning' | 'note' {
  if (severity === 'error') return 'error';
  if (severity === 'warning') return 'warning';
  return 'note';
}

function relPath(rootDir: string, filePath: string): string {
  const rel = path.relative(rootDir, filePath).replace(/\\/g, '/');
  return rel && !rel.startsWith('..') ? rel : filePath.replace(/\\/g, '/');
}

/**
 * Pro/Team Feature: Generate a GitHub Code Scanning compliant SARIF 2.1.0 report.
 */
export function generateSarifReport(audit: WorkspaceAuditResult, toolVersion = VERSION): string {
  const allFindings = [...audit.files.flatMap((f) => f.findings), ...audit.workspaceFindings];
  const usedRuleIds = [...new Set(allFindings.map((f) => f.ruleId))].sort();

  const rules = usedRuleIds.map((id) => {
    const desc = RULE_CATALOG[id];
    const properties: Record<string, unknown> = {};
    if (desc?.tags && desc.tags.length > 0) properties.tags = desc.tags;
    if (desc?.cwe && desc.cwe.length > 0) properties.cwe = desc.cwe;
    if (desc?.references && desc.references.length > 0) properties.references = desc.references;

    return {
      id,
      name: desc?.name ?? id,
      shortDescription: { text: desc?.shortDescription ?? id },
      ...(desc?.fullDescription ? { fullDescription: { text: desc.fullDescription } } : {}),
      helpUri: desc?.helpUri ?? 'https://github.com/yannabadie/agentrules-mcp-guard',
      defaultConfiguration: {
        level: toSarifLevel(desc?.defaultSeverity ?? 'warning'),
      },
      ...(Object.keys(properties).length > 0 ? { properties } : {}),
    };
  });

  const results = allFindings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: relPath(audit.rootDir, f.filePath).split('/').map(encodeURIComponent).join('/') },
          region: {
            startLine: f.line + 1,
            startColumn: f.column + 1,
            endLine: f.endLine + 1,
            endColumn: Math.max(f.endColumn + 1, f.column + 2),
          },
        },
      },
    ],
  }));

  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentRules & MCP Guard',
            version: toolVersion,
            informationUri: 'https://github.com/yannabadie/agentrules-mcp-guard',
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export interface McpLockfileEntry {
  sourceFile: string;
  transport: 'stdio' | 'http' | 'unknown';
  command?: string;
  args?: string[];
  url?: string;
  pinned: boolean;
  configSha256: string;
}

export interface McpLockfile {
  schemaVersion: 1;
  generatedAt: string;
  servers: Record<string, McpLockfileEntry>;
}

/**
 * Pro/Team Feature: Generate a deterministic pinned MCP lockfile with SHA-256 hashes.
 */
export function generateMcpLockfile(audit: WorkspaceAuditResult): McpLockfile {
  const servers: Record<string, McpLockfileEntry> = {};

  for (const fileRes of audit.files) {
    if (fileRes.kind !== 'mcp-config') continue;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(fs.readFileSync(fileRes.filePath, 'utf8')) as Record<string, unknown>;
    } catch {
      continue;
    }

    const bag =
      (parsed.mcpServers as Record<string, unknown> | undefined) ??
      (parsed.servers as Record<string, unknown> | undefined);
    if (!bag || typeof bag !== 'object' || Array.isArray(bag)) continue;

    for (const [name, rawCfg] of Object.entries(bag)) {
      if (!rawCfg || typeof rawCfg !== 'object' || Array.isArray(rawCfg)) continue;
      const cfg = rawCfg as Record<string, unknown>;
      const command = typeof cfg.command === 'string' ? cfg.command : undefined;
      const args = Array.isArray(cfg.args) ? cfg.args.filter((a): a is string => typeof a === 'string') : undefined;
      const url = typeof cfg.url === 'string' ? cfg.url : typeof cfg.serverUrl === 'string' ? cfg.serverUrl : undefined;

      // Normalize without env secret values when computing structural integrity hash
      const structural = { command, args, url };
      const configSha256 = crypto
        .createHash('sha256')
        .update(JSON.stringify(structural))
        .digest('hex');

      const hasUnpinned = fileRes.findings.some(
        (f) => f.ruleId === 'MCP003' && f.message.includes(`"${name}"`)
      );

      servers[name] = {
        sourceFile: relPath(audit.rootDir, fileRes.filePath),
        transport: command ? 'stdio' : url ? 'http' : 'unknown',
        ...(command ? { command } : {}),
        ...(args ? { args } : {}),
        ...(url ? { url } : {}),
        pinned: !hasUnpinned,
        configSha256,
      };
    }
  }

  return {
    schemaVersion: 1,
    generatedAt: audit.scannedAt,
    servers,
  };
}

/**
 * Pro/Team Feature: Generate a POSIX pre-commit hook script.
 */
export function generatePreCommitHook(failOn: 'error' | 'warning' = 'error'): string {
  return [
    '#!/usr/bin/env sh',
    '# Generated by AgentRules & MCP Guard (Pro/Team)',
    'set -eu',
    '',
    'STAGED=$(git diff --cached --name-only --diff-filter=ACM | grep -E "(mcp\\.json|mcp_config\\.json|claude_desktop_config\\.json|AGENTS\\.md|CLAUDE\\.md|GEMINI\\.md|\\.cursorrules|\\.windsurfrules|\\.clinerules|copilot-instructions\\.md|\\.mdc)$" || true)',
    'if [ -z "$STAGED" ]; then',
    '  exit 0',
    'fi',
    '',
    'echo "[AgentRules & MCP Guard] Auditing staged agent rule & MCP files..."',
    '# Uses the installed CLI if there is one, otherwise the exact release that generated this hook.',
    'if command -v agentrules-mcp-guard >/dev/null 2>&1; then',
    `  agentrules-mcp-guard --fail-on ${failOn} .`,
    'else',
    `  npx --yes --allow-remote=root "${CLI_PACKAGE_URL}" --fail-on ${failOn} .`,
    'fi',
    '',
  ].join('\n');
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Pro/Team Feature: Generate a clean Markdown audit report.
 */
export function generateMarkdownReport(audit: WorkspaceAuditResult): string {
  const allFindings = [...audit.files.flatMap((f) => f.findings), ...audit.workspaceFindings];
  const lines: string[] = [
    '# AgentRules & MCP Guard — Security Audit Report',
    '',
    `- **Scanned at:** \`${audit.scannedAt}\``,
    `- **Files audited:** ${audit.summary.filesScanned}`,
    `- **Errors:** ${audit.summary.errors} · **Warnings:** ${audit.summary.warnings} · **Info:** ${audit.summary.infos}`,
    `- **Estimated rules token footprint:** ~${audit.summary.totalTokens} tokens`,
    '',
  ];

  if (allFindings.length === 0) {
    lines.push('No security or hygiene issues detected.');
    return lines.join('\n') + '\n';
  }

  lines.push('| Severity | Rule | Location | Message |');
  lines.push('|---|---|---|---|');
  for (const f of allFindings) {
    const loc = `${relPath(audit.rootDir, f.filePath)}:${f.line + 1}:${f.column + 1}`;
    const safeMsg = f.message.replace(/\|/g, '\\|');
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${loc}\` | ${safeMsg} |`);
  }
  lines.push('');
  return lines.join('\n');
}

/**
 * Pro/Team Feature: Generate a self-contained HTML audit report (zero external scripts/CDNs).
 */
export function generateHtmlReport(audit: WorkspaceAuditResult): string {
  const allFindings = [...audit.files.flatMap((f) => f.findings), ...audit.workspaceFindings];
  const rows = allFindings
    .map((f) => {
      const loc = `${relPath(audit.rootDir, f.filePath)}:${f.line + 1}:${f.column + 1}`;
      return `<tr><td class="sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</td><td><code>${escapeHtml(f.ruleId)}</code></td><td><code>${escapeHtml(loc)}</code></td><td>${escapeHtml(f.message)}</td></tr>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AgentRules &amp; MCP Guard — Audit Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem auto; max-width: 1040px; color: #0f172a; background: #f8fafc; }
  h1 { margin-bottom: 0.25rem; }
  .meta { color: #475569; margin-bottom: 1.5rem; font-size: 0.95rem; }
  .cards { display: flex; gap: 1rem; margin-bottom: 1.5rem; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 0.85rem 1.2rem; flex: 1; }
  .card strong { display: block; font-size: 1.4rem; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; }
  th, td { text-align: left; padding: 0.65rem 0.8rem; border-bottom: 1px solid #e2e8f0; font-size: 0.9rem; vertical-align: top; }
  th { background: #f1f5f9; }
  .sev-error { color: #b91c1c; font-weight: 700; }
  .sev-warning { color: #b45309; font-weight: 700; }
  .sev-info { color: #0369a1; font-weight: 600; }
</style>
</head>
<body>
  <h1>AgentRules &amp; MCP Guard — Audit Report</h1>
  <div class="meta">Scanned at ${escapeHtml(audit.scannedAt)} · Root: <code>${escapeHtml(audit.rootDir)}</code></div>
  <div class="cards">
    <div class="card">Files Audited<strong>${audit.summary.filesScanned}</strong></div>
    <div class="card">Errors<strong class="sev-error">${audit.summary.errors}</strong></div>
    <div class="card">Warnings<strong class="sev-warning">${audit.summary.warnings}</strong></div>
    <div class="card">Est. Tokens<strong>~${audit.summary.totalTokens}</strong></div>
  </div>
  ${
    allFindings.length === 0
      ? '<p>No security or hygiene issues detected.</p>'
      : `<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th></tr></thead><tbody>${rows}</tbody></table>`
  }
</body>
</html>
`;
}
