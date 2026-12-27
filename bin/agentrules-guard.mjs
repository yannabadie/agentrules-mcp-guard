#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const core = require('../dist/core.cjs');

function printHelp() {
  console.log(`AgentRules & MCP Guard CLI v${core.VERSION}

Usage:
  agentrules-mcp-guard [path] [options]

Options:
  --format <text|json|sarif|markdown|html>  Output format (sarif/markdown/html require Pro/Team license)
  --out <file>                              Write output to file instead of stdout
  --license <key>                           Offline Ed25519 Pro/Team license key (or env AGENTRULES_LICENSE_KEY)
  --lockfile [path]                         Generate pinned MCP lockfile (Pro/Team)
  --init-hook [path]                        Generate pre-commit hook script (Pro/Team)
  --fail-on <error|warning|none>            Exit code 1 threshold (default: error)
  -h, --help                                Show help
`);
}

function main() {
  const args = process.argv.slice(2);
  let target = process.cwd();
  let format = 'text';
  let outFile = null;
  let licenseKey = process.env.AGENTRULES_LICENSE_KEY || '';
  let lockfilePath = null;
  let hookPath = null;
  let failOn = 'error';

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-h' || a === '--help') {
      printHelp();
      process.exit(0);
    } else if (a === '--format' && args[i + 1]) {
      format = args[++i].toLowerCase();
    } else if (a === '--out' && args[i + 1]) {
      outFile = args[++i];
    } else if (a === '--license' && args[i + 1]) {
      licenseKey = args[++i];
    } else if (a === '--fail-on' && args[i + 1]) {
      failOn = args[++i].toLowerCase();
    } else if (a === '--lockfile') {
      lockfilePath = args[i + 1] && !args[i + 1].startsWith('-') ? args[++i] : 'mcp-guard.lock.json';
    } else if (a === '--init-hook') {
      hookPath = args[i + 1] && !args[i + 1].startsWith('-') ? args[++i] : 'agentrules-pre-commit.sh';
    } else if (!a.startsWith('-')) {
      target = path.resolve(a);
    }
  }

  const proRequested =
    format === 'sarif' || format === 'markdown' || format === 'html' || Boolean(lockfilePath) || Boolean(hookPath);

  if (proRequested) {
    const check = core.verifyLicense(licenseKey);
    if (!check.valid) {
      console.error(
        `[AgentRules & MCP Guard] Pro/Team license required for this action (${check.reason}).\n` +
          'Pass --license <key> or set AGENTRULES_LICENSE_KEY. The key is shown right after payment:\n' +
          `  Pro  (29 EUR, 1 person, 1 year):        ${core.CHECKOUT_PRO_URL}\n` +
          `  Team (99 EUR, up to 10 people, 1 year): ${core.CHECKOUT_TEAM_URL}`
      );
      process.exit(2);
    }
  }

  let audit;
  const stat = fs.statSync(target);
  if (stat.isFile()) {
    const content = fs.readFileSync(target, 'utf8');
    const fr = core.auditDocument(target, content);
    audit = {
      scannedAt: new Date().toISOString(),
      rootDir: path.dirname(target),
      files: [fr],
      workspaceFindings: [],
      summary: {
        filesScanned: 1,
        errors: fr.findings.filter((f) => f.severity === 'error').length,
        warnings: fr.findings.filter((f) => f.severity === 'warning').length,
        infos: fr.findings.filter((f) => f.severity === 'info').length,
        totalTokens: fr.estimatedTokens,
      },
    };
  } else {
    audit = core.auditWorkspace(target);
  }

  if (lockfilePath) {
    const lock = core.generateMcpLockfile(audit);
    fs.writeFileSync(lockfilePath, JSON.stringify(lock, null, 2) + '\n', 'utf8');
    console.log(`Wrote MCP lockfile to ${lockfilePath} (${Object.keys(lock.servers).length} server(s)).`);
  }

  if (hookPath) {
    fs.writeFileSync(hookPath, core.generatePreCommitHook(failOn === 'warning' ? 'warning' : 'error'), {
      mode: 0o755,
    });
    console.log(`Wrote pre-commit hook to ${hookPath}.`);
  }

  let output = '';
  if (format === 'json') {
    output = JSON.stringify(audit, null, 2) + '\n';
  } else if (format === 'sarif') {
    output = core.generateSarifReport(audit) + '\n';
  } else if (format === 'markdown') {
    output = core.generateMarkdownReport(audit);
  } else if (format === 'html') {
    output = core.generateHtmlReport(audit);
  } else {
    const all = [...audit.files.flatMap((f) => f.findings), ...audit.workspaceFindings];
    const lines = [
      `AgentRules & MCP Guard — audited ${audit.summary.filesScanned} file(s) (~${audit.summary.totalTokens} tokens)`,
      `Summary: ${audit.summary.errors} error(s), ${audit.summary.warnings} warning(s), ${audit.summary.infos} info`,
    ];
    for (const f of all) {
      const rel = path.relative(audit.rootDir, f.filePath) || f.filePath;
      lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${rel}:${f.line + 1}:${f.column + 1} — ${f.message}`);
    }
    output = lines.join('\n') + '\n';
  }

  if (outFile) {
    fs.writeFileSync(outFile, output, 'utf8');
  } else {
    process.stdout.write(output);
  }

  if (failOn === 'error' && audit.summary.errors > 0) {
    process.exit(1);
  }
  if (failOn === 'warning' && (audit.summary.errors > 0 || audit.summary.warnings > 0)) {
    process.exit(1);
  }
}

main();
