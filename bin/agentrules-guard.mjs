#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createRequire } from 'node:module';

const core = createRequire(import.meta.url)('../dist/core.cjs');

const FORMATS = ['text', 'json', 'sarif', 'markdown', 'html'];
const FAIL_LEVELS = ['error', 'warning', 'none'];
const QUICK_FIX = '[quick fix]';

const PLANS = `  Pro   29 EUR, 1 person          ${core.CHECKOUT_PRO_URL}
  Team  99 EUR, up to 10 people   ${core.CHECKOUT_TEAM_URL}

One payment, valid 1 year, no subscription. Stripe shows the key right after the payment.
The key is checked on your machine: no account, no telemetry.`;

const HELP = `AgentRules & MCP Guard ${core.VERSION}
Finds hidden instructions, exposed secrets and risky MCP servers in the files AI coding agents trust.
Everything runs on your machine.

Usage: agentrules-mcp-guard [folder or file] [options]

Free
  --format <text|json>             Output format (default: text)
  --fail-on <error|warning|none>   Exit with 1 from this level up (default: error)
  --out <file>                     Write the result to a file
  -h, --help
  -v, --version

With a Pro or Team license key
  --format <sarif|html|markdown>   SARIF 2.1.0 for GitHub code scanning, or an audit report
  --lockfile [file]                Record each MCP server with a SHA-256 of its configuration
                                   (default: mcp-guard.lock.json)
  --init-hook [file]               Write a Git pre-commit hook (default: agentrules-pre-commit.sh)
  --license <key>                  The key (AGENTRULES_LICENSE_KEY works too)

${PLANS}

Exit codes: 0 all good, 1 findings at the --fail-on level or above, 2 wrong command or missing key.`;

const OFFER = `
A Pro key adds SARIF for GitHub code scanning, a pinned MCP lockfile, a pre-commit hook and audit reports.
29 EUR once, valid 1 year: ${core.PLANS_URL}
`;

/** A mistake in the command: reported in a line or two, without a stack trace. */
class UsageError extends Error {}

const wrongOption = (message) =>
  new UsageError(`${message}\nRun agentrules-mcp-guard --help to see the options.`);

const count = (number, noun) => `${number} ${noun}${number === 1 ? '' : 's'}`;

function parseArguments(argv) {
  const options = {
    help: false,
    version: false,
    target: null,
    format: 'text',
    failOn: 'error',
    outFile: null,
    licenseKey: process.env.AGENTRULES_LICENSE_KEY ?? '',
    lockfile: null,
    hook: null,
  };
  // "--name=value" means the same as "--name value".
  const rest = argv.flatMap((arg) => /^(--[a-z-]+)=(.*)$/s.exec(arg)?.slice(1) ?? [arg]);

  const valueOf = (name) => {
    if (rest.length === 0 || rest[0].startsWith('--')) throw wrongOption(`${name} needs a value.`);
    return rest.shift();
  };
  const choiceOf = (name, choices) => {
    const value = valueOf(name).toLowerCase();
    if (!choices.includes(value)) throw wrongOption(`${name} must be one of: ${choices.join(', ')}.`);
    return value;
  };
  // The file after --lockfile and --init-hook is optional. In `--lockfile .`, the dot is the folder to check.
  const fileOr = (defaultFile) => {
    const isFolder = rest[0] && fs.statSync(rest[0], { throwIfNoEntry: false })?.isDirectory();
    return rest[0] && !rest[0].startsWith('-') && !isFolder ? rest.shift() : defaultFile;
  };

  while (rest.length > 0) {
    const arg = rest.shift();
    if (arg === '-h' || arg === '--help') options.help = true;
    else if (arg === '-v' || arg === '--version') options.version = true;
    else if (arg === '--format') options.format = choiceOf(arg, FORMATS);
    else if (arg === '--fail-on') options.failOn = choiceOf(arg, FAIL_LEVELS);
    else if (arg === '--out') options.outFile = valueOf(arg);
    else if (arg === '--license') options.licenseKey = valueOf(arg);
    else if (arg === '--lockfile') options.lockfile = fileOr('mcp-guard.lock.json');
    else if (arg === '--init-hook') options.hook = fileOr('agentrules-pre-commit.sh');
    else if (arg.startsWith('-')) throw wrongOption(`Unknown option: ${arg}`);
    else if (options.target !== null) throw wrongOption('Only one folder or file can be checked at a time.');
    else options.target = arg;
  }
  return options;
}

/** What the license is needed for, or null when everything asked for is free. */
function licensedFeature({ format, lockfile, hook }) {
  if (format === 'sarif') return 'SARIF export';
  if (format === 'markdown' || format === 'html') return 'The audit report';
  if (lockfile) return 'The MCP lockfile';
  if (hook) return 'The pre-commit hook';
  return null;
}

function requireLicense(feature, licenseKey) {
  const check = core.verifyLicense(licenseKey);
  if (check.valid) return;
  throw new UsageError(`${feature} needs a Pro or Team license key.
${licenseKey ? `This key was refused: ${check.reason}\n` : ''}
${PLANS}

Already have a key? Set AGENTRULES_LICENSE_KEY or pass --license <key>.`);
}

function audit(target) {
  const stat = fs.statSync(target, { throwIfNoEntry: false });
  if (!stat) throw new UsageError(`No such file or folder: ${target}`);
  if (!stat.isFile()) return core.auditWorkspace(target);

  const file = core.auditDocument(target, fs.readFileSync(target, 'utf8'));
  const total = (severity) => file.findings.filter((finding) => finding.severity === severity).length;
  return {
    scannedAt: new Date().toISOString(),
    rootDir: path.dirname(target),
    files: [file],
    workspaceFindings: [],
    summary: {
      filesScanned: 1,
      errors: total('error'),
      warnings: total('warning'),
      infos: total('info'),
      totalTokens: file.estimatedTokens,
    },
  };
}

function textReport({ rootDir, files, workspaceFindings, summary }) {
  const lines = [`AgentRules & MCP Guard ${core.VERSION}`];
  if (summary.filesScanned === 0) {
    lines.push(`No agent rules or MCP configuration found in ${rootDir}.`, `It looks for ${core.GUARDED_FILES.join(', ')}.`);
    return `${lines.join('\n')}\n`;
  }

  const findings = [...files.flatMap((file) => file.findings), ...workspaceFindings];
  for (const filePath of new Set(findings.map((finding) => finding.filePath))) {
    lines.push('', path.relative(rootDir, filePath) || filePath);
    const inFile = findings.filter((finding) => finding.filePath === filePath);
    for (const { line, column, severity, ruleId, message, fix } of inFile.sort((a, b) => a.line - b.line || a.column - b.column)) {
      const position = `${line + 1}:${column + 1}`;
      lines.push(`  ${position.padEnd(7)} ${severity.padEnd(8)} ${ruleId.padEnd(7)} ${message}${fix ? ` ${QUICK_FIX}` : ''}`);
    }
  }

  const checked = `${count(summary.filesScanned, 'file')} checked (~${summary.totalTokens} tokens)`;
  if (findings.length === 0) {
    lines.push(`${checked}, no problems found.`);
    return `${lines.join('\n')}\n`;
  }
  const levels = [
    summary.errors > 0 && count(summary.errors, 'error'),
    summary.warnings > 0 && count(summary.warnings, 'warning'),
    summary.infos > 0 && `${summary.infos} info`,
  ].filter(Boolean);
  lines.push('', `${checked}, ${count(findings.length, 'finding')}: ${levels.join(', ')}.`);
  if (findings.some((finding) => finding.fix)) {
    lines.push(`${QUICK_FIX}: one click in the free editor extension, ${core.INSTALL_URL}`);
  }
  return `${lines.join('\n')}\n`;
}

const REPORTS = {
  text: textReport,
  json: (result) => `${JSON.stringify(result, null, 2)}\n`,
  sarif: (result) => `${core.generateSarifReport(result)}\n`,
  markdown: core.generateMarkdownReport,
  html: core.generateHtmlReport,
};

function main() {
  const options = parseArguments(process.argv.slice(2));
  if (options.help) return console.log(HELP);
  if (options.version) return console.log(core.VERSION);

  const feature = licensedFeature(options);
  if (feature) requireLicense(feature, options.licenseKey);

  const result = audit(path.resolve(options.target ?? '.'));
  const { errors, warnings } = result.summary;

  if (options.lockfile) {
    const lock = core.generateMcpLockfile(result);
    fs.writeFileSync(options.lockfile, `${JSON.stringify(lock, null, 2)}\n`);
    console.error(`Wrote MCP lockfile to ${options.lockfile} (${count(Object.keys(lock.servers).length, 'server')}).`);
  }
  if (options.hook) {
    const hook = core.generatePreCommitHook(options.failOn === 'warning' ? 'warning' : 'error');
    fs.writeFileSync(options.hook, hook, { mode: 0o755 });
    console.error(`Wrote pre-commit hook to ${options.hook}.`);
  }

  const report = REPORTS[options.format](result);
  if (options.outFile) {
    fs.writeFileSync(options.outFile, report);
  } else {
    process.stdout.write(report);
    const isPerson = process.stdout.isTTY && !process.env.CI;
    if (options.format === 'text' && isPerson && !options.licenseKey) process.stdout.write(OFFER);
  }

  // Setting the code, rather than calling process.exit(), lets a long report reach a pipe in full.
  if (errors > 0 && options.failOn !== 'none') process.exitCode = 1;
  if (warnings > 0 && options.failOn === 'warning') process.exitCode = 1;
}

try {
  main();
} catch (error) {
  if (!(error instanceof UsageError) && !error.syscall) throw error;
  console.error(error.message);
  process.exitCode = 2;
}
