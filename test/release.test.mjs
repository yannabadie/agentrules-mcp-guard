import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { installProduct } from './helpers/product.mjs';

const require = createRequire(import.meta.url);
const core = require('../dist/core.cjs');
const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const lock = JSON.parse(fs.readFileSync('package-lock.json', 'utf8'));
const readme = fs.readFileSync('README.md', 'utf8');
const settings = pkg.contributes.configuration.properties;

const STRIPE_LINK = /^https:\/\/buy\.stripe\.com\/[A-Za-z0-9]{20,}$/;

test('every place where a buyer can click opens the same two live Stripe links', async () => {
  const links = { pro: core.CHECKOUT_PRO_URL, team: core.CHECKOUT_TEAM_URL };
  assert.match(links.pro, STRIPE_LINK);
  assert.match(links.team, STRIPE_LINK);
  assert.notEqual(links.pro, links.team);

  assert.equal(settings['agentrulesGuard.checkoutProUrl'].default, links.pro);
  assert.equal(settings['agentrulesGuard.checkoutTeamUrl'].default, links.team);
  assert.ok(readme.includes(`(${links.pro})`) && readme.includes(`(${links.team})`), 'README');

  const product = installProduct();
  try {
    const refused = product.cli(['--format', 'sarif', '.']);
    assert.equal(refused.status, 2);
    assert.ok(refused.stderr.includes(links.pro) && refused.stderr.includes(links.team), refused.stderr);

    for (const [button, link] of [['Get Pro (29 EUR)', links.pro], ['Get Team (99 EUR)', links.team]]) {
      product.vscode.__pick = button;
      await product.vscode.__commands.get('agentrulesGuard.licenseStatus')();
      assert.equal(product.vscode.__calls.opened.at(-1), link, button);
    }
  } finally {
    product.remove();
  }
});

test('a scanned project cannot send buyers to another checkout page', () => {
  // VS Code ignores workspace settings for "application" scope: only the user can change these.
  assert.equal(settings['agentrulesGuard.checkoutProUrl'].scope, 'application');
  assert.equal(settings['agentrulesGuard.checkoutTeamUrl'].scope, 'application');
});

test('the package, the lock file, the CLI, the SARIF report and the README show one version', () => {
  assert.equal(lock.version, pkg.version);
  assert.equal(lock.packages[''].version, pkg.version);
  assert.equal(core.VERSION, pkg.version);

  const product = installProduct();
  try {
    assert.match(product.cli(['--help']).stdout, new RegExp(`CLI v${pkg.version.replaceAll('.', '\\.')}\\b`));
  } finally {
    product.remove();
  }
  const emptyAudit = { rootDir: '.', files: [], workspaceFindings: [] };
  assert.equal(JSON.parse(core.generateSarifReport(emptyAudit)).runs[0].tool.driver.version, pkg.version);

  const mentioned = [...readme.matchAll(/agentrules-mcp-guard-(\d+\.\d+\.\d+)\.(?:vsix|tgz)/g)].map((match) => match[1]);
  assert.ok(mentioned.length > 0);
  assert.deepEqual([...new Set(mentioned)], [pkg.version]);
});

test('the pre-commit hook runs this exact release, never an npm name that anyone could register', () => {
  const hook = core.generatePreCommitHook('error');
  const release = `https://github.com/yannabadie/agentrules-mcp-guard/releases/download/v${pkg.version}/agentrules-mcp-guard-${pkg.version}.tgz`;
  assert.ok(hook.includes(`npx --yes --allow-remote=root "${release}" --fail-on error .`), hook);
  assert.doesNotMatch(hook, /npx --yes agentrules-mcp-guard/);
  assert.equal(spawnSync('sh', ['-n'], { input: hook }).status, 0, 'the hook must be valid shell');
});

test('the README commands also work with npm 12, which refuses packages given by address unless told otherwise', () => {
  const commands = readme.split('\n').filter((line) => /\b(?:npx|npm install)\b.*\.tgz/.test(line));
  assert.ok(commands.length >= 2);
  for (const command of commands) assert.match(command, /--allow-remote=root /);
});

test('the command-line package contains what it needs to run, and nothing internal', () => {
  const packed = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { encoding: 'utf8' });
  assert.equal(packed.status, 0, packed.stderr);
  const report = JSON.parse(packed.stdout);
  const [{ files }] = Array.isArray(report) ? report : Object.values(report);
  assert.deepEqual(files.map((file) => file.path).sort(), [
    'LICENSE',
    'README.md',
    'bin/agentrules-guard.mjs',
    'dist/core.cjs',
    'package.json',
  ]);
});
