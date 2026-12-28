import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { writeDemoProject } from './helpers/demo.mjs';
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
    assert.equal(product.cli(['--version']).stdout.trim(), pkg.version);
  } finally {
    product.remove();
  }
  const emptyAudit = { rootDir: '.', files: [], workspaceFindings: [] };
  assert.equal(JSON.parse(core.generateSarifReport(emptyAudit)).runs[0].tool.driver.version, pkg.version);

  const mentioned = [...readme.matchAll(/agentrules-mcp-guard(?:-(\d+\.\d+\.\d+)\.(?:vsix|tgz)|#v(\d+\.\d+\.\d+))/g)].map(
    ([, file, tag]) => file ?? tag
  );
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

test('the README commands also work with npm 12, which refuses Git and web packages unless told otherwise', () => {
  const commands = readme.split('\n').filter((line) => /^\s*(?:- run: )?(?:npx|npm install) .*(?:\.tgz|github:)/.test(line));
  assert.equal(commands.length, 4, commands.join('\n'));
  for (const command of commands) {
    assert.match(command, command.includes('github:') ? /--allow-git=root / : /--allow-remote=root /);
  }
});

test('the sample at the top of the README is what the scanner really prints', () => {
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'agmg-readme-'));
  const product = installProduct();
  try {
    writeDemoProject(project);
    const { stdout } = product.cli(['.'], {}, project);
    const [, sample] = /```text\n(.*?)```/s.exec(readme);
    assert.equal(sample, stdout);
  } finally {
    product.remove();
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('the help link of every rule leads to its line in the README', () => {
  for (const { id, helpUri } of Object.values(core.RULE_CATALOG)) {
    const anchor = new URL(helpUri).hash.slice(1);
    const line = readme.split('\n').find((row) => row.includes(`<a name="${anchor}"></a>`));
    assert.ok(line?.includes(`\`${id}\``), helpUri);
  }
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
