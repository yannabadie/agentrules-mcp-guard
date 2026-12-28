import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { installProduct, newKeyPair, newLicenseKey } from './helpers/product.mjs';

const core = createRequire(import.meta.url)('../dist/core.cjs');
const { version } = JSON.parse(fs.readFileSync('package.json', 'utf8'));

const CLEAN_RULES = '# Rules\nUse strict TypeScript.\n';
const HIDDEN_CHARACTER = '# Rules\nSafe\u202Etext\n';
const UNPINNED_SERVER = '{ "mcpServers": { "tool": { "command": "npx", "args": ["-y", "@example/tool"] } } }\n';

let project;
let product;

beforeEach(() => {
  project = fs.mkdtempSync(path.join(os.tmpdir(), 'agmg-cli-'));
  product = installProduct();
});

afterEach(() => {
  product.remove();
  fs.rmSync(project, { recursive: true, force: true });
});

const write = (name, content) => fs.writeFileSync(path.join(project, name), content);

/** Runs the CLI in a pseudo-terminal, as a person does; the other tests capture its output, as a script does. */
function inTerminal(args, env = {}) {
  const spawnInPty = 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))';
  return spawnSync('python3', ['-c', spawnInPty, process.execPath, product.cliPath, ...args], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, ...env },
  });
}

test('a clean project exits with 0 and says so', () => {
  write('AGENTS.md', CLEAN_RULES);
  const result = product.cli([project]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /1 file checked \(~\d+ tokens\), no problems found\./);
});

test('an error exits with 1', () => {
  write('AGENTS.md', HIDDEN_CHARACTER);
  assert.equal(product.cli([project]).status, 1);
});

test('problems are listed under their file, with position, level, rule and message', () => {
  write('AGENTS.md', HIDDEN_CHARACTER);
  write('mcp.json', UNPINNED_SERVER);
  const lines = product.cli([project]).stdout.split('\n');
  const rules = lines.indexOf('AGENTS.md');
  const servers = lines.indexOf('mcp.json');
  assert.match(lines[rules + 1], /^ +2:5 +error +AR001 +Hidden Unicode bidirectional/);
  assert.match(lines[servers + 1], /^ +1:\d+ +warning +MCP003 +Unpinned npx package "@example\/tool"/);
});

test('the last lines count the findings and tell which ones the editor fixes in one click', () => {
  write('AGENTS.md', HIDDEN_CHARACTER);
  write('mcp.json', UNPINNED_SERVER);
  const { stdout } = product.cli([project]);
  assert.match(stdout, /AR001 .*\[quick fix\]$/m);
  assert.doesNotMatch(stdout, /MCP003 .*\[quick fix\]/);
  assert.match(stdout, /^2 files checked \(~\d+ tokens\), 2 findings: 1 error, 1 warning\.$/m);
  assert.match(stdout, /^\[quick fix\]: .*free.*https:\/\/github\.com\/yannabadie\/agentrules-mcp-guard#install$/m);
});

test('quick fixes are not mentioned when no problem has one', () => {
  write('mcp.json', UNPINNED_SERVER);
  assert.doesNotMatch(product.cli([project]).stdout, /quick fix/);
});

test('a folder with nothing to check says which files it looks for, and it really checks them all', () => {
  const { status, stdout } = product.cli([project]);
  assert.equal(status, 0);
  assert.match(stdout, /No agent rules or MCP configuration found/);
  for (const name of core.GUARDED_FILES) {
    assert.ok(stdout.includes(name), name);
    assert.notEqual(core.classifyFile(`/repo/${name.replace('*', 'example')}`), 'unknown', name);
  }
});

test('a wrong path is reported in one line, not as a crash', () => {
  const result = product.cli([path.join(project, 'missing')]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /^No such file or folder: .*missing\n$/);
});

test('an option can be written --name=value', () => {
  write('mcp.json', UNPINNED_SERVER);
  assert.equal(product.cli(['--fail-on=warning', project]).status, 1);
  assert.equal(JSON.parse(product.cli(['--format=json', project]).stdout).summary.warnings, 1);
});

test('a mistyped option stops the run: a check that silently passes would be worse', () => {
  write('mcp.json', UNPINNED_SERVER);
  for (const [args, message] of [
    [['--fail-onn', 'warning'], /Unknown option: --fail-onn/],
    [['--fail-on', 'warnings'], /--fail-on must be one of: error, warning, none/],
    [['--format', 'xml'], /--format must be one of: text, json, sarif, markdown, html/],
    [['--out'], /--out needs a value/],
    [['second-folder'], /Only one folder or file/],
  ]) {
    const result = product.cli([project, ...args]);
    assert.equal(result.status, 2, args.join(' '));
    assert.match(result.stderr, message);
    assert.match(result.stderr, /--help/);
  }
});

test('--version prints the version alone', () => {
  assert.equal(product.cli(['--version']).stdout, `${version}\n`);
});

test('--help separates what is free from what a license adds', () => {
  const { stdout } = product.cli(['--help']);
  const [free, licensed] = stdout.split(/^With a Pro or Team license key/m);
  assert.match(free, /--fail-on/);
  assert.match(licensed, /sarif/i);
  assert.match(licensed, /--lockfile/);
  assert.match(licensed, /--init-hook/);
});

for (const [args, feature] of [
  [['--format', 'sarif'], 'SARIF export'],
  [['--format', 'html'], 'The audit report'],
  [['--format', 'markdown'], 'The audit report'],
  [['--lockfile'], 'The MCP lockfile'],
  [['--init-hook'], 'The pre-commit hook'],
]) {
  test(`${args.join(' ')} without a key says what it costs and how the key arrives`, () => {
    const { status, stdout, stderr } = product.cli([project, ...args]);
    assert.equal(status, 2);
    assert.equal(stdout, '');
    assert.ok(stderr.startsWith(`${feature} needs a Pro or Team license key.\n`), stderr);
    assert.match(stderr, /Pro +29 EUR.*1 person/);
    assert.match(stderr, /Team +99 EUR.*up to 10 people/);
    assert.match(stderr, /valid 1 year.*no subscription/s);
    assert.match(stderr, /right after the payment/);
    assert.match(stderr, /AGENTRULES_LICENSE_KEY/);
    assert.deepEqual(fs.readdirSync(project), [], 'nothing may be written');
  });
}

test('a refused key says why it was refused', () => {
  const keys = newKeyPair();
  product.remove();
  product = installProduct(keys);
  const expired = newLicenseKey(keys, { expiresAt: '2025-01-31T00:00:00Z' });
  const { status, stderr } = product.cli([project, '--format', 'sarif'], { AGENTRULES_LICENSE_KEY: expired });
  assert.equal(status, 2);
  assert.match(stderr, /This key was refused: License expired on 2025-01-31\./);
});

test('with a key, --lockfile before the folder writes the default file', () => {
  const keys = newKeyPair();
  product.remove();
  product = installProduct(keys);
  write('mcp.json', UNPINNED_SERVER);
  const env = { AGENTRULES_LICENSE_KEY: newLicenseKey(keys) };
  const result = product.cli(['--lockfile', '.'], env, project);
  assert.equal(result.status, 0, result.stderr);
  const lock = JSON.parse(fs.readFileSync(path.join(project, 'mcp-guard.lock.json'), 'utf8'));
  assert.deepEqual(Object.keys(lock.servers), ['tool']);
});

test('a report sent to a file or a pipe is never mixed with progress messages', () => {
  const keys = newKeyPair();
  product.remove();
  product = installProduct(keys);
  write('mcp.json', UNPINNED_SERVER);
  const args = ['--format', 'sarif', '--lockfile', 'servers.json', '--init-hook', 'hook.sh', '.'];
  const { stdout, stderr } = product.cli(args, { AGENTRULES_LICENSE_KEY: newLicenseKey(keys) }, project);
  assert.equal(JSON.parse(stdout).version, '2.1.0');
  assert.match(stderr, /Wrote MCP lockfile to servers\.json \(1 server\)\./);
  assert.match(stderr, /Wrote pre-commit hook to hook\.sh\./);
});

test('the paid plan is mentioned to a person at a terminal, never in scripts, in CI or to a customer', () => {
  write('AGENTS.md', CLEAN_RULES);
  const offer = /https:\/\/github\.com\/yannabadie\/agentrules-mcp-guard#pro-and-team-licenses/;
  const person = inTerminal([project]);
  assert.equal(person.status, 0, person.stderr);
  assert.match(person.stdout, offer);

  assert.doesNotMatch(product.cli([project]).stdout, offer, 'captured output');
  assert.doesNotMatch(inTerminal([project], { CI: 'true' }).stdout, offer, 'CI');
  assert.doesNotMatch(inTerminal([project], { AGENTRULES_LICENSE_KEY: 'AGMG1.a.b' }).stdout, offer, 'customer');
  assert.doesNotMatch(inTerminal(['--format', 'json', project]).stdout, offer, 'JSON');
});
