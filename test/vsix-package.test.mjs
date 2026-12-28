import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';

const core = createRequire(import.meta.url)('../dist/core.cjs');
const { version } = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const vsixPath = path.resolve(`agentrules-mcp-guard-${version}.vsix`);

test('VSIX package archive is valid, self-contained, and under 250 KB', () => {
  assert.ok(fs.existsSync(vsixPath), `Expected ${path.basename(vsixPath)} to exist (run npm run package)`);
  const stats = fs.statSync(vsixPath);
  assert.ok(stats.size > 5_000 && stats.size < 250_000, `Unexpected VSIX size: ${stats.size} bytes`);

  const list = spawnSync('unzip', ['-l', vsixPath], { encoding: 'utf8' });
  assert.equal(list.status, 0, 'unzip -l must succeed on valid VSIX zip');
  assert.match(list.stdout, /extension\/dist\/extension\.js/);
  assert.match(list.stdout, /extension\/media\/icon\.png/);
  assert.match(list.stdout, /extension\/package\.json/);
  assert.match(list.stdout, /extension\/readme\.md/);
  assert.doesNotMatch(list.stdout, /node_modules\/|worker\/|test\/|examples\/|audit-report|LAUNCH_KIT|DISTRIBUTION_LOG/i);
});

test('the packaged extension carries the production public key and the live payment links', () => {
  const read = (file) => spawnSync('unzip', ['-p', vsixPath, file], { encoding: 'utf8' }).stdout;
  const bundle = read('extension/dist/extension.js');
  assert.ok(bundle.includes(core.DEFAULT_PUBLIC_KEY_PEM.split('\n')[1]));
  for (const link of [core.CHECKOUT_PRO_URL, core.CHECKOUT_TEAM_URL]) {
    assert.ok(bundle.includes(link), `extension.js: ${link}`);
    assert.ok(read('extension/package.json').includes(link), `package.json: ${link}`);
  }
});
