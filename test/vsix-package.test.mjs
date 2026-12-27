import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';

test('VSIX package archive is valid, self-contained, and under 250 KB', () => {
  const vsixPath = path.resolve('agentrules-mcp-guard-1.0.0.vsix');
  assert.ok(fs.existsSync(vsixPath), 'Expected agentrules-mcp-guard-1.0.0.vsix to exist (run npm run package)');
  const stats = fs.statSync(vsixPath);
  assert.ok(stats.size > 5_000 && stats.size < 250_000, `Unexpected VSIX size: ${stats.size} bytes`);

  const list = spawnSync('unzip', ['-l', vsixPath], { encoding: 'utf8' });
  assert.equal(list.status, 0, 'unzip -l must succeed on valid VSIX zip');
  assert.match(list.stdout, /extension\/dist\/extension\.js/);
  assert.match(list.stdout, /extension\/media\/icon\.png/);
  assert.match(list.stdout, /extension\/package\.json/);
  assert.match(list.stdout, /extension\/readme\.md/);
  assert.doesNotMatch(list.stdout, /node_modules\//);
});
