import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';

const cliPath = path.resolve('bin/agentrules-guard.mjs');

test('CLI: audits clean workspace with exit 0 and dirty workspace with exit 1', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agmg-cli-'));
  try {
    fs.writeFileSync(path.join(tmp, 'AGENTS.md'), '# Clean\nUse strict TypeScript.\n');
    const cleanRun = spawnSync(process.execPath, [cliPath, '--format', 'json', tmp], { encoding: 'utf8' });
    assert.equal(cleanRun.status, 0);
    const parsed = JSON.parse(cleanRun.stdout);
    assert.equal(parsed.summary.filesScanned, 1);
    assert.equal(parsed.summary.errors, 0);

    // Inject hidden bidi char
    fs.writeFileSync(path.join(tmp, 'AGENTS.md'), '# Dirty\nSafe\u202Etext\n');
    const dirtyRun = spawnSync(process.execPath, [cliPath, tmp], { encoding: 'utf8' });
    assert.equal(dirtyRun.status, 1);
    assert.match(dirtyRun.stdout, /AR001/);

    // Pro feature without license exits with code 2
    const gatedRun = spawnSync(process.execPath, [cliPath, '--format', 'sarif', tmp], { encoding: 'utf8' });
    assert.equal(gatedRun.status, 2);
    assert.match(gatedRun.stderr, /Pro\/Team license required/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
