import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

function run(command, args, { cwd = '.', env = {} } = {}) {
  return spawnSync(command, args, { cwd, encoding: 'utf8', env: { ...process.env, ...env } });
}

/** A Git repository with exactly the files Git keeps for this folder: whatever .gitignore excludes stays out. */
function copyAsGitRepository(target) {
  const listed = run('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard']);
  assert.equal(listed.status, 0, listed.stderr);
  for (const file of listed.stdout.split('\0').filter((name) => name && fs.existsSync(name))) {
    fs.mkdirSync(path.join(target, path.dirname(file)), { recursive: true });
    fs.copyFileSync(file, path.join(target, file));
  }
  for (const args of [
    ['init', '--quiet'],
    ['add', '--all'],
    ['-c', 'user.name=test', '-c', 'user.email=test@example.com', 'commit', '--quiet', '--message', 'test'],
  ]) {
    const done = run('git', args, { cwd: target });
    assert.equal(done.status, 0, done.stderr);
  }
}

test('npx runs the scanner straight from the Git repository, with nothing to build or download', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agmg-git-'));
  try {
    const repository = path.join(tmp, 'repository');
    copyAsGitRepository(repository);

    const project = path.join(tmp, 'project');
    fs.mkdirSync(project);
    fs.writeFileSync(path.join(project, 'AGENTS.md'), '# Rules\nSafe\u202Etext\n');

    const npx = run('npx', ['--yes', '--allow-git=root', `git+${pathToFileURL(repository)}`, '.'], {
      cwd: project,
      env: {
        npm_config_cache: path.join(tmp, 'npm-cache'),
        npm_config_registry: 'http://127.0.0.1:9', // nobody answers here: a needed download fails the test
        npm_config_fetch_retries: '0',
        npm_config_update_notifier: 'false',
      },
    });
    // A crash also exits with 1, so the finding itself is the proof that the scanner ran.
    assert.ok(npx.stdout.includes('AR001'), `the scanner did not run (npx exit ${npx.status}):\n${npx.stderr}`);
    assert.equal(npx.status, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
