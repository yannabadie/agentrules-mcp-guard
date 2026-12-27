import * as fs from 'node:fs';
import * as esbuild from 'esbuild';

const { version } = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const define = { __AGMG_VERSION__: JSON.stringify(version) };

async function build() {
  // 1. VS Code / Open VSX extension bundle
  await esbuild.build({
    entryPoints: ['src/extension.ts'],
    bundle: true,
    outfile: 'dist/extension.js',
    external: ['vscode'],
    format: 'cjs',
    platform: 'node',
    target: 'node18',
    sourcemap: false,
    minify: true,
    define,
  });

  // 2. Shared core bundle for zero-dependency CLI & unit tests
  await esbuild.build({
    entryPoints: ['src/core/index.ts'],
    bundle: true,
    outfile: 'dist/core.cjs',
    format: 'cjs',
    platform: 'node',
    target: 'node18',
    sourcemap: false,
    minify: false,
    define,
  });

  console.log('Built dist/extension.js and dist/core.cjs');
}

build().catch((err) => {
  console.error(err);
  process.exit(1);
});
