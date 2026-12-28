import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..', '..');

/** Base64 body of the public key embedded in the shipped bundles. */
export function embeddedPublicKeyBase64() {
  const core = require(path.join(ROOT, 'dist', 'core.cjs'));
  return core.DEFAULT_PUBLIC_KEY_PEM.split('\n')[1];
}

/** Throwaway Ed25519 pair, in the two encodings the Worker and the product use. */
export function newKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyBase64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    privateKeyPkcs8Base64: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
  };
}

/** A license key signed with a throwaway pair: only a product installed with that pair accepts it. */
export function newLicenseKey({ privateKeyPkcs8Base64 }, payload = {}) {
  const { signLicense } = require(path.join(ROOT, 'dist', 'core.cjs'));
  const privateKey = crypto.createPrivateKey({
    key: Buffer.from(privateKeyPkcs8Base64, 'base64'),
    type: 'pkcs8',
    format: 'der',
  });
  return signLicense(
    {
      tier: 'pro',
      seats: 1,
      licenseId: 'lic_test',
      issuedAt: '2024-01-31T00:00:00Z',
      expiresAt: '2099-01-31T00:00:00Z',
      ...payload,
    },
    privateKey.export({ type: 'pkcs8', format: 'pem' })
  );
}

const VSCODE_STUB = `
const calls = { info: [], error: [], opened: [] };
const commands = new Map();
const disposable = { dispose() {} };
module.exports = {
  __calls: calls,
  __commands: commands,
  __input: undefined,
  __pick: undefined,
  StatusBarAlignment: { Right: 2 },
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  CodeActionKind: { QuickFix: 'quickfix' },
  Uri: { parse: (value) => ({ toString: () => value }), file: (value) => ({ fsPath: value, toString: () => value }) },
  env: { openExternal: async (uri) => { calls.opened.push(uri.toString()); return true; } },
  languages: {
    createDiagnosticCollection: () => ({ set() {}, delete() {}, clear() {}, dispose() {} }),
    registerCodeActionsProvider: () => disposable,
  },
  commands: {
    registerCommand: (id, run) => { commands.set(id, run); return disposable; },
    executeCommand: (id, ...args) => commands.get(id)(...args),
  },
  window: {
    activeTextEditor: undefined,
    createStatusBarItem: () => ({ show() {}, hide() {}, dispose() {} }),
    onDidChangeActiveTextEditor: () => disposable,
    showInputBox: async () => module.exports.__input,
    showInformationMessage: async (message) => { calls.info.push(message); return module.exports.__pick; },
    showErrorMessage: async (message) => { calls.error.push(message); },
    showWarningMessage: async () => undefined,
  },
  workspace: {
    textDocuments: [],
    workspaceFolders: undefined,
    getConfiguration: () => ({ get: (_key, fallback) => fallback }),
    onDidOpenTextDocument: () => disposable,
    onDidChangeTextDocument: () => disposable,
    onDidSaveTextDocument: () => disposable,
  },
};
`;

/**
 * Copies the real built CLI and extension into a temporary folder.
 *
 * The shipped product deliberately has no way to override its public key, so
 * when `publicKeyBase64` is given the copy gets that key instead of the
 * production one. Everything else is byte-for-byte what customers run.
 */
export function installProduct({ publicKeyBase64 } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agmg-product-'));
  for (const sub of ['bin', 'dist', 'node_modules/vscode']) fs.mkdirSync(path.join(dir, sub), { recursive: true });
  fs.copyFileSync(path.join(ROOT, 'bin', 'agentrules-guard.mjs'), path.join(dir, 'bin', 'agentrules-guard.mjs'));
  fs.writeFileSync(path.join(dir, 'node_modules', 'vscode', 'index.js'), VSCODE_STUB);

  const embedded = embeddedPublicKeyBase64();
  for (const file of ['core.cjs', 'extension.js']) {
    const source = fs.readFileSync(path.join(ROOT, 'dist', file), 'utf8');
    if (source.split(embedded).length !== 2) {
      throw new Error(`${file} should embed the public key exactly once`);
    }
    fs.writeFileSync(path.join(dir, 'dist', file), publicKeyBase64 ? source.replace(embedded, publicKeyBase64) : source);
  }

  const vscode = require(path.join(dir, 'node_modules', 'vscode', 'index.js'));
  const secrets = new Map();
  require(path.join(dir, 'dist', 'extension.js')).activate({
    subscriptions: [],
    secrets: { get: async (key) => secrets.get(key), store: async (key, value) => void secrets.set(key, value) },
  });

  const cliPath = path.join(dir, 'bin', 'agentrules-guard.mjs');
  return {
    dir,
    vscode,
    secrets,
    cliPath,
    /** Runs the CLI as a customer would; returns { status, stdout, stderr }. */
    cli(args, env = {}, cwd = undefined) {
      return spawnSync(process.execPath, [cliPath, ...args], {
        cwd,
        encoding: 'utf8',
        env: { PATH: process.env.PATH, ...env },
      });
    },
    /** Pastes a key in "Activate Pro / Team License Key"; returns the messages shown. */
    async activateInEditor(licenseKey) {
      vscode.__input = licenseKey;
      await vscode.__commands.get('agentrulesGuard.activateLicense')();
      return { info: vscode.__calls.info.at(-1), error: vscode.__calls.error.at(-1) };
    },
    remove: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}
