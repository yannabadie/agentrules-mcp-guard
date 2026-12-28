import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { installProduct, newKeyPair, newLicenseKey } from './helpers/product.mjs';

const keys = newKeyPair();
let product;

beforeEach(() => {
  product = installProduct(keys);
});

afterEach(() => product.remove());

/** Runs an editor command; returns the notification it shows. */
async function notification(command) {
  await product.vscode.__commands.get(`agentrulesGuard.${command}`)();
  return product.vscode.__calls.info.at(-1);
}

for (const [command, feature] of [
  ['exportSarif', 'SARIF export'],
  ['generateLockfile', 'The MCP lockfile'],
  ['generatePreCommit', 'The pre-commit hook'],
  ['exportReport', 'The audit report'],
]) {
  test(`${command} without a key says what it costs and how the key arrives`, async () => {
    const message = await notification(command);
    assert.ok(message.startsWith(`${feature} needs a Pro or Team license key.`), message);
    assert.match(message, /29 EUR for 1 person, 99 EUR for up to 10 people/);
    assert.match(message, /valid 1 year, no subscription/);
    assert.match(message, /right after the payment/);
  });
}

test('a refused key says why it was refused', async () => {
  product.secrets.set('agentrulesGuard.license', newLicenseKey(keys, { expiresAt: '2025-01-31T00:00:00Z' }));
  assert.match(await notification('exportSarif'), /This key was refused: License expired on 2025-01-31\./);
});

test('the license status without a key says what a key adds', async () => {
  const message = await notification('licenseStatus');
  assert.match(message, /^No license key yet\./);
  assert.match(message, /SARIF export, the pinned MCP lockfile, the pre-commit hook and audit reports/);
  assert.match(message, /29 EUR for 1 person/);
});

test('the license status with a valid key shows it instead of an offer', async () => {
  product.secrets.set('agentrulesGuard.license', newLicenseKey(keys));
  const message = await notification('licenseStatus');
  assert.match(message, /PRO license active/);
  assert.doesNotMatch(message, /EUR/);
});
