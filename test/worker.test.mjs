import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import worker from '../worker/src/index.mjs';
import { installProduct, newKeyPair } from './helpers/product.mjs';

const ORIGIN = 'https://license.example.test';
const WEBHOOK_SECRET = 'whsec_unit_test_only';
const PRO_LINK = 'plink_test_pro';
const TEAM_LINK = 'plink_test_team';
const STRIPE_IP = '3.18.12.63';
const PURCHASED_AT = Math.floor(Date.now() / 1000);
const LICENSE_PATTERN = /AGMG1\.[\w-]+\.[\w-]+/;

/** In-memory stand-in for a Workers KV namespace. */
class MemoryKv {
  entries = new Map();
  reads = [];
  async get(key, options) {
    this.reads.push(key);
    const value = this.entries.get(key)?.value ?? null;
    return value !== null && options?.type === 'json' ? JSON.parse(value) : value;
  }
  async put(key, value, options = {}) {
    this.entries.set(key, { value, options });
  }
  licenses() {
    return [...this.entries.keys()].filter((key) => key.startsWith('license:'));
  }
}

const keys = newKeyPair();
const realFetch = globalThis.fetch;
let env;
let publishedIps;
let ipListRequests;

beforeEach(() => {
  env = {
    LICENSES: new MemoryKv(),
    STRIPE_WEBHOOK_SECRET: WEBHOOK_SECRET,
    LICENSE_SIGNING_PRIVATE_KEY_PKCS8_B64: keys.privateKeyPkcs8Base64,
    PRO_PAYMENT_LINK_ID: PRO_LINK,
    TEAM_PAYMENT_LINK_ID: TEAM_LINK,
  };
  publishedIps = [STRIPE_IP, '54.187.216.72'];
  ipListRequests = 0;
  // Only external call the Worker makes: Stripe's published list of webhook addresses.
  globalThis.fetch = async (url) => {
    assert.equal(String(url), 'https://stripe.com/files/ips/ips_webhooks.txt');
    ipListRequests += 1;
    if (!publishedIps) return new Response('unavailable', { status: 500 });
    return new Response(publishedIps.join('\n') + '\n');
  };
});

afterEach(() => {
  globalThis.fetch = realFetch;
});

function newSessionId() {
  return `cs_live_${crypto.randomBytes(24).toString('hex')}`;
}

function checkoutEvent({ type = 'checkout.session.completed', created = PURCHASED_AT, ...session } = {}) {
  return {
    id: `evt_${crypto.randomBytes(8).toString('hex')}`,
    object: 'event',
    type,
    created,
    livemode: true,
    data: {
      object: {
        id: newSessionId(),
        object: 'checkout.session',
        livemode: true,
        mode: 'payment',
        status: 'complete',
        payment_status: 'paid',
        payment_link: PRO_LINK,
        amount_total: 2900,
        currency: 'eur',
        customer_details: { email: 'buyer@example.test' },
        ...session,
      },
    },
  };
}

function hmac(secret, timestamp, body) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex');
}

function sign(body, { secret = WEBHOOK_SECRET, timestamp = Math.floor(Date.now() / 1000) } = {}) {
  return `t=${timestamp},v1=${hmac(secret, timestamp, body)}`;
}

function deliver(event, { signature, ip = STRIPE_IP, body = JSON.stringify(event) } = {}) {
  const headers = { 'content-type': 'application/json', 'cf-connecting-ip': ip };
  const header = signature === undefined ? sign(body) : signature;
  if (header !== null) headers['stripe-signature'] = header;
  return worker.fetch(new Request(`${ORIGIN}/webhook/stripe`, { method: 'POST', headers, body }), env);
}

function claim(sessionId, extra = '') {
  return worker.fetch(new Request(`${ORIGIN}/claim?session_id=${encodeURIComponent(sessionId)}${extra}`), env);
}

/** Delivers the event, opens the claim page as the buyer, returns the key shown there. */
async function purchasedKey(event) {
  assert.equal((await deliver(event)).status, 200);
  const page = await (await claim(event.data.object.id)).text();
  const key = page.match(LICENSE_PATTERN)?.[0];
  assert.ok(key, 'the claim page should show the key');
  return key;
}

/** No key anywhere: neither stored for the claim page nor sent back in the reply. */
async function assertNothingIssued(response) {
  assert.doesNotMatch(await response.text(), LICENSE_PATTERN);
  assert.deepEqual(env.LICENSES.licenses(), []);
}

for (const { tier, link, seats, amount } of [
  { tier: 'pro', link: PRO_LINK, seats: 1, amount: 2900 },
  { tier: 'team', link: TEAM_LINK, seats: 10, amount: 9900 },
]) {
  test(`a paid ${tier} checkout delivers a key that the CLI and the extension accept`, async () => {
    const licenseKey = await purchasedKey(checkoutEvent({ payment_link: link, amount_total: amount }));

    const product = installProduct({ publicKeyBase64: keys.publicKeyBase64 });
    const project = fs.mkdtempSync(path.join(os.tmpdir(), 'agmg-buyer-'));
    try {
      fs.writeFileSync(path.join(project, 'AGENTS.md'), '# Rules\nUse strict TypeScript.\n');
      const sarif = product.cli(['--format', 'sarif', project], { AGENTRULES_LICENSE_KEY: licenseKey });
      assert.equal(sarif.status, 0, sarif.stderr);
      assert.equal(JSON.parse(sarif.stdout).version, '2.1.0');

      const shown = await product.activateInEditor(licenseKey);
      assert.match(shown.info, new RegExp(`^License activated: ${tier.toUpperCase()} \\(${seats} seat`));
      assert.equal(product.secrets.get('agentrulesGuard.license'), licenseKey);
    } finally {
      product.remove();
      fs.rmSync(project, { recursive: true, force: true });
    }
  });
}

test('the license runs for one calendar year from the purchase', async () => {
  const created = Date.UTC(2026, 11, 27, 20, 0, 0) / 1000;
  const key = await purchasedKey(checkoutEvent({ created }));
  const payload = JSON.parse(Buffer.from(key.split('.')[1], 'base64url').toString('utf8'));
  assert.equal(payload.issuedAt, '2026-12-27T20:00:00.000Z');
  assert.equal(payload.expiresAt, '2027-12-27T20:00:00.000Z');
});

test('the key carries neither the buyer e-mail nor the private claim address', async () => {
  const event = checkoutEvent();
  const key = await purchasedKey(event);
  const payload = Buffer.from(key.split('.')[1], 'base64url').toString('utf8');
  assert.doesNotMatch(payload, /buyer@example\.test/);
  assert.ok(!payload.includes(event.data.object.id));
});

test('an invalid signature is rejected with 401 and issues nothing', async () => {
  const event = checkoutEvent();
  const body = JSON.stringify(event);
  const attempts = {
    'no header': null,
    'garbage header': 'hello',
    'other secret': sign(body, { secret: 'whsec_fake_other' }),
    'signature of another body': sign('{}'),
    'non-hex signature': `t=${Math.floor(Date.now() / 1000)},v1=${'z'.repeat(64)}`,
  };
  for (const [label, signature] of Object.entries(attempts)) {
    const response = await deliver(event, { signature });
    assert.equal(response.status, 401, label);
    await assertNothingIssued(response);
  }
});

test('without a webhook secret nothing can be validated, not even a call signed with an empty one', async () => {
  for (const missing of [undefined, '', '  \n']) {
    env.STRIPE_WEBHOOK_SECRET = missing;
    const body = JSON.stringify(checkoutEvent());
    const response = await deliver(null, { body, signature: sign(body, { secret: (missing ?? '').trim() }) });
    assert.equal(response.status, 503);
    await assertNothingIssued(response);
  }
});

test('a captured request cannot be replayed after five minutes', async () => {
  const event = checkoutEvent();
  const timestamp = Math.floor(Date.now() / 1000) - 301;
  const signature = sign(JSON.stringify(event), { timestamp });
  const response = await deliver(event, { signature });
  assert.equal(response.status, 401);
  await assertNothingIssued(response);
});

test('a delivery signed with both the old and the new secret passes during a rotation', async () => {
  const event = checkoutEvent();
  const body = JSON.stringify(event);
  const t = Math.floor(Date.now() / 1000);
  const signature = `t=${t},v1=${hmac(WEBHOOK_SECRET, t, body)},v1=${hmac('whsec_fake_other', t, body)}`;
  assert.equal((await deliver(event, { signature })).status, 200);
  assert.equal(env.LICENSES.licenses().length, 1);
});

test('sales of other products on the same Stripe account issue nothing', async () => {
  const foreign = [
    { payment_link: 'plink_other_product', amount_total: 2900 },
    { payment_link: 'plink_other_product', amount_total: 49000 },
    { payment_link: null, amount_total: 9900 },
  ];
  for (const session of foreign) {
    const response = await deliver(checkoutEvent(session));
    assert.equal(response.status, 200, 'Stripe must not retry a sale that is not ours');
    await assertNothingIssued(response);
  }
});

test('no key is issued while the payment links are not configured', async () => {
  delete env.PRO_PAYMENT_LINK_ID;
  delete env.TEAM_PAYMENT_LINK_ID;
  await assertNothingIssued(await deliver(checkoutEvent({ payment_link: undefined })));
});

test('a delayed payment gets its key only once the money has arrived', async () => {
  const event = checkoutEvent({ payment_status: 'unpaid' });
  const waiting = await deliver(event);
  assert.equal(waiting.status, 200);
  await assertNothingIssued(waiting);

  const paid = checkoutEvent({ type: 'checkout.session.async_payment_succeeded', id: event.data.object.id });
  assert.equal((await deliver(paid)).status, 200);
  assert.equal(env.LICENSES.licenses().length, 1);
});

test('a repeated delivery never extends or replaces the first license', async () => {
  const event = checkoutEvent();
  const first = await purchasedKey(event);
  const again = await purchasedKey(checkoutEvent({ id: event.data.object.id, created: PURCHASED_AT + 86_400 }));
  assert.equal(again, first);
});

test('the reply stored by Stripe does not contain the key', async () => {
  const reply = await (await deliver(checkoutEvent())).text();
  assert.doesNotMatch(reply, LICENSE_PATTERN);
});

test('the key stays available for the whole license, then disappears', async () => {
  await deliver(checkoutEvent());
  const [entry] = env.LICENSES.licenses().map((key) => env.LICENSES.entries.get(key));
  assert.equal(entry.options.expirationTtl, 400 * 86_400);
});

test('a correctly signed call from outside Stripe is refused', async () => {
  const response = await deliver(checkoutEvent(), { ip: '203.0.113.7' });
  assert.equal(response.status, 403);
  await assertNothingIssued(response);
});

test('the Stripe address list is fetched once, then read from KV for 24 hours', async () => {
  await deliver(checkoutEvent());
  await deliver(checkoutEvent());
  assert.equal(ipListRequests, 1);
  assert.equal(env.LICENSES.entries.get('meta:stripe-webhook-ips').options.expirationTtl, 86_400);
});

test('an address Stripe has just published is accepted despite the cached list', async () => {
  await deliver(checkoutEvent());
  publishedIps.push('198.51.100.9');
  assert.equal((await deliver(checkoutEvent(), { ip: '198.51.100.9' })).status, 200);
  assert.equal(env.LICENSES.licenses().length, 2);
});

test('if the Stripe address list cannot be read, Stripe is asked to retry later', async () => {
  publishedIps = null;
  const response = await deliver(checkoutEvent());
  assert.equal(response.status, 503);
  await assertNothingIssued(response);
});

test('an unsigned call never makes the Worker contact Stripe', async () => {
  const response = await deliver(checkoutEvent(), { signature: null, ip: '203.0.113.7' });
  assert.equal(response.status, 401);
  assert.equal(ipListRequests, 0);
});

test('the buyer who arrives before the webhook gets a page that checks again by itself', async () => {
  const sessionId = newSessionId();
  const response = await claim(sessionId);
  assert.equal(response.status, 202);
  assert.equal(response.headers.get('refresh'), `5;url=/claim?session_id=${sessionId}&attempt=1`);
});

test('the waiting page stops after three minutes and says what to do', async () => {
  const response = await claim(newSessionId(), '&attempt=36');
  assert.equal(response.status, 404);
  assert.equal(response.headers.get('refresh'), null);
  assert.match(await response.text(), /receipt/i);
});

test('the claim page is private: not cached, not indexed, no referrer, no framing', async () => {
  const event = checkoutEvent();
  await deliver(event);
  const response = await claim(event.data.object.id);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('x-robots-tag'), 'noindex, nofollow');
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  assert.match(response.headers.get('content-security-policy'), /default-src 'none'.*frame-ancestors 'none'/);
});

test('a malformed session id is refused without touching storage', async () => {
  for (const value of ['', 'cs_live_short', '"><script>alert(1)</script>', '../meta:stripe-webhook-ips']) {
    const response = await claim(value);
    assert.equal(response.status, 400, value);
    assert.doesNotMatch(await response.text(), /<script>alert/);
  }
  assert.deepEqual(env.LICENSES.reads, []);
});

test('health proves which public key the deployed private key belongs to, and leaks no secret', async () => {
  const response = await worker.fetch(new Request(`${ORIGIN}/health`), env);
  assert.equal(response.status, 200);
  const text = await response.text();
  const health = JSON.parse(text);
  assert.equal(health.status, 'ok');
  assert.equal(health.publicKey, keys.publicKeyBase64);

  const publicKey = crypto.createPublicKey({ key: Buffer.from(health.publicKey, 'base64'), type: 'spki', format: 'der' });
  const signature = Buffer.from(health.proof.signature, 'base64url');
  assert.ok(crypto.verify(null, Buffer.from(health.proof.message), publicKey, signature));
  assert.ok(!health.proof.message.startsWith('AGMG1.'), 'the proof must never double as a license');

  assert.ok(!text.includes(WEBHOOK_SECRET));
  assert.ok(!text.includes(keys.privateKeyPkcs8Base64));
});

test('health turns 503 as soon as one part needed to deliver a key is missing', async () => {
  for (const name of [
    'LICENSES',
    'STRIPE_WEBHOOK_SECRET',
    'LICENSE_SIGNING_PRIVATE_KEY_PKCS8_B64',
    'PRO_PAYMENT_LINK_ID',
    'TEAM_PAYMENT_LINK_ID',
  ]) {
    const response = await worker.fetch(new Request(`${ORIGIN}/health`), { ...env, [name]: undefined });
    assert.equal(response.status, 503, name);
  }
});

test('only the documented routes and methods answer', async () => {
  const call = (route, method) => worker.fetch(new Request(`${ORIGIN}${route}`, { method }), env);
  assert.equal((await call('/webhook/stripe', 'GET')).status, 405);
  assert.equal((await call('/claim', 'POST')).status, 405);
  assert.equal((await call('/nothing-here', 'GET')).status, 404);
});
