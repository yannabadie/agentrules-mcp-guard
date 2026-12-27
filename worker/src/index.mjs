/**
 * Cloudflare Worker: Stripe payment -> offline Ed25519 license key.
 *
 *   POST /webhook/stripe  Stripe reports a payment: the key is signed once and stored.
 *   GET  /claim           Stripe sends the buyer here after payment: the page shows the key.
 *   GET  /health          Proves which public key the deployed private key belongs to.
 *
 * Secrets, set with `wrangler secret put` and never committed:
 *   STRIPE_WEBHOOK_SECRET                  signing secret of the Stripe webhook endpoint
 *   LICENSE_SIGNING_PRIVATE_KEY_PKCS8_B64  Ed25519 private key (PKCS#8 DER, base64)
 *
 * Settings, in wrangler.toml: PRO_PAYMENT_LINK_ID, TEAM_PAYMENT_LINK_ID and the LICENSES KV binding.
 */
import { invalidAddressPage, keyNotFoundPage, licensePage, waitingPage } from './pages.mjs';

const LICENSE_PREFIX = 'AGMG1';
const LICENSE_KV_TTL_SECONDS = 400 * 86_400; // the one-year license, plus a month to copy it
const MAX_BODY_BYTES = 512 * 1024;
const SIGNATURE_TOLERANCE_SECONDS = 300;

const STRIPE_IPS_URL = 'https://stripe.com/files/ips/ips_webhooks.txt';
const STRIPE_IPS_KV_KEY = 'meta:stripe-webhook-ips';
const STRIPE_IPS_KV_TTL_SECONDS = 86_400;

const SESSION_ID = /^cs_live_[A-Za-z0-9]{20,250}$/;
const CLAIM_RETRY_SECONDS = 5;
const CLAIM_MAX_ATTEMPTS = 36; // three minutes: KV can take one to show a new key everywhere

const PAID_EVENTS = new Set(['checkout.session.completed', 'checkout.session.async_payment_succeeded']);

const encoder = new TextEncoder();
const fromBase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
const toBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
const toBase64Url = (bytes) => toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const toHex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (pair) => Number.parseInt(pair, 16));

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  });
}

/** Checks the `Stripe-Signature` header against the exact bytes received. */
async function isSignedByStripe(body, header, secret) {
  let timestamp = '';
  const signatures = [];
  for (const part of (header ?? '').split(',')) {
    const [name, value = ''] = part.trim().split('=');
    if (name === 't') timestamp = value;
    // Stripe sends one v1 per active secret while a secret is being rotated.
    if (name === 'v1' && /^[0-9a-f]{64}$/.test(value)) signatures.push(value);
  }
  if (!/^\d{1,12}$/.test(timestamp)) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > SIGNATURE_TOLERANCE_SECONDS) return false;

  const prefix = encoder.encode(`${timestamp}.`);
  const signed = new Uint8Array(prefix.length + body.length);
  signed.set(prefix);
  signed.set(body, prefix.length);

  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  for (const signature of signatures) {
    if (await crypto.subtle.verify('HMAC', key, fromHex(signature), signed)) return true;
  }
  return false;
}

async function fetchStripeAddresses(env) {
  const response = await fetch(STRIPE_IPS_URL);
  if (!response.ok) throw new Error(`Stripe address list answered ${response.status}`);
  const addresses = (await response.text()).split(/\s+/).filter(Boolean);
  if (addresses.length === 0) throw new Error('Stripe address list is empty');
  await env.LICENSES.put(STRIPE_IPS_KV_KEY, JSON.stringify(addresses), { expirationTtl: STRIPE_IPS_KV_TTL_SECONDS });
  return addresses;
}

/**
 * Is the caller one of the addresses Stripe publishes for its webhooks?
 * Before refusing, the list is read again: Stripe may have added an address since it was cached.
 */
async function isStripeAddress(address, env) {
  const cached = await env.LICENSES.get(STRIPE_IPS_KV_KEY, { type: 'json' });
  if (cached?.includes(address)) return true;
  return (await fetchStripeAddresses(env)).includes(address);
}

/** The Stripe account sells other products too: only our two payment links count as a license sale. */
function purchasedPlan(session, env) {
  if (!session?.payment_link) return null;
  if (session.payment_link === env.PRO_PAYMENT_LINK_ID) return { tier: 'pro', seats: 1 };
  if (session.payment_link === env.TEAM_PAYMENT_LINK_ID) return { tier: 'team', seats: 10 };
  return null;
}

const importSigningKey = (env, extractable = false) =>
  crypto.subtle.importKey(
    'pkcs8',
    fromBase64(env.LICENSE_SIGNING_PRIVATE_KEY_PKCS8_B64.trim()),
    { name: 'Ed25519' },
    extractable,
    ['sign']
  );

async function signLicense(payload, env) {
  const signingInput = `${LICENSE_PREFIX}.${toBase64Url(encoder.encode(JSON.stringify(payload)))}`;
  const signature = await crypto.subtle.sign('Ed25519', await importSigningKey(env), encoder.encode(signingInput));
  return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
}

async function createLicense(plan, sessionId, purchasedAtSeconds, env) {
  const issuedAt = new Date(purchasedAtSeconds * 1000);
  const expiresAt = new Date(issuedAt);
  expiresAt.setUTCFullYear(expiresAt.getUTCFullYear() + 1);
  // Shown in the editor, so it must not reveal the session id that opens the claim page.
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(sessionId)));
  const payload = {
    ...plan,
    licenseId: `lic_${toHex(digest).slice(0, 20)}`,
    issuedAt: issuedAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
  };
  return { ...payload, licenseKey: await signLicense(payload, env) };
}

async function handleStripeWebhook(request, env) {
  const secret = env.STRIPE_WEBHOOK_SECRET?.trim();
  if (!secret || !env.LICENSE_SIGNING_PRIVATE_KEY_PKCS8_B64 || !env.LICENSES) {
    return json({ error: 'not_configured' }, 503);
  }

  const body = new Uint8Array(await request.arrayBuffer());
  if (body.length > MAX_BODY_BYTES) return json({ error: 'body_too_large' }, 413);
  if (!(await isSignedByStripe(body, request.headers.get('stripe-signature'), secret))) {
    return json({ error: 'invalid_signature' }, 401);
  }

  try {
    if (!(await isStripeAddress(request.headers.get('cf-connecting-ip'), env))) {
      console.warn(JSON.stringify({ outcome: 'refused_address' }));
      return json({ error: 'not_a_stripe_address' }, 403);
    }
  } catch (error) {
    // Stripe retries for three days, so a paid order is delayed rather than lost.
    console.error(JSON.stringify({ outcome: 'address_list_unavailable', message: error.message }));
    return json({ error: 'address_list_unavailable' }, 503);
  }

  const event = JSON.parse(new TextDecoder().decode(body));
  const done = (outcome, extra = {}) => {
    console.log(JSON.stringify({ event: event.id, type: event.type, outcome, ...extra }));
    return json({ received: true, outcome, ...extra });
  };

  if (!PAID_EVENTS.has(event.type)) return done('ignored_event');
  const session = event.data.object;
  const plan = purchasedPlan(session, env);
  if (!plan) return done('ignored_product');
  if (session.payment_status !== 'paid') return done('waiting_for_payment');

  const kvKey = `license:${session.id}`;
  const existing = await env.LICENSES.get(kvKey, { type: 'json' });
  if (existing) return done('already_issued', { licenseId: existing.licenseId });

  const license = await createLicense(plan, session.id, event.created, env);
  await env.LICENSES.put(kvKey, JSON.stringify(license), { expirationTtl: LICENSE_KV_TTL_SECONDS });
  return done('issued', { licenseId: license.licenseId, tier: license.tier });
}

async function handleClaim(url, env) {
  const sessionId = url.searchParams.get('session_id') ?? '';
  if (!SESSION_ID.test(sessionId)) return invalidAddressPage();

  const license = await env.LICENSES.get(`license:${sessionId}`, { type: 'json', cacheTtl: 30 });
  if (license) return licensePage(license);

  const attempt = Math.max(0, Number.parseInt(url.searchParams.get('attempt') ?? '', 10) || 0);
  if (attempt >= CLAIM_MAX_ATTEMPTS) return keyNotFoundPage();
  return waitingPage({ next: `/claim?session_id=${sessionId}&attempt=${attempt + 1}`, seconds: CLAIM_RETRY_SECONDS });
}

/** Signs a fixed sentence, never a license, so anyone can check the key pair against the released product. */
async function handleHealth(env) {
  const checks = {
    storage: Boolean(env.LICENSES),
    webhookSecret: Boolean(env.STRIPE_WEBHOOK_SECRET?.trim()),
    paymentLinks: Boolean(env.PRO_PAYMENT_LINK_ID && env.TEAM_PAYMENT_LINK_ID),
    signingKey: false,
  };
  const report = {};
  try {
    const key = await importSigningKey(env, true);
    const { x } = await crypto.subtle.exportKey('jwk', key);
    const rawPublicKey = fromBase64(x.replace(/-/g, '+').replace(/_/g, '/'));
    const spkiPrefix = fromHex('302a300506032b6570032100');
    const message = 'agentrules-license health check';
    const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', key, encoder.encode(message)));
    report.publicKey = toBase64(new Uint8Array([...spkiPrefix, ...rawPublicKey]));
    report.proof = { message, signature: toBase64Url(signature) };
    checks.signingKey = true;
  } catch {
    // Missing or unreadable key: reported by `checks`, details stay private.
  }
  const healthy = Object.values(checks).every(Boolean);
  return json({ status: healthy ? 'ok' : 'degraded', service: 'agentrules-license', checks, ...report }, healthy ? 200 : 503);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const routes = {
      '/webhook/stripe': ['POST', () => handleStripeWebhook(request, env)],
      '/claim': ['GET', () => handleClaim(url, env)],
      '/health': ['GET', () => handleHealth(env)],
    };
    const route = Object.hasOwn(routes, url.pathname) ? routes[url.pathname] : null;
    if (!route) return json({ error: 'not_found' }, 404);
    const [method, handle] = route;
    if (request.method !== method) return json({ error: 'method_not_allowed' }, 405, { allow: method });
    return handle();
  },
};
