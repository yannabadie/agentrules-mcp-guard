/**
 * Cloudflare Worker: Stripe Checkout -> Offline Ed25519 License Key Fulfillment
 *
 * Required Worker Secrets (set via `wrangler secret put`, NEVER committed):
 *   - STRIPE_WEBHOOK_SECRET: whsec_... from Stripe Dashboard (acct_1TFYRrA9dcNLj8WZ)
 *   - LICENSE_SIGNING_PRIVATE_KEY_PKCS8_B64: base64-encoded PKCS#8 DER of the Ed25519 private key
 *   - PRO_PRICE_ID / TEAM_PRICE_ID: optional Stripe Price IDs for 29 EUR (Pro) / 99 EUR (Team)
 */

const LICENSE_PREFIX = 'AGMG1';

function toBase64Url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function verifyStripeSignature(payloadText, header, secret) {
  if (!header || !secret) return false;
  const parts = Object.fromEntries(header.split(',').map((kv) => kv.split('=')));
  const ts = parts.t;
  const v1 = parts.v1;
  if (!ts || !v1) return false;

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${ts}.${payloadText}`));
  const hex = [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, '0')).join('');
  if (hex.length !== v1.length) return false;
  let diff = 0;
  for (let i = 0; i < hex.length; i++) diff |= hex.charCodeAt(i) ^ v1.charCodeAt(i);
  return diff === 0;
}

async function signLicenseWebCrypto(payload, pkcs8Base64) {
  const der = Uint8Array.from(atob(pkcs8Base64), (c) => c.charCodeAt(0));
  const privateKey = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign']);
  const encodedPayload = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const signingInput = new TextEncoder().encode(`${LICENSE_PREFIX}.${encodedPayload}`);
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, signingInput));
  return `${LICENSE_PREFIX}.${encodedPayload}.${toBase64Url(sig)}`;
}

export default {
  async fetch(request, env) {
    if (request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405 });
    }

    const rawBody = await request.text();
    const sigHeader = request.headers.get('stripe-signature');
    const verified = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
    if (!verified) {
      return new Response('Invalid Stripe signature', { status: 400 });
    }

    const event = JSON.parse(rawBody);
    if (event.type !== 'checkout.session.completed') {
      return new Response(JSON.stringify({ ignored: event.type }), { status: 200 });
    }

    const session = event.data?.object ?? {};
    const amountTotal = Number(session.amount_total ?? 0);
    const isTeam = amountTotal >= 9000 || session.metadata?.tier === 'team';
    const now = new Date();
    const expires = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);

    const payload = {
      tier: isTeam ? 'team' : 'pro',
      seats: isTeam ? 10 : 1,
      licenseId: `lic_${session.id ?? crypto.randomUUID()}`,
      issuedAt: now.toISOString(),
      expiresAt: expires.toISOString(),
      holder: session.customer_details?.email ?? undefined,
    };

    const licenseKey = await signLicenseWebCrypto(payload, env.LICENSE_SIGNING_PRIVATE_KEY_PKCS8_B64);

    return new Response(
      JSON.stringify({ ok: true, tier: payload.tier, licenseId: payload.licenseId, licenseKey }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );
  },
};
