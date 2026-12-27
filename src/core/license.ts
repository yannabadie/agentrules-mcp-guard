import * as crypto from 'node:crypto';
import { LicensePayload, LicenseVerificationResult } from './types';

export const LICENSE_PREFIX = 'AGMG1';

/**
 * Embedded Ed25519 SPKI public key used for 100% offline license verification.
 * No network call, no telemetry, no lock-in.
 */
export const DEFAULT_PUBLIC_KEY_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  'MCowBQYDK2VwAyEAZG5fRXB7P22ir0U+xlfuC5tXSrV6tI3EiJAmmg8NfEI=',
  '-----END PUBLIC KEY-----',
].join('\n');

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(input: string): Buffer {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

/**
 * Signs a license payload using an Ed25519 PKCS#8 private key PEM.
 * Intended strictly for server-side / Stripe webhook fulfillment or unit tests.
 */
export function signLicense(payload: LicensePayload, privateKeyPem: string): string {
  const payloadBytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const encodedPayload = toBase64Url(payloadBytes);
  const signingInput = Buffer.from(`${LICENSE_PREFIX}.${encodedPayload}`, 'utf8');
  const signature = crypto.sign(null, signingInput, privateKeyPem);
  return `${LICENSE_PREFIX}.${encodedPayload}.${toBase64Url(signature)}`;
}

/**
 * Verifies an offline Ed25519 signed Pro or Team license key.
 */
export function verifyLicense(
  licenseKey: string | undefined | null,
  options?: { publicKeyPem?: string; now?: Date }
): LicenseVerificationResult {
  if (!licenseKey || !licenseKey.trim()) {
    return { valid: false, tier: 'free', reason: 'No license key configured (Free tier).' };
  }

  const trimmed = licenseKey.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return { valid: false, tier: 'free', reason: 'Invalid license key format (expected AGMG1.<payload>.<signature>).' };
  }

  const [, encodedPayload, encodedSig] = parts;
  if (!encodedPayload || !encodedSig) {
    return { valid: false, tier: 'free', reason: 'Malformed license key segments.' };
  }

  let signature: Buffer;
  let payload: LicensePayload;
  try {
    signature = fromBase64Url(encodedSig);
    const rawJson = fromBase64Url(encodedPayload).toString('utf8');
    payload = JSON.parse(rawJson) as LicensePayload;
  } catch {
    return { valid: false, tier: 'free', reason: 'Unable to decode license payload or signature.' };
  }

  const pubKey = options?.publicKeyPem ?? DEFAULT_PUBLIC_KEY_PEM;
  const signingInput = Buffer.from(`${LICENSE_PREFIX}.${encodedPayload}`, 'utf8');

  let sigOk = false;
  try {
    sigOk = crypto.verify(null, signingInput, pubKey, signature);
  } catch {
    sigOk = false;
  }

  if (!sigOk) {
    return { valid: false, tier: 'free', reason: 'Invalid Ed25519 signature.' };
  }

  if (payload.tier !== 'pro' && payload.tier !== 'team') {
    return { valid: false, tier: 'free', reason: 'Unsupported license tier.' };
  }

  if (!payload.licenseId || !payload.expiresAt || typeof payload.seats !== 'number' || payload.seats < 1) {
    return { valid: false, tier: 'free', reason: 'Incomplete license metadata.' };
  }

  const expiresMs = Date.parse(payload.expiresAt);
  if (Number.isNaN(expiresMs)) {
    return { valid: false, tier: 'free', reason: 'Invalid license expiration date.' };
  }

  const nowMs = (options?.now ?? new Date()).getTime();
  if (nowMs > expiresMs) {
    return {
      valid: false,
      tier: 'free',
      payload,
      reason: `License expired on ${payload.expiresAt.slice(0, 10)}.`,
    };
  }

  return {
    valid: true,
    tier: payload.tier,
    payload,
  };
}
