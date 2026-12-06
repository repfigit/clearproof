/** Shared fail-closed validation and Ed25519 verification helpers for offline verifiers. */
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export const HEX32_RE = /^[0-9a-f]{64}$/;
export const HEX64_RE = /^[0-9a-f]{128}$/;

export interface OfflineVerificationResult {
  valid: boolean;
  reasons: string[];
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

export function isNonNegativeSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

export function derivedKeyId(domain: string, publicKeyHex: string): string {
  if (!HEX32_RE.test(publicKeyHex)) throw new Error('Ed25519 public key must be 64 lowercase hex characters');
  return createHash('sha256')
    .update(domain, 'ascii')
    .update(Buffer.from([0]))
    .update(Buffer.from(publicKeyHex, 'hex'))
    .digest('hex');
}

export function verifyEd25519Hex(publicKeyHex: string, message: Buffer, signatureHex: string): boolean {
  if (!HEX32_RE.test(publicKeyHex) || !HEX64_RE.test(signatureHex)) return false;
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, 'hex')]);
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return cryptoVerify(null, message, key, Buffer.from(signatureHex, 'hex'));
}
