/** Shared browser-safe WebCrypto, canonical JSON, and key-redaction primitives. */

export const HEX32_RE = /^[0-9a-f]{64}$/;
export const HEX64_RE = /^[0-9a-f]{128}$/;

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

export const FORBIDDEN_SUPERVISOR_KEYS: ReadonlySet<string> = new Set([
  'sar_review_flag',
  'sar_risk_score',
  'sar_reasons',
  'sar_filed',
  'sar_advisory',
  'raw_pii',
  'originator_name',
  'beneficiary_name',
  'originator_address',
  'beneficiary_address',
]);

export const encoder = new TextEncoder();

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

export function isSafeNonNegativeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function isSafePositiveInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

export function canonicalJsonString(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('Non-integer number');
    return String(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJsonString).join(',')}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalJsonString(value[key])}`).join(',')}}`;
  }
  throw new Error('Unsupported value');
}

export function containsForbiddenKeys(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsForbiddenKeys);
  if (isPlainObject(value)) {
    return Object.entries(value).some(([k, v]) => FORBIDDEN_SUPERVISOR_KEYS.has(k) || containsForbiddenKeys(v));
  }
  return false;
}

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export async function verifyEd25519WebCrypto(
  publicKeyHex: string,
  message: Uint8Array<ArrayBuffer>,
  signatureHex: string,
): Promise<boolean> {
  if (!HEX32_RE.test(publicKeyHex) || !HEX64_RE.test(signatureHex)) return false;
  const spki = concatBytes(ED25519_SPKI_PREFIX, hexToBytes(publicKeyHex));
  const key = await globalThis.crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  return globalThis.crypto.subtle.verify('Ed25519', key, hexToBytes(signatureHex), message);
}
