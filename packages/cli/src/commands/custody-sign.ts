import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import { printJson } from '../operator-auth.js';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HEX_KEY_RE = /^[0-9a-f]{64,256}$/;

export function buildCustodySigningMessage(rawBody: Buffer, timestamp: number): Buffer {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new Error('Timestamp must be a non-negative safe integer');
  }
  return Buffer.concat([
    Buffer.from('clearproof/custody-webhook/v1\0', 'ascii'),
    Buffer.from(String(timestamp), 'ascii'),
    Buffer.from([0]),
    rawBody,
  ]);
}

export function signCustodyWebhook(
  rawBody: Buffer,
  timestamp: number,
  scheme: 'hmac-sha256' | 'ed25519',
  keyHex: string,
): string {
  if (!HEX_KEY_RE.test(keyHex) || keyHex.length % 2 !== 0) {
    throw new Error('Custody key must be lowercase hex (at least 32 bytes)');
  }
  const keyBytes = Buffer.from(keyHex, 'hex');
  const message = buildCustodySigningMessage(rawBody, timestamp);
  if (scheme === 'hmac-sha256') {
    return createHmac('sha256', keyBytes).update(message).digest('hex');
  }
  if (keyBytes.length !== 32) {
    throw new Error('Ed25519 signing seed must be exactly 32 bytes (64 hex chars)');
  }
  const priv = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, keyBytes]), format: 'der', type: 'pkcs8' });
  return cryptoSign(null, message, priv).toString('hex');
}

export function verifyCustodyWebhookSignature(
  rawBody: Buffer,
  timestamp: number,
  scheme: 'hmac-sha256' | 'ed25519',
  keyHex: string,
  signatureHex: string,
): boolean {
  if (!HEX_KEY_RE.test(keyHex) || keyHex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(signatureHex) || signatureHex.length % 2 !== 0) {
    return false;
  }
  const keyBytes = Buffer.from(keyHex, 'hex');
  const sigBytes = Buffer.from(signatureHex, 'hex');
  const message = buildCustodySigningMessage(rawBody, timestamp);
  if (scheme === 'hmac-sha256') {
    const expected = createHmac('sha256', keyBytes).update(message).digest();
    return sigBytes.length === expected.length && timingSafeEqual(sigBytes, expected);
  }
  if (keyBytes.length !== 32 || sigBytes.length !== 64) return false;
  const pub = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, keyBytes]), format: 'der', type: 'spki' });
  return cryptoVerify(null, message, pub, sigBytes);
}

export const custodySignCommand = new Command('custody-sign')
  .description('Sign or verify Clearproof custody webhook headers (HMAC-SHA256 or Ed25519) completely offline')
  .requiredOption('--input <file>', 'Path to raw custody webhook JSON body file')
  .option('--scheme <scheme>', 'Signature scheme: hmac-sha256 or ed25519', 'hmac-sha256')
  .option('--timestamp <epoch>', 'Unix epoch seconds for X-Clearproof-Timestamp (defaults to current time)')
  .option('--key-env <name>', 'Environment variable holding hex key/seed (or public key for Ed25519 verify)', 'CLEARPROOF_CUSTODY_KEY_HEX')
  .option('--verify <hex>', 'Verify an existing X-Clearproof-Signature instead of signing')
  .action((opts: { input: string; scheme: string; timestamp?: string; keyEnv: string; verify?: string }) => {
    if (opts.scheme !== 'hmac-sha256' && opts.scheme !== 'ed25519') {
      throw new Error('Unsupported scheme: expected hmac-sha256 or ed25519');
    }
    const keyHex = (process.env[opts.keyEnv] ?? '').trim();
    if (!keyHex) {
      throw new Error(`Custody key hex is required in environment variable ${opts.keyEnv}`);
    }
    const rawBody = fs.readFileSync(path.resolve(opts.input));
    const timestamp = opts.timestamp !== undefined ? Number(opts.timestamp) : Math.floor(Date.now() / 1000);
    if (opts.verify !== undefined) {
      const valid = verifyCustodyWebhookSignature(rawBody, timestamp, opts.scheme, keyHex, opts.verify.trim());
      printJson({ valid, scheme: opts.scheme, timestamp });
      process.exitCode = valid ? 0 : 1;
      return;
    }
    const signature = signCustodyWebhook(rawBody, timestamp, opts.scheme, keyHex);
    printJson({
      scheme: opts.scheme,
      timestamp,
      headers: {
        'X-Clearproof-Signature': signature,
        'X-Clearproof-Timestamp': String(timestamp),
      },
    });
  });
