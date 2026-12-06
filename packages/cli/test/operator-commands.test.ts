import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import fs from 'node:fs';
import { createServer, Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { bilateralKeyId, canonicalBytes, recordDigest, rootKeyId } from '@clearproof/proof';
import { apiKeysCommand } from '../src/commands/api-keys.js';
import { auditCommand } from '../src/commands/audit.js';
import { bilateralCommand } from '../src/commands/bilateral.js';
import {
  buildCustodySigningMessage,
  custodySignCommand,
  signCustodyWebhook,
  verifyCustodyWebhookSignature,
} from '../src/commands/custody-sign.js';
import { quorumCommand } from '../src/commands/quorum.js';
import { rescreenCommand } from '../src/commands/rescreen.js';
import { readJsonObject, resolveOperatorContext } from '../src/operator-auth.js';

let server: Server | undefined;
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearproof-cli-ops-'));
  tempDirs.push(dir);
  return dir;
}

async function startStubApi(handler: Parameters<typeof createServer>[0]): Promise<string> {
  server = createServer(handler);
  await new Promise<void>(done => server!.listen(0, '127.0.0.1', done));
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPubHex = spki.subarray(spki.length - 32).toString('hex');
  return {
    publicKeyHex: rawPubHex,
    sign: (msg: Buffer) => cryptoSign(null, msg, privateKey).toString('hex'),
  };
}

afterEach(async () => {
  vi.restoreAllMocks();
  process.exitCode = 0;
  delete process.env.CLEARPROOF_API_URL;
  delete process.env.CLEARPROOF_API_TOKEN;
  delete process.env.CLEARPROOF_CUSTODY_KEY_HEX;
  if (server) {
    server.closeAllConnections();
    await new Promise<void>(done => server!.close(() => done()));
    server = undefined;
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('operator-auth helpers', () => {
  it('resolves operator URL and token from flags or env and rejects missing config or non-object JSON', () => {
    expect(() => resolveOperatorContext({})).toThrow('API origin is required');
    expect(() => resolveOperatorContext({ apiUrl: 'http://127.0.0.1:8000' })).toThrow('CLEARPROOF_API_TOKEN');

    process.env.CLEARPROOF_API_URL = 'http://127.0.0.1:8000';
    process.env.CLEARPROOF_API_TOKEN = 'tok-123';
    expect(resolveOperatorContext({})).toEqual({ base: 'http://127.0.0.1:8000', token: 'tok-123' });

    const dir = makeTempDir();
    const arrPath = path.join(dir, 'arr.json');
    fs.writeFileSync(arrPath, '[1,2,3]', 'utf8');
    expect(() => readJsonObject(arrPath)).toThrow('Expected a JSON object');
  });
});

describe('api-keys, rescreen, audit, and live quorum/bilateral CLI commands', () => {
  it('exercises api-keys create/list/rotate/revoke, rescreen, audit verify/export, quorum publish/status, bilateral probe/send', async () => {
    const requests: Array<[string, string]> = [];
    const base = await startStubApi((req, res) => {
      requests.push([req.method ?? '', req.url ?? '']);
      res.end(JSON.stringify({ ok: true, schema_version: 'stub-v1' }));
    });
    process.env.CLEARPROOF_API_URL = base;
    process.env.CLEARPROOF_API_TOKEN = 'secret-token';

    const dir = makeTempDir();
    const bodyFile = path.join(dir, 'body.json');
    fs.writeFileSync(bodyFile, JSON.stringify({ sample: true }), 'utf8');
    const outFile = path.join(dir, 'exported-pack.json');

    const logs: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((msg: unknown) => { logs.push(String(msg)); });

    await apiKeysCommand.parseAsync(['create', '--input', bodyFile], { from: 'user' });
    await apiKeysCommand.parseAsync(['list'], { from: 'user' });
    await apiKeysCommand.parseAsync(['rotate', '--key-id', 'k1'], { from: 'user' });
    await apiKeysCommand.parseAsync(['rotate', '--key-id', 'k1', '--input', bodyFile], { from: 'user' });
    await apiKeysCommand.parseAsync(['revoke', '--key-id', 'k1'], { from: 'user' });

    await rescreenCommand.parseAsync(['--input', bodyFile], { from: 'user' });

    await auditCommand.parseAsync(['verify'], { from: 'user' });
    await auditCommand.parseAsync(['export'], { from: 'user' });
    await auditCommand.parseAsync(['export', '--max-entries', '10', '--output', outFile], { from: 'user' });
    expect(fs.existsSync(outFile)).toBe(true);

    await quorumCommand.parseAsync(['publish', '--input', bodyFile], { from: 'user' });
    await quorumCommand.parseAsync(['status'], { from: 'user' });

    await bilateralCommand.parseAsync(['probe', '--recipient-did', 'did:web:peer.example'], { from: 'user' });
    await bilateralCommand.parseAsync(['send', '--input', bodyFile], { from: 'user' });

    expect(requests).toEqual([
      ['POST', '/pilot/admin/api-keys'],
      ['GET', '/pilot/admin/api-keys'],
      ['POST', '/pilot/admin/api-keys/k1/rotate'],
      ['POST', '/pilot/admin/api-keys/k1/rotate'],
      ['POST', '/pilot/admin/api-keys/k1/revoke'],
      ['POST', '/pilot/sanctions/rescreen'],
      ['POST', '/pilot/audit/verify'],
      ['POST', '/pilot/audit/export'],
      ['POST', '/pilot/audit/export'],
      ['POST', '/pilot/roots/quorum-publish'],
      ['GET', '/pilot/roots/quorum-status'],
      ['POST', '/pilot/bilateral/probe'],
      ['POST', '/pilot/bilateral/send'],
    ]);
    expect(logs.length).toBeGreaterThanOrEqual(13);
  });
});

describe('offline quorum verify and bilateral verify-request/verify-response CLI commands', () => {
  it('verifies single quorum bundles, detects multi-operator disagreement arrays, and checks exit codes', async () => {
    const dir = makeTempDir();
    const op1 = makeEd25519();
    const op2 = makeEd25519();
    const registry = `0x${'9'.repeat(40)}`;
    const policy = {
      tenant_id: 'vasp-a',
      chain_id: 11155111,
      registry_address: registry,
      kind: 'sanctions-root',
      threshold: 2,
      max_staleness_seconds: 600,
      authorities: [op1, op2].map(op => ({
        public_key: op.publicKeyHex,
        tenant_id: 'vasp-a',
        chain_id: 11155111,
        registry_address: registry,
        kinds: ['sanctions-root'],
        issuer_dids: [],
        not_before: 1000,
        not_after: 5000,
        compromised_at: null,
      })),
    };
    const makeBundle = (root: string) => {
      const snap = {
        schema_version: 'clearproof-root-snapshot-v1',
        proof_profile: 'clearproof-credential-v1',
        tenant_id: 'vasp-a',
        chain_id: 11155111,
        registry_address: registry,
        kind: 'sanctions-root',
        issuer_did: null,
        root,
        tree_depth: 20,
        source_digest: 'a'.repeat(64),
        revision: 1,
        previous_digest: null,
        issued_at: 2000,
        expires_at: 3000,
        key_id: rootKeyId(op1.publicKeyHex),
      };
      const msg = Buffer.concat([Buffer.from('clearproof/root-approval/v1\0', 'ascii'), canonicalBytes(snap)]);
      return {
        schema_version: 'clearproof-root-quorum-v1',
        snapshot: snap,
        attestations: [op1, op2].map(op => ({
          key_id: rootKeyId(op.publicKeyHex),
          signature: op.sign(msg),
          signed_at: 2050,
        })),
      };
    };

    const policyFile = path.join(dir, 'policy.json');
    const bundleFile = path.join(dir, 'bundle.json');
    const conflictFile = path.join(dir, 'conflict.json');
    fs.writeFileSync(policyFile, JSON.stringify(policy), 'utf8');
    fs.writeFileSync(bundleFile, JSON.stringify(makeBundle('111')), 'utf8');
    fs.writeFileSync(conflictFile, JSON.stringify([makeBundle('111'), makeBundle('222')]), 'utf8');

    const logs: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((msg: unknown) => { logs.push(String(msg)); });

    await quorumCommand.parseAsync(['verify', '--bundle', bundleFile, '--policy', policyFile, '--now', '2100'], {
      from: 'user',
    });
    expect(process.exitCode).toBe(0);
    expect(JSON.parse(logs.at(-1)!).valid).toBe(true);

    await quorumCommand.parseAsync(['verify', '--bundle', conflictFile, '--policy', policyFile, '--now', '2100'], {
      from: 'user',
    });
    expect(process.exitCode).toBe(1);
    expect(JSON.parse(logs.at(-1)!).reasons).toEqual(['quorum_disagreement']);

    // Also cover `--verified-at` historical compromise review clock
    const compPolicy = {
      ...policy,
      authorities: policy.authorities.map((a, i) => (i === 1 ? { ...a, compromised_at: 2500 } : a)),
    };
    const compPolicyFile = path.join(dir, 'comp-policy.json');
    fs.writeFileSync(compPolicyFile, JSON.stringify(compPolicy), 'utf8');
    await quorumCommand.parseAsync(
      ['verify', '--bundle', bundleFile, '--policy', compPolicyFile, '--now', '2100', '--verified-at', '2499'],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(0);
    await quorumCommand.parseAsync(
      ['verify', '--bundle', bundleFile, '--policy', compPolicyFile, '--now', '2100', '--verified-at', '2500'],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(1);
    expect(JSON.parse(logs.at(-1)!).reasons).toEqual(['insufficient_quorum']);

    // Also cover default `--now` (omitted)
    await quorumCommand.parseAsync(['verify', '--bundle', bundleFile, '--policy', policyFile], { from: 'user' });
    expect(process.exitCode).toBe(1);
  });

  it('verifies signed TRP-v3 bilateral requests and responses offline', async () => {
    const dir = makeTempDir();
    const sender = makeEd25519();
    const responder = makeEd25519();
    const payload = { receipt: { transfer_digest: 'a'.repeat(64) } };
    const reqId = recordDigest('clearproof/trp-pilot-payload/v3', payload);
    const unsignedReq = {
      schema_version: 'clearproof-trp-pilot-request-v3',
      profile: 'clearproof-trp-pilot-v3',
      trp_version: '3.1.0',
      request_id: reqId,
      sender_did: 'did:web:a.example',
      recipient_did: 'did:web:b.example',
      sent_at: 2000,
      key_id: bilateralKeyId(sender.publicKeyHex),
      payload,
    };
    const reqMsg = Buffer.concat([Buffer.from('clearproof/trp-pilot-request/v3\0', 'ascii'), canonicalBytes(unsignedReq)]);
    const signedReq = { ...unsignedReq, signature: sender.sign(reqMsg) };

    const unsignedResp = {
      schema_version: 'clearproof-trp-pilot-response-v3',
      profile: 'clearproof-trp-pilot-v3',
      trp_version: '3.1.0',
      request_id: reqId,
      receipt_id: 'b'.repeat(64),
      responder_did: 'did:web:b.example',
      sender_did: 'did:web:a.example',
      responded_at: 2005,
      key_id: bilateralKeyId(responder.publicKeyHex),
      outcome: 'accepted',
      reason: 'ok',
    };
    const respMsg = Buffer.concat([
      Buffer.from('clearproof/trp-pilot-response/v3\0', 'ascii'),
      canonicalBytes(unsignedResp),
    ]);
    const signedResp = { ...unsignedResp, signature: responder.sign(respMsg) };

    const reqFile = path.join(dir, 'req.json');
    const respFile = path.join(dir, 'resp.json');
    fs.writeFileSync(reqFile, JSON.stringify(signedReq), 'utf8');
    fs.writeFileSync(respFile, JSON.stringify(signedResp), 'utf8');

    const logs: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((msg: unknown) => { logs.push(String(msg)); });

    await bilateralCommand.parseAsync(
      [
        'verify-request',
        '--input',
        reqFile,
        '--public-key',
        sender.publicKeyHex,
        '--expected-sender',
        'did:web:a.example',
        '--expected-recipient',
        'did:web:b.example',
        '--now',
        '2100',
      ],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(0);

    await bilateralCommand.parseAsync(
      ['verify-request', '--input', reqFile, '--public-key', responder.publicKeyHex],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(1);

    await bilateralCommand.parseAsync(
      [
        'verify-response',
        '--input',
        respFile,
        '--public-key',
        responder.publicKeyHex,
        '--expected-request-id',
        reqId,
        '--expected-receipt-id',
        'b'.repeat(64),
        '--expected-responder',
        'did:web:b.example',
        '--now',
        '2100',
      ],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(0);

    await bilateralCommand.parseAsync(
      ['verify-response', '--input', respFile, '--public-key', sender.publicKeyHex],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(1);
  });
});

describe('custody-sign offline CLI command & helpers', () => {
  it('signs and verifies HMAC-SHA256 and Ed25519 custody webhook headers and rejects invalid inputs', async () => {
    const dir = makeTempDir();
    const bodyFile = path.join(dir, 'webhook.json');
    const body = Buffer.from('{"status":"CONFIRMED"}', 'utf8');
    fs.writeFileSync(bodyFile, body);

    const hmacKey = '5c'.repeat(32);
    const seedHex = '42'.repeat(32);
    const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
    const edPriv = createPrivateKey({
      key: Buffer.concat([pkcs8Prefix, Buffer.from(seedHex, 'hex')]),
      format: 'der',
      type: 'pkcs8',
    });
    const spki = createPublicKey(edPriv).export({ type: 'spki', format: 'der' });
    const edPubHex = spki.subarray(spki.length - 32).toString('hex');

    // Helper unit boundary tests
    expect(() => buildCustodySigningMessage(body, -1)).toThrow('non-negative safe integer');
    expect(() => signCustodyWebhook(body, 1000, 'hmac-sha256', 'short')).toThrow('lowercase hex');
    expect(() => signCustodyWebhook(body, 1000, 'ed25519', 'aa'.repeat(40))).toThrow('32 bytes');
    expect(verifyCustodyWebhookSignature(body, 1000, 'hmac-sha256', 'short', '00')).toBe(false);
    expect(verifyCustodyWebhookSignature(body, 1000, 'ed25519', 'aa'.repeat(40), '00'.repeat(64))).toBe(false);

    const logs: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((msg: unknown) => { logs.push(String(msg)); });

    // CLI error branches (bad scheme, missing key env)
    await expect(
      custodySignCommand.parseAsync(['--input', bodyFile, '--scheme', 'rsa'], { from: 'user' }),
    ).rejects.toThrow('Unsupported scheme');
    await expect(
      custodySignCommand.parseAsync(['--input', bodyFile, '--scheme', 'hmac-sha256'], { from: 'user' }),
    ).rejects.toThrow('CLEARPROOF_CUSTODY_KEY_HEX');

    // HMAC sign + verify (both default timestamp & explicit timestamp, valid + invalid sig)
    process.env.CLEARPROOF_CUSTODY_KEY_HEX = hmacKey;
    await custodySignCommand.parseAsync(['--input', bodyFile], { from: 'user' });
    const hmacDefaultOut = JSON.parse(logs.at(-1)!);
    expect(hmacDefaultOut.headers['X-Clearproof-Signature']).toMatch(/^[0-9a-f]{64}$/);

    await custodySignCommand.parseAsync(
      ['--input', bodyFile, '--timestamp', '1700000000', '--scheme', 'hmac-sha256'],
      { from: 'user' },
    );
    const hmacSig = JSON.parse(logs.at(-1)!).headers['X-Clearproof-Signature'] as string;

    await custodySignCommand.parseAsync(
      ['--input', bodyFile, '--timestamp', '1700000000', '--verify', hmacSig],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(0);

    await custodySignCommand.parseAsync(
      ['--input', bodyFile, '--timestamp', '1700000000', '--verify', '0'.repeat(64)],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(1);

    // Ed25519 sign + verify
    process.env.CLEARPROOF_CUSTODY_KEY_HEX = seedHex;
    await custodySignCommand.parseAsync(
      ['--input', bodyFile, '--timestamp', '1700000000', '--scheme', 'ed25519'],
      { from: 'user' },
    );
    const edSig = JSON.parse(logs.at(-1)!).headers['X-Clearproof-Signature'] as string;

    process.env.CLEARPROOF_CUSTODY_KEY_HEX = edPubHex;
    await custodySignCommand.parseAsync(
      ['--input', bodyFile, '--timestamp', '1700000000', '--scheme', 'ed25519', '--verify', edSig],
      { from: 'user' },
    );
    expect(process.exitCode).toBe(0);
  });
});
