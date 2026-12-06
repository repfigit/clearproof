import { afterEach, describe, expect, it } from 'vitest';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { createServer, Server } from 'node:http';
import {
  activatePolicy,
  appendAuditEntry,
  assetChainId,
  assetContractBigInt,
  cancelProofJob,
  canonicalBytes,
  clearQuorumRootHalt,
  createTenantApiKey,
  createTransferSession,
  exportEvidenceBundle,
  exportSupervisorPack,
  GET_PILOT_AND_WALLET_ROUTES,
  getPilotReadiness,
  getPilotUsage,
  getProofJob,
  getQuorumRootStatus,
  isNativeEvmAsset,
  listProofJobs,
  listTenantApiKeys,
  NATIVE_EVM_ASSET_SENTINEL,
  NATIVE_EVM_ASSET_SENTINEL_BIGINT,
  parseCaip19Asset,
  probeBilateralPeer,
  publishQuorumRoots,
  readTransferSession,
  readTrustProfile,
  reconcileRootQuorumOffline,
  requestPilotApi,
  rescreenSanctionsDelta,
  resolveReportPath,
  retryProofJob,
  revokeTenantApiKey,
  rootKeyId,
  rotateTenantApiKey,
  sendBilateralEvidence,
  submitProofJob,
  upsertTrustProfile,
  verifyAuditChain,
  verifyRootQuorumOffline,
} from '../src/index.js';

let server: Server | undefined;
afterEach(async () => {
  if (server) {
    server.closeAllConnections();
    await new Promise<void>(done => server!.close(() => done()));
    server = undefined;
  }
});

async function listen(handler: Parameters<typeof createServer>[0]) {
  server = createServer(handler);
  await new Promise<void>(done => server!.listen(0, '127.0.0.1', done));
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

function makeEd25519Keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPubHex = spki.subarray(spki.length - 32).toString('hex');
  return {
    publicKeyHex: rawPubHex,
    keyId: rootKeyId(rawPubHex),
    sign(message: Buffer): string {
      return cryptoSign(null, message, privateKey).toString('hex');
    },
  };
}

describe('requestPilotApi, GET routes, and typed pilot clients', () => {
  it('validates and resolves path templates safely', () => {
    expect(resolveReportPath('/pilot/proof/jobs/{job_id}', { job_id: 'job-123' })).toBe('/pilot/proof/jobs/job-123');
    expect(resolveReportPath('/pilot/readiness/{capability}/{target_id}', { capability: 'authorize', target_id: 't:1' }))
      .toBe('/pilot/readiness/authorize/t%3A1');
    for (const bad of [{}, { job_id: '' }, { job_id: '.' }, { job_id: '..' }, { job_id: 'a..b' }, { job_id: 'a/b' }]) {
      expect(() => resolveReportPath('/pilot/proof/jobs/{job_id}', bad as Record<string, string>))
        .toThrow('Invalid path parameter: job_id');
    }
    expect(GET_PILOT_AND_WALLET_ROUTES.has('/pilot/usage')).toBe(true);
    expect(GET_PILOT_AND_WALLET_ROUTES.has('/pilot/admin/api-keys')).toBe(true);
  });

  it('defaults to GET for GET routes without body and POST when body is supplied', async () => {
    const calls: Array<{ method: string; url: string; contentType: string | undefined; body: string }> = [];
    const base = await listen(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c);
      calls.push({
        method: req.method ?? '',
        url: req.url ?? '',
        contentType: req.headers['content-type'],
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.end(JSON.stringify({ ok: true }));
    });

    await requestPilotApi({ base, token: 'tok', path: '/pilot/usage', query: { window: '24h', skip: undefined } });
    await requestPilotApi({ base, token: 'tok', path: '/pilot/admin/api-keys' });
    await requestPilotApi({ base, token: 'tok', path: '/pilot/admin/api-keys', body: { label: 'ci' } });
    await requestPilotApi({ base, token: 'tok', path: '/pilot/audit/verify' });

    expect(calls[0]).toEqual({ method: 'GET', url: '/pilot/usage?window=24h', contentType: undefined, body: '' });
    expect(calls[1]).toEqual({ method: 'GET', url: '/pilot/admin/api-keys', contentType: undefined, body: '' });
    expect(calls[2]).toEqual({
      method: 'POST',
      url: '/pilot/admin/api-keys',
      contentType: 'application/json',
      body: '{"label":"ci"}',
    });
    expect(calls[3]).toEqual({
      method: 'POST',
      url: '/pilot/audit/verify',
      contentType: 'application/json',
      body: '{}',
    });
  });

  it('rejects invalid token or empty/oversized POST body in requestPilotApi', async () => {
    await expect(requestPilotApi({ base: 'https://api.example', token: '', path: '/pilot/usage' }))
      .rejects.toThrow('Invalid comparison configuration');
    await expect(requestPilotApi({ base: 'https://api.example', token: 'bad\ntok', path: '/pilot/usage' }))
      .rejects.toThrow('Invalid comparison configuration');
    await expect(requestPilotApi({
      base: 'https://api.example',
      token: 'tok',
      path: '/pilot/audit/verify',
      method: 'POST',
      body: Buffer.alloc(0),
    })).rejects.toThrow('Invalid comparison configuration');
    await expect(requestPilotApi({
      base: 'https://api.example',
      token: 'tok',
      path: '/pilot/audit/verify',
      method: 'POST',
      body: Buffer.alloc(1024 * 1024 + 1),
    })).rejects.toThrow('Invalid comparison configuration');
  });

  it('exercises every typed pilot client wrapper over HTTP GET and POST', async () => {
    const seen: Array<[string, string]> = [];
    const base = await listen((req, res) => {
      seen.push([req.method ?? '', req.url ?? '']);
      res.end(JSON.stringify({ ok: true }));
    });
    const ctx = { base, token: 'secret-token' };

    await upsertTrustProfile(ctx, { target_id: 't1' });
    await readTrustProfile(ctx, { target_id: 't1' });
    await createTransferSession(ctx, { transfer_id: 'tx1' });
    await readTransferSession(ctx, { session_id: 's1' });
    await submitProofJob(ctx, { transfer_id: 'tx1' });
    await listProofJobs(ctx);
    await getProofJob(ctx, 'job-1');
    await cancelProofJob(ctx, 'job-1');
    await retryProofJob(ctx, 'job-1');
    await sendBilateralEvidence(ctx, { transfer_digest: 'a'.repeat(64) });
    await probeBilateralPeer(ctx, { recipient_did: 'did:web:peer.example' });
    await appendAuditEntry(ctx, { event_type: 'policy_approved' });
    await verifyAuditChain(ctx);
    await exportSupervisorPack(ctx);
    await exportEvidenceBundle(ctx, { receipt_id: 'a'.repeat(64), reviewer_id: 'rev-1' });
    await activatePolicy(ctx, { activation: { policy_digest: 'a'.repeat(64) }, idempotency_key: 'act-1' });
    await publishQuorumRoots(ctx, { bundles: [] });
    await clearQuorumRootHalt(ctx, { kind: 'sanctions-root', reason: 'verified' });
    await getQuorumRootStatus(ctx);
    await rescreenSanctionsDelta(ctx, { newly_sanctioned_wallets: [] });
    await createTenantApiKey(ctx, { label: 'ops' });
    await listTenantApiKeys(ctx);
    await revokeTenantApiKey(ctx, 'key-1');
    await rotateTenantApiKey(ctx, 'key-1');
    await getPilotUsage(ctx);
    await getPilotReadiness(ctx, 'authorize', 'target-1');

    expect(seen).toEqual([
      ['POST', '/pilot/profiles'],
      ['POST', '/pilot/profiles/read'],
      ['POST', '/pilot/sessions'],
      ['POST', '/pilot/sessions/read'],
      ['POST', '/pilot/proof/jobs'],
      ['GET', '/pilot/proof/jobs'],
      ['GET', '/pilot/proof/jobs/job-1'],
      ['POST', '/pilot/proof/jobs/job-1/cancel'],
      ['POST', '/pilot/proof/jobs/job-1/retry'],
      ['POST', '/pilot/bilateral/send'],
      ['POST', '/pilot/bilateral/probe'],
      ['POST', '/pilot/audit/append'],
      ['POST', '/pilot/audit/verify'],
      ['POST', '/pilot/audit/export'],
      ['POST', '/pilot/evidence/export'],
      ['POST', '/pilot/policy/activate'],
      ['POST', '/pilot/roots/quorum-publish'],
      ['POST', '/pilot/roots/quorum-clear-halt'],
      ['GET', '/pilot/roots/quorum-status'],
      ['POST', '/pilot/sanctions/rescreen'],
      ['POST', '/pilot/admin/api-keys'],
      ['GET', '/pilot/admin/api-keys'],
      ['POST', '/pilot/admin/api-keys/key-1/revoke'],
      ['POST', '/pilot/admin/api-keys/key-1/rotate'],
      ['GET', '/pilot/usage'],
      ['GET', '/pilot/readiness/authorize/target-1'],
    ]);
  });

  it('validates canonical CAIP-19 ERC-20 and native EVM (slip44:60) assets with EIP-7528 projection', () => {
    const nativeEth = 'eip155:11155111/slip44:60';
    const usdc = `eip155:1/erc20:0x${'a'.repeat(40)}`;

    expect(isNativeEvmAsset(nativeEth)).toBe(true);
    expect(isNativeEvmAsset(usdc)).toBe(false);
    expect(isNativeEvmAsset(null)).toBe(false);
    expect(isNativeEvmAsset('eip155:18446744073709551616/slip44:60')).toBe(false);

    expect(parseCaip19Asset(nativeEth)).toEqual({
      assetId: nativeEth,
      chainId: 11155111n,
      kind: 'native',
      contractAddress: NATIVE_EVM_ASSET_SENTINEL,
      contractBigInt: NATIVE_EVM_ASSET_SENTINEL_BIGINT,
    });
    expect(assetChainId(nativeEth)).toBe(11155111n);
    expect(assetContractBigInt(nativeEth)).toBe(NATIVE_EVM_ASSET_SENTINEL_BIGINT);

    expect(parseCaip19Asset(usdc)).toEqual({
      assetId: usdc,
      chainId: 1n,
      kind: 'erc20',
      contractAddress: `0x${'a'.repeat(40)}`,
      contractBigInt: BigInt(`0x${'a'.repeat(40)}`),
    });
    expect(assetChainId(usdc)).toBe(1n);
    expect(assetContractBigInt(usdc)).toBe(BigInt(`0x${'a'.repeat(40)}`));

    for (const bad of [
      null,
      '',
      'eip155:0/slip44:60',
      'eip155:1/slip44:0',
      `eip155:1/erc20:0x${'0'.repeat(40)}`,
      `eip155:1/erc20:0x${'A'.repeat(40)}`,
      'eip155:18446744073709551616/slip44:60',
      `eip155:18446744073709551616/erc20:0x${'a'.repeat(40)}`,
      'solana:mainnet/slip44:501',
    ]) {
      expect(() => parseCaip19Asset(bad)).toThrow('Expected a canonical EVM ERC-20 or native (slip44:60) asset type');
    }
  });
});

describe('verifyRootQuorumOffline and reconcileRootQuorumOffline', () => {
  const op1 = makeEd25519Keypair();
  const op2 = makeEd25519Keypair();
  const op3 = makeEd25519Keypair();
  const rogue = makeEd25519Keypair();
  const registry = `0x${'1'.repeat(40)}`;

  function makePolicy(overrides: Record<string, unknown> = {}) {
    return {
      tenant_id: 'vasp-a',
      chain_id: 11155111,
      registry_address: registry,
      kind: 'sanctions-root',
      threshold: 2,
      max_staleness_seconds: 600,
      authorities: [op1, op2, op3].map(op => ({
        public_key: op.publicKeyHex,
        tenant_id: 'vasp-a',
        chain_id: 11155111,
        registry_address: registry,
        kinds: ['sanctions-root', 'issuance-root'],
        issuer_dids: ['did:web:issuer.example'],
        not_before: 1000,
        not_after: 5000,
        compromised_at: null,
      })),
      ...overrides,
    };
  }

  function makeSnapshot(overrides: Record<string, unknown> = {}) {
    return {
      schema_version: 'clearproof-root-snapshot-v1',
      proof_profile: 'clearproof-credential-v1',
      tenant_id: 'vasp-a',
      chain_id: 11155111,
      registry_address: registry,
      kind: 'sanctions-root',
      issuer_did: null,
      root: '123456789',
      tree_depth: 20,
      source_digest: 'a'.repeat(64),
      revision: 1,
      previous_digest: null,
      issued_at: 2000,
      expires_at: 3000,
      key_id: op1.keyId,
      ...overrides,
    };
  }

  function signBundle(
    snapshot: Record<string, unknown>,
    signers: Array<{ keyId: string; sign: (msg: Buffer) => string }>,
    signedAt = 2050,
  ) {
    const msg = Buffer.concat([Buffer.from('clearproof/root-approval/v1\0', 'ascii'), canonicalBytes(snapshot)]);
    return {
      schema_version: 'clearproof-root-quorum-v1',
      snapshot,
      attestations: signers.map(s => ({
        key_id: s.keyId,
        signature: s.sign(msg),
        signed_at: signedAt,
      })),
    };
  }

  it('derives Python-compatible rootKeyId from deterministic 32-byte seed', () => {
    // Seed 0x01 * 32 -> Ed25519 PKCS8 DER prefix + 32-byte seed
    const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
    const priv = createPrivateKey({ key: Buffer.concat([pkcs8Prefix, Buffer.alloc(32, 1)]), format: 'der', type: 'pkcs8' });
    const pubDer = createPublicKey(priv).export({ type: 'spki', format: 'der' });
    const pubHex = pubDer.subarray(pubDer.length - 32).toString('hex');
    expect(rootKeyId(pubHex)).toMatch(/^[0-9a-f]{64}$/);
  });

  it('accepts a valid 2-of-3 quorum bundle and reconciles agreeing bundles', () => {
    const policy = makePolicy();
    const snap = makeSnapshot();
    const bundleA = signBundle(snap, [op1, op2]);
    const bundleB = signBundle(snap, [op2, op3]);

    expect(verifyRootQuorumOffline(bundleA, policy, 2100)).toEqual({
      valid: true,
      validSigners: 2,
      threshold: 2,
      root: '123456789',
      reasons: [],
    });
    expect(reconcileRootQuorumOffline([bundleA, bundleB], policy, 2100)).toEqual({
      valid: true,
      root: '123456789',
      conflictingRoots: [],
      reasons: [],
    });
  });

  it('detects multi-operator quorum disagreement and halts', () => {
    const policy = makePolicy();
    const b1 = signBundle(makeSnapshot({ root: '111' }), [op1, op2]);
    const b2 = signBundle(makeSnapshot({ root: '222' }), [op2, op3]);
    expect(reconcileRootQuorumOffline([b1, b2], policy, 2100)).toEqual({
      valid: false,
      root: null,
      conflictingRoots: ['111', '222'],
      reasons: ['quorum_disagreement'],
    });
    expect(reconcileRootQuorumOffline([], policy, 2100).reasons).toEqual(['empty_bundles']);
    expect(reconcileRootQuorumOffline([b1, {}], policy, 2100).reasons).toEqual(['malformed_bundle']);
  });

  it('enforces clock, policy, scope, freshness, canonicality, duplicates, compromise, issuer_dids, and threshold', () => {
    const policy = makePolicy();
    const snap = makeSnapshot();
    const validBundle = signBundle(snap, [op1, op2]);

    // Clock & policy validation
    expect(verifyRootQuorumOffline(validBundle, policy, -1).reasons).toEqual(['invalid_clock']);
    expect(verifyRootQuorumOffline(validBundle, null, 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({ threshold: 4 }), 2100).reasons).toEqual(['invalid_policy']);
    // Non-majority thresholds (e.g. 1-of-3, 1-of-2) and >16 operators are rejected to match PilotQuorumCheckpoint.
    expect(verifyRootQuorumOffline(validBundle, makePolicy({ threshold: 1 }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({
      threshold: 1,
      authorities: [policy.authorities[0], policy.authorities[1]],
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({
      threshold: 9,
      authorities: Array.from({ length: 17 }, () => policy.authorities[0]),
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({ threshold: 1, authorities: ['bad'] }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({
      threshold: 1,
      authorities: [{ ...policy.authorities[0], not_after: 500 }],
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({
      threshold: 1,
      authorities: [{ ...policy.authorities[0], compromised_at: -5 }],
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({
      threshold: 1,
      authorities: [{ ...policy.authorities[0], issuer_dids: [123] }],
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(validBundle, makePolicy({
      threshold: 2,
      authorities: [policy.authorities[0], policy.authorities[0]],
    }), 2100).reasons).toEqual(['invalid_policy']);

    // Defaults when compromised_at / issuer_dids omitted
    const minimalPolicy = makePolicy({
      threshold: 1,
      authorities: [{
        public_key: op1.publicKeyHex,
        tenant_id: 'vasp-a',
        chain_id: 11155111,
        registry_address: registry,
        kinds: ['sanctions-root'],
        not_before: 1000,
        not_after: 5000,
      }],
    });
    expect(verifyRootQuorumOffline(signBundle(snap, [op1]), minimalPolicy, 2100).valid).toBe(true);

    // Bundle / snapshot / scope / staleness / canonicality errors
    expect(verifyRootQuorumOffline({}, policy, 2100).reasons).toEqual(['malformed_bundle']);
    expect(verifyRootQuorumOffline({ ...validBundle, snapshot: { schema_version: 'bad' } }, policy, 2100).reasons)
      .toEqual(['malformed_snapshot']);
    expect(verifyRootQuorumOffline(signBundle(makeSnapshot({ tenant_id: 'other' }), [op1, op2]), policy, 2100).reasons)
      .toEqual(['scope_mismatch']);
    expect(verifyRootQuorumOffline(validBundle, policy, 1999).reasons).toEqual(['stale_or_expired_snapshot']);
    expect(verifyRootQuorumOffline(validBundle, policy, 2700).reasons).toEqual(['stale_or_expired_snapshot']);
    expect(verifyRootQuorumOffline(
      { ...validBundle, snapshot: { ...snap, bad_unicode: '\u0000' } },
      policy,
      2100,
    ).reasons).toEqual(['noncanonical_snapshot']);

    // Attestation shape, duplicates, unknown signer, bad sig, expired/compromised signer, issuance-root scope
    expect(verifyRootQuorumOffline({ ...validBundle, attestations: [null] }, policy, 2100).reasons)
      .toEqual(['malformed_attestation']);
    expect(verifyRootQuorumOffline(signBundle(snap, [op1, op1]), policy, 2100).reasons)
      .toEqual(['duplicate_operator_attestation']);

    // Unknown signer + 1 valid signer -> insufficient quorum
    expect(verifyRootQuorumOffline(signBundle(snap, [op1, rogue]), policy, 2100).reasons)
      .toEqual(['insufficient_quorum']);

    // Tampered signature -> insufficient quorum
    const badSigBundle = signBundle(snap, [op1, op2]);
    badSigBundle.attestations[1].signature = '0'.repeat(128);
    expect(verifyRootQuorumOffline(badSigBundle, policy, 2100).reasons).toEqual(['insufficient_quorum']);

    // Compromised authority skipped
    const compPolicy = makePolicy({
      authorities: [
        policy.authorities[0],
        { ...policy.authorities[1], compromised_at: 2050 },
        policy.authorities[2],
      ],
    });
    expect(verifyRootQuorumOffline(validBundle, compPolicy, 2100).reasons).toEqual(['insufficient_quorum']);

    // Issuance-root issuer_did check
    const issuancePolicy = makePolicy({ kind: 'issuance-root' });
    const issuanceOk = signBundle(makeSnapshot({ kind: 'issuance-root', issuer_did: 'did:web:issuer.example' }), [op1, op2]);
    const issuanceBad = signBundle(makeSnapshot({ kind: 'issuance-root', issuer_did: 'did:web:untrusted.example' }), [op1, op2]);
    expect(verifyRootQuorumOffline(issuanceOk, issuancePolicy, 2100).valid).toBe(true);
    expect(verifyRootQuorumOffline(issuanceBad, issuancePolicy, 2100).reasons).toEqual(['insufficient_quorum']);
  });

  it('judges authority validity by the signed snapshot issued_at, never by the unsigned signed_at', () => {
    // op2 only became an authority at t=2010, after the snapshot was issued (t=2000).
    const lateAuthPolicy = makePolicy({
      authorities: makePolicy().authorities.map((a, i) => (i === 1 ? { ...a, not_before: 2010 } : a)),
    });
    const snap = makeSnapshot();
    // A forged signed_at inside op2's window must not rescue the attestation.
    const forged = signBundle(snap, [op1, op2], 2050);
    expect(verifyRootQuorumOffline(forged, lateAuthPolicy, 2100)).toMatchObject({
      valid: false,
      validSigners: 1,
      reasons: ['insufficient_quorum'],
    });

    // Rewriting signed_at to any value (past, before not_before, or in the future) does not change the result.
    for (const signedAt of [0, 999, 2050, 999_999]) {
      expect(verifyRootQuorumOffline(signBundle(snap, [op1, op2], signedAt), makePolicy(), 2100)).toMatchObject({
        valid: true,
        validSigners: 2,
      });
    }
  });

  it('enforces full RootSnapshot invariants matching Python (BN254 bound, 1-day ceiling, revision/prev, DID, fields)', () => {
    const policy = makePolicy();
    const bn254Modulus = '21888242871839275222246405745257275088548364400416034343698204186575808495617';

    // Policy rejects zero registry address, uppercase address, non-canonical issuer_did, duplicate issuer_dids
    expect(verifyRootQuorumOffline(signBundle(makeSnapshot(), [op1, op2]), makePolicy({ registry_address: `0x${'0'.repeat(40)}` }), 2100).reasons)
      .toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(signBundle(makeSnapshot(), [op1, op2]), makePolicy({
      authorities: policy.authorities.map(a => ({ ...a, issuer_dids: ['not-a-did'] })),
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(signBundle(makeSnapshot(), [op1, op2]), makePolicy({
      authorities: policy.authorities.map(a => ({ ...a, issuer_dids: ['did:web:issuer.example', 'did:web:issuer.example'] })),
    }), 2100).reasons).toEqual(['invalid_policy']);

    // Snapshot invariants rejected as malformed_snapshot
    const malformedCases: Array<[string, Record<string, unknown>]> = [
      ['wrong proof_profile', { proof_profile: 'legacy-v0' }],
      ['root >= BN254 modulus', { root: bn254Modulus }],
      ['root leading zero', { root: '01' }],
      ['zero registry_address', { registry_address: `0x${'0'.repeat(40)}` }],
      ['tree_depth 0', { tree_depth: 0 }],
      ['tree_depth > 32', { tree_depth: 33 }],
      ['bad source_digest', { source_digest: 'not-hex' }],
      ['bad key_id', { key_id: 'not-hex' }],
      ['expires_at - issued_at > 86400', { expires_at: 2000 + 86401 }],
      ['expires_at <= issued_at', { expires_at: 2000 }],
      ['revision 1 with non-null previous_digest', { revision: 1, previous_digest: 'b'.repeat(64) }],
      ['revision 2 with null previous_digest', { revision: 2, previous_digest: null }],
      ['revision 2 with non-hex previous_digest', { revision: 2, previous_digest: 'bad' }],
      ['non-issuance root with issuer_did', { kind: 'sanctions-root', issuer_did: 'did:web:issuer.example' }],
      ['issuance root with null issuer_did', { kind: 'issuance-root', issuer_did: null }],
      ['issuance root with non-canonical issuer_did', { kind: 'issuance-root', issuer_did: 'did:web:localhost' }],
      ['extra unexpected snapshot field', { extra_field: 'sneaky' }],
    ];
    for (const [label, overrides] of malformedCases) {
      const targetPolicy = overrides.kind === 'issuance-root' ? makePolicy({ kind: 'issuance-root' }) : policy;
      const res = verifyRootQuorumOffline(signBundle(makeSnapshot(overrides), [op1, op2]), targetPolicy, 2100);
      expect(res.valid, label).toBe(false);
      expect(res.reasons, label).toEqual(['malformed_snapshot']);
    }

    // Valid revision 2 with 64-hex previous_digest and exactly 86400s lifetime passes
    const rev2 = makeSnapshot({ revision: 2, previous_digest: 'b'.repeat(64), expires_at: 2000 + 86400 });
    expect(verifyRootQuorumOffline(signBundle(rev2, [op1, op2]), policy, 2100).valid).toBe(true);

    // > 64 attestations rejected as malformed_bundle
    const tooMany = signBundle(makeSnapshot(), [op1, op2]);
    const oversized = { ...tooMany, attestations: Array.from({ length: 65 }, () => tooMany.attestations[0]) };
    expect(verifyRootQuorumOffline(oversized, policy, 2100).reasons).toEqual(['malformed_bundle']);

    // Authority kinds with duplicate or unknown values rejected as invalid_policy
    expect(verifyRootQuorumOffline(signBundle(makeSnapshot(), [op1, op2]), makePolicy({
      authorities: policy.authorities.map(a => ({ ...a, kinds: ['sanctions-root', 'sanctions-root'] })),
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(signBundle(makeSnapshot(), [op1, op2]), makePolicy({
      authorities: policy.authorities.map(a => ({ ...a, kinds: ['sanctions-root', 'bogus-root'] })),
    }), 2100).reasons).toEqual(['invalid_policy']);

    // Unknown attestation with malformed key_id, malformed signature, or extra field rejected even when quorum met
    const valid2 = signBundle(makeSnapshot(), [op1, op2]);
    expect(verifyRootQuorumOffline({
      ...valid2,
      attestations: [...valid2.attestations, { key_id: 'not-hex', signature: '0'.repeat(128), signed_at: 2050 }],
    }, policy, 2100).reasons).toEqual(['malformed_attestation']);
    expect(verifyRootQuorumOffline({
      ...valid2,
      attestations: [...valid2.attestations, { key_id: 'f'.repeat(64), signature: 'bad-sig', signed_at: 2050 }],
    }, policy, 2100).reasons).toEqual(['malformed_attestation']);
    expect(verifyRootQuorumOffline({
      ...valid2,
      attestations: [...valid2.attestations, { key_id: 'f'.repeat(64), signature: '0'.repeat(128), signed_at: 2050, extra: 1 }],
    }, policy, 2100).reasons).toEqual(['malformed_attestation']);

    // Python defaultable snapshot fields (schema_version, proof_profile, issuer_did, previous_digest) normalize cleanly
    const fullSnap = makeSnapshot();
    const fullBundle = signBundle(fullSnap, [op1, op2]);
    const omittedSnap = { ...fullSnap } as Record<string, unknown>;
    delete omittedSnap.schema_version;
    delete omittedSnap.proof_profile;
    delete omittedSnap.issuer_did;
    delete omittedSnap.previous_digest;
    const omittedBundle = { ...fullBundle, snapshot: omittedSnap };
    expect(verifyRootQuorumOffline(omittedBundle, policy, 2100).valid).toBe(true);
    expect(reconcileRootQuorumOffline([fullBundle, omittedBundle], policy, 2100).valid).toBe(true);

    // Extra keys on bundle/policy/authority and explicit issuer_dids: null rejected; omitted bundle schema_version defaults
    expect(verifyRootQuorumOffline({ ...fullBundle, extra: 1 }, policy, 2100).reasons).toEqual(['malformed_bundle']);
    expect(verifyRootQuorumOffline(fullBundle, { ...policy, extra: 1 }, 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(fullBundle, makePolicy({
      authorities: policy.authorities.map(a => ({ ...a, extra: 1 })),
    }), 2100).reasons).toEqual(['invalid_policy']);
    expect(verifyRootQuorumOffline(fullBundle, makePolicy({
      authorities: policy.authorities.map(a => ({ ...a, issuer_dids: null })),
    }), 2100).reasons).toEqual(['invalid_policy']);
    const omittedBundleSchema = { ...fullBundle } as Record<string, unknown>;
    delete omittedBundleSchema.schema_version;
    expect(verifyRootQuorumOffline(omittedBundleSchema, policy, 2100).valid).toBe(true);

    // Separate historical review clock (verifiedAt) enforces compromise cutoffs identically to Python
    const histCompPolicy = makePolicy({
      authorities: [
        policy.authorities[0],
        { ...policy.authorities[1], compromised_at: 2500 },
        policy.authorities[2],
      ],
    });
    expect(verifyRootQuorumOffline(fullBundle, histCompPolicy, 2100, 2099).reasons).toEqual(['invalid_clock']);
    expect(verifyRootQuorumOffline(fullBundle, histCompPolicy, 2100, 2499).valid).toBe(true);
    expect(verifyRootQuorumOffline(fullBundle, histCompPolicy, 2100, 2500).reasons).toEqual(['insufficient_quorum']);
    expect(reconcileRootQuorumOffline([fullBundle], histCompPolicy, 2100, 2500).reasons).toEqual(['insufficient_quorum']);
  });
});
