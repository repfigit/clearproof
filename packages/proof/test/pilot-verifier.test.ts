import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

const { groth16Verify } = vi.hoisted(() => ({ groth16Verify: vi.fn() }));
vi.mock('snarkjs', () => ({ groth16: { verify: groth16Verify } }));

import {
  FORBIDDEN_SUPERVISOR_KEYS,
  GENESIS_WORM_HASH,
  bilateralKeyId,
  canonicalBytes,
  computeWormEntryHash,
  containsForbiddenSupervisorKeys,
  parsePilotPublicSignals,
  recordDigest,
  verifyBilateralRequestOffline,
  verifyBilateralResponseOffline,
  verifyPilotProof,
  verifySupervisorPackOffline,
  verifyWormCheckpointOffline,
  wormCheckpointKeyId,
} from '../src/index.js';

function newEd25519Key() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const publicKeyHex = spki.subarray(spki.length - 32).toString('hex');
  return { publicKeyHex, privateKey };
}

function signBody(domain: string, body: Record<string, unknown>, privateKey: ReturnType<typeof newEd25519Key>['privateKey']) {
  const msg = Buffer.concat([Buffer.from(`${domain}\0`, 'ascii'), canonicalBytes(body)]);
  return cryptoSign(null, msg, privateKey).toString('hex');
}

const VALID_SIGNALS = [
  '12345678901234567890', // projection_commitment
  '999999999', // authorized_issuer_root
  '888888888', // sanctions_root
  '777777777', // authorization_nullifier
  '1760000000', // evaluated_at
  '1760000300', // proof_expires_at (evaluated_at + 300)
  '11155111', // domain_chain_id
  String(BigInt('0x1111111111111111111111111111111111111111')), // domain_registry
];

describe('pure-TS pilot-transfer-v3 proof verifier', () => {
  afterEach(() => {
    groth16Verify.mockReset();
    vi.restoreAllMocks();
  });

  it('parses valid 8-signal arrays and rejects out-of-range fields', () => {
    const parsed = parsePilotPublicSignals(VALID_SIGNALS);
    expect(parsed).toEqual({
      projectionCommitment: '12345678901234567890',
      authorizedIssuerRoot: '999999999',
      sanctionsRoot: '888888888',
      authorizationNullifier: '777777777',
      evaluatedAt: 1760000000,
      proofExpiresAt: 1760000300,
      domainChainId: 11155111,
      domainRegistry: '0x1111111111111111111111111111111111111111',
    });

    expect(parsePilotPublicSignals(['1'])).toBeNull();
    const hugeEpoch = [...VALID_SIGNALS];
    hugeEpoch[4] = String(BigInt(Number.MAX_SAFE_INTEGER) + 1n);
    expect(parsePilotPublicSignals(hugeEpoch)).toBeNull();

    const hugeExpires = [...VALID_SIGNALS];
    hugeExpires[5] = String(BigInt(Number.MAX_SAFE_INTEGER) + 1n);
    expect(parsePilotPublicSignals(hugeExpires)).toBeNull();

    const hugeChain = [...VALID_SIGNALS];
    hugeChain[6] = String(BigInt(Number.MAX_SAFE_INTEGER) + 1n);
    expect(parsePilotPublicSignals(hugeChain)).toBeNull();

    const hugeRegistry = [...VALID_SIGNALS];
    hugeRegistry[7] = String(1n << 160n);
    expect(parsePilotPublicSignals(hugeRegistry)).toBeNull();
  });

  it('rejects malformed proof inputs before invoking snarkjs', async () => {
    expect((await verifyPilotProof({}, ['1'], {})).rejectionReasons).toEqual(['invalid_signal_count']);
    expect((await verifyPilotProof({}, 'not-array', {})).rejectionReasons).toEqual(['invalid_signal_count']);
    expect((await verifyPilotProof({}, ['01', ...VALID_SIGNALS.slice(1)], {})).rejectionReasons).toEqual([
      'malformed_public_signals',
    ]);
    const badBound = [...VALID_SIGNALS];
    badBound[7] = String(1n << 160n);
    expect((await verifyPilotProof({}, badBound, {})).rejectionReasons).toEqual(['invalid_signal_bounds']);
    expect((await verifyPilotProof(null, VALID_SIGNALS, {})).rejectionReasons).toEqual(['invalid_proof_or_vkey']);
    expect((await verifyPilotProof({}, VALID_SIGNALS, null)).rejectionReasons).toEqual(['invalid_proof_or_vkey']);
    expect(groth16Verify).not.toHaveBeenCalled();
  });

  it('verifies valid proofs and enforces every domain, lifetime, root, and nullifier check', async () => {
    groth16Verify.mockResolvedValue(true);

    const ok = await verifyPilotProof({ pi_a: [] }, VALID_SIGNALS, { protocol: 'groth16' }, {
      expectedChainId: 11155111,
      expectedRegistry: '0x1111111111111111111111111111111111111111',
      expectedSanctionsRoot: '888888888',
      expectedAuthorizedIssuerRoot: '999999999',
      expectedProjectionCommitment: '12345678901234567890',
      now: 1760000100,
    });
    expect(ok.valid).toBe(true);
    expect(ok.proofValid).toBe(true);
    expect(ok.rejectionReasons).toEqual([]);

    const nanClock = await verifyPilotProof({ pi_a: [] }, VALID_SIGNALS, { protocol: 'groth16' }, { now: Number.NaN });
    expect(nanClock.valid).toBe(false);
    expect(nanClock.rejectionReasons).toContain('invalid_now');

    const mismatch = await verifyPilotProof({ pi_a: [] }, VALID_SIGNALS, { protocol: 'groth16' }, {
      expectedChainId: 1,
      expectedRegistry: '0x2222222222222222222222222222222222222222',
      expectedSanctionsRoot: '1',
      expectedAuthorizedIssuerRoot: '2',
      expectedProjectionCommitment: '3',
      now: 1760000500,
    });
    expect(mismatch.valid).toBe(false);
    expect(mismatch.rejectionReasons).toEqual([
      'proof_expired',
      'chain_id_mismatch',
      'registry_mismatch',
      'sanctions_root_mismatch',
      'issuer_root_mismatch',
      'projection_commitment_mismatch',
    ]);

    const early = await verifyPilotProof({ pi_a: [] }, VALID_SIGNALS, { protocol: 'groth16' }, { now: 1759999999 });
    expect(early.rejectionReasons).toContain('proof_not_yet_valid');

    const badWindowSignals = [...VALID_SIGNALS];
    badWindowSignals[3] = '0';
    badWindowSignals[5] = '1760000999';
    groth16Verify.mockResolvedValue(false);
    const badAll = await verifyPilotProof({ pi_a: [] }, badWindowSignals, { protocol: 'groth16' });
    expect(badAll.valid).toBe(false);
    expect(badAll.rejectionReasons).toEqual(['groth16_invalid', 'zero_nullifier', 'invalid_proof_window']);

    const zeroEval = [...VALID_SIGNALS];
    zeroEval[4] = '0';
    zeroEval[5] = '100';
    groth16Verify.mockResolvedValue(true);
    expect((await verifyPilotProof({}, zeroEval, {})).rejectionReasons).toContain('invalid_proof_window');

    const invertedWindow = [...VALID_SIGNALS];
    invertedWindow[5] = '1760000000';
    expect((await verifyPilotProof({}, invertedWindow, {})).rejectionReasons).toContain('invalid_proof_window');
  });
});

describe('pure-TS offline WORM checkpoint and supervisor pack verifier', () => {
  function buildValidPack() {
    const key = newEd25519Key();
    const tenantId = 'tenant-alpha';
    const e1Hash = computeWormEntryHash({
      tenant_id: tenantId,
      sequence: 1,
      prev_hash: GENESIS_WORM_HASH,
      event_type: 'proof_issued',
      actor_id: 'op-1',
      transfer_ref: 'tx-1',
      occurred_at: 1760000010,
      metadata: { chain_id: 11155111 },
    });
    const e2Hash = computeWormEntryHash({
      tenant_id: tenantId,
      sequence: 2,
      prev_hash: e1Hash,
      event_type: 'sar_screened',
      actor_id: 'op-1',
      transfer_ref: 'tx-1',
      occurred_at: 1760000020,
      metadata: { decision: 'allow', sar_review_flag: true },
    });
    const entries = [
      {
        sequence: 1,
        entry_id: 'entry-1',
        prev_hash: GENESIS_WORM_HASH,
        entry_hash: e1Hash,
        event_type: 'proof_issued',
        actor_id: 'op-1',
        transfer_ref: 'tx-1',
        occurred_at: 1760000010,
        metadata: { chain_id: 11155111 },
        metadata_redacted: false,
      },
      {
        sequence: 2,
        entry_id: 'entry-2',
        prev_hash: e1Hash,
        entry_hash: e2Hash,
        event_type: 'sar_screened',
        actor_id: 'op-1',
        transfer_ref: 'tx-1',
        occurred_at: 1760000020,
        metadata: { decision: 'allow' },
        metadata_redacted: true,
      },
    ];
    const csv = 'sequence,entry_id,event_type,actor_id,transfer_ref,occurred_at,entry_hash\n1,entry-1,proof_issued,op-1,tx-1,1760000010,' + e1Hash + '\n';
    const unsignedCp = {
      schema_version: 'clearproof-worm-checkpoint-v1',
      tenant_id: tenantId,
      from_sequence: 1,
      to_sequence: 2,
      entry_count: 2,
      head_hash: e2Hash,
      signed_at: 1760000030,
      key_id: wormCheckpointKeyId(key.publicKeyHex),
    };
    const checkpoint = {
      ...unsignedCp,
      signature: signBody('clearproof/worm-checkpoint/v1', unsignedCp, key.privateKey),
    };
    const pack = {
      schema_version: 'clearproof-supervisor-evidence-pack-v1',
      tenant_id: tenantId,
      exported_at: 1760000030,
      checkpoint,
      entries,
      csv,
      checksums: {
        entries_sha256: createHash('sha256').update(canonicalBytes(entries)).digest('hex'),
        csv_sha256: createHash('sha256').update(Buffer.from(csv, 'utf8')).digest('hex'),
      },
    };
    return { key, pack };
  }

  it('validates key IDs, forbidden keys, and intact supervisor packs', () => {
    expect(() => wormCheckpointKeyId('bad')).toThrow(/64 lowercase hex/);
    expect(() => bilateralKeyId('BAD')).toThrow(/64 lowercase hex/);
    expect(FORBIDDEN_SUPERVISOR_KEYS.has('sar_review_flag')).toBe(true);
    expect(containsForbiddenSupervisorKeys([{ nested: { sar_filed: true } }])).toBe(true);
    expect(containsForbiddenSupervisorKeys([{ nested: { ok: 1 } }])).toBe(false);

    const { key, pack } = buildValidPack();
    expect(verifyWormCheckpointOffline(pack.checkpoint, key.publicKeyHex)).toBe(true);
    expect(verifySupervisorPackOffline(pack, key.publicKeyHex)).toEqual({ valid: true, reasons: [] });
  });

  it('rejects invalid checkpoints, tampered checksums, SAR leakage, and broken chains', () => {
    const { key, pack } = buildValidPack();
    const otherKey = newEd25519Key();

    expect(verifyWormCheckpointOffline(null, key.publicKeyHex)).toBe(false);
    expect(verifyWormCheckpointOffline(pack.checkpoint, 'short')).toBe(false);
    expect(verifyWormCheckpointOffline({ ...pack.checkpoint, tenant_id: '' }, key.publicKeyHex)).toBe(false);
    expect(verifyWormCheckpointOffline({ ...pack.checkpoint, from_sequence: 0 }, key.publicKeyHex)).toBe(false);
    expect(verifyWormCheckpointOffline({ ...pack.checkpoint, key_id: '0'.repeat(64) }, key.publicKeyHex)).toBe(false);
    expect(verifyWormCheckpointOffline({ ...pack.checkpoint, signature: 'bad' }, key.publicKeyHex)).toBe(false);
    expect(verifyWormCheckpointOffline(pack.checkpoint, otherKey.publicKeyHex)).toBe(false);

    expect(verifySupervisorPackOffline(null, key.publicKeyHex)).toEqual({ valid: false, reasons: ['invalid_schema'] });
    expect(verifySupervisorPackOffline({ schema_version: 'clearproof-supervisor-evidence-pack-v1', entries: [] }, key.publicKeyHex)).toEqual({
      valid: false,
      reasons: ['malformed_pack'],
    });

    // Non-canonical entry value triggers canonicalBytes catch path
    const nonCanonical = structuredClone(pack);
    (nonCanonical.entries[0].metadata as Record<string, unknown>).bad = 1.5;
    expect(verifySupervisorPackOffline(nonCanonical, key.publicKeyHex).reasons).toContain('entries_checksum_mismatch');

    // CSV tamper + SAR leakage + wrong tenant + wrong key
    const multiBad = structuredClone(pack);
    multiBad.csv += 'tampered\n';
    (multiBad.entries[1].metadata as Record<string, unknown>).sar_review_flag = true;
    multiBad.tenant_id = 'other-tenant';
    const multiRes = verifySupervisorPackOffline(multiBad, otherKey.publicKeyHex);
    expect(multiRes.valid).toBe(false);
    expect(multiRes.reasons).toEqual(
      expect.arrayContaining([
        'entries_checksum_mismatch',
        'csv_checksum_mismatch',
        'forbidden_sar_or_pii_key_present',
        'invalid_checkpoint_signature',
        'checkpoint_tenant_mismatch',
      ]),
    );

    // Broken chain sequence
    const brokenSeq = structuredClone(pack);
    brokenSeq.entries[0].sequence = 99;
    expect(verifySupervisorPackOffline(brokenSeq, key.publicKeyHex).reasons).toContain('broken_hash_chain');

    // Malformed unredacted entry fields -> entry_hash_mismatch
    const malformedEntry = structuredClone(pack);
    (malformedEntry.entries[0] as Record<string, unknown>).metadata = 'not-an-object';
    expect(verifySupervisorPackOffline(malformedEntry, key.publicKeyHex).reasons).toContain('entry_hash_mismatch');

    // Tampered unredacted entry hash -> entry_hash_mismatch
    const tamperedEntry = structuredClone(pack);
    tamperedEntry.entries[0].actor_id = 'evil';
    expect(verifySupervisorPackOffline(tamperedEntry, key.publicKeyHex).reasons).toContain('entry_hash_mismatch');

    // Head hash mismatch on redacted final entry
    const headMismatch = structuredClone(pack);
    headMismatch.entries[1].entry_hash = 'f'.repeat(64);
    expect(verifySupervisorPackOffline(headMismatch, key.publicKeyHex).reasons).toContain('head_hash_mismatch');
  });

  it('rejects truncated or fabricated chains whose length differs from the signed checkpoint', () => {
    const { key, pack } = buildValidPack();

    // Truncation: drop the final entry and recompute the (unsigned) checksums.
    const truncated = structuredClone(pack);
    truncated.entries = truncated.entries.slice(0, 1);
    truncated.checksums.entries_sha256 = createHash('sha256').update(canonicalBytes(truncated.entries)).digest('hex');
    const truncatedRes = verifySupervisorPackOffline(truncated, key.publicKeyHex);
    expect(truncatedRes.valid).toBe(false);
    expect(truncatedRes.reasons).toEqual(expect.arrayContaining(['checkpoint_range_mismatch', 'head_hash_mismatch']));

    // Fabrication: a self-consistent one-entry chain from genesis, paired with a genuine checkpoint.
    const fakeHash = computeWormEntryHash({
      tenant_id: pack.tenant_id,
      sequence: 1,
      prev_hash: GENESIS_WORM_HASH,
      event_type: 'proof_issued',
      actor_id: 'forger',
      transfer_ref: 'tx-fake',
      occurred_at: 1760000011,
      metadata: {},
    });
    const fabricated = structuredClone(pack);
    fabricated.entries = [
      {
        sequence: 1,
        entry_id: 'fake-1',
        prev_hash: GENESIS_WORM_HASH,
        entry_hash: fakeHash,
        event_type: 'proof_issued',
        actor_id: 'forger',
        transfer_ref: 'tx-fake',
        occurred_at: 1760000011,
        metadata: {},
        metadata_redacted: false,
      },
    ];
    fabricated.checksums.entries_sha256 = createHash('sha256').update(canonicalBytes(fabricated.entries)).digest('hex');
    expect(verifySupervisorPackOffline(fabricated, key.publicKeyHex).valid).toBe(false);
  });
});

describe('pure-TS offline TRP-v3 bilateral request and response verifiers', () => {
  it('verifies valid signed requests & responses and catches tampering and scope errors', () => {
    const sender = newEd25519Key();
    const responder = newEd25519Key();
    const payload = { profile: 'clearproof-trp-pilot-v3', receipt_id: 'a'.repeat(64) };
    const requestId = recordDigest('clearproof/trp-pilot-payload/v3', payload);

    const unsignedReq = {
      schema_version: 'clearproof-trp-pilot-request-v3',
      profile: 'clearproof-trp-pilot-v3',
      trp_version: '3.1.0',
      request_id: requestId,
      sender_did: 'did:web:a.example',
      recipient_did: 'did:web:b.example',
      sent_at: 1760000100,
      key_id: bilateralKeyId(sender.publicKeyHex),
      payload,
    };
    const signedReq = {
      ...unsignedReq,
      signature: signBody('clearproof/trp-pilot-request/v3', unsignedReq, sender.privateKey),
    };

    expect(
      verifyBilateralRequestOffline(signedReq, sender.publicKeyHex, {
        expectedSenderDid: 'did:web:a.example',
        expectedRecipientDid: 'did:web:b.example',
        now: 1760000100,
      }),
    ).toEqual({ valid: true, reasons: [] });

    // A malformed clock (e.g. Number('abc') from a CLI flag) must fail closed, not skip the check.
    for (const badNow of [Number.NaN, 1.5, -1]) {
      expect(verifyBilateralRequestOffline(signedReq, sender.publicKeyHex, { now: badNow })).toEqual({
        valid: false,
        reasons: ['invalid_now'],
      });
    }

    expect(verifyBilateralRequestOffline(null, sender.publicKeyHex)).toEqual({ valid: false, reasons: ['invalid_schema'] });
    expect(
      verifyBilateralRequestOffline({ schema_version: 'clearproof-trp-pilot-request-v3' }, sender.publicKeyHex),
    ).toEqual({ valid: false, reasons: ['malformed_request'] });

    expect(
      verifyBilateralRequestOffline({ ...signedReq, signature: '0'.repeat(128) }, sender.publicKeyHex),
    ).toEqual({ valid: false, reasons: ['invalid_signature'] });

    expect(
      verifyBilateralRequestOffline(
        { ...signedReq, request_id: 'f'.repeat(64) },
        responder.publicKeyHex,
        {
          expectedSenderDid: 'did:web:other.example',
          expectedRecipientDid: 'did:web:other2.example',
          now: 1760000000,
        },
      ),
    ).toEqual({
      valid: false,
      reasons: ['payload_digest_mismatch', 'key_id_mismatch', 'sender_did_mismatch', 'recipient_did_mismatch', 'sent_in_future'],
    });

    const unsignedRes = {
      schema_version: 'clearproof-trp-pilot-response-v3',
      profile: 'clearproof-trp-pilot-v3',
      trp_version: '3.1.0',
      request_id: requestId,
      receipt_id: 'a'.repeat(64),
      responder_did: 'did:web:b.example',
      sender_did: 'did:web:a.example',
      responded_at: 1760000105,
      key_id: bilateralKeyId(responder.publicKeyHex),
      outcome: 'accepted',
      reason: 'ok',
    };
    const signedRes = {
      ...unsignedRes,
      signature: signBody('clearproof/trp-pilot-response/v3', unsignedRes, responder.privateKey),
    };

    expect(
      verifyBilateralResponseOffline(signedRes, responder.publicKeyHex, {
        expectedRequestId: requestId,
        expectedReceiptId: 'a'.repeat(64),
        expectedResponderDid: 'did:web:b.example',
        now: 1760000105,
      }),
    ).toEqual({ valid: true, reasons: [] });

    expect(verifyBilateralResponseOffline(signedRes, responder.publicKeyHex, { now: Number.NaN })).toEqual({
      valid: false,
      reasons: ['invalid_now'],
    });

    expect(verifyBilateralResponseOffline(null, responder.publicKeyHex)).toEqual({ valid: false, reasons: ['invalid_schema'] });
    expect(
      verifyBilateralResponseOffline({ schema_version: 'clearproof-trp-pilot-response-v3' }, responder.publicKeyHex),
    ).toEqual({ valid: false, reasons: ['malformed_response'] });

    expect(
      verifyBilateralResponseOffline({ ...signedRes, signature: '0'.repeat(128) }, responder.publicKeyHex),
    ).toEqual({ valid: false, reasons: ['invalid_signature'] });

    expect(
      verifyBilateralResponseOffline(signedRes, sender.publicKeyHex, {
        expectedRequestId: '0'.repeat(64),
        expectedReceiptId: '1'.repeat(64),
        expectedResponderDid: 'did:web:other.example',
        now: 1760000000,
      }),
    ).toEqual({
      valid: false,
      reasons: ['key_id_mismatch', 'request_id_mismatch', 'receipt_id_mismatch', 'responder_did_mismatch', 'responded_in_future'],
    });
  });
});
