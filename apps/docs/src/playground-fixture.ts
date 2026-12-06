import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from 'node:crypto';
import { canonicalJsonString, GENESIS_WORM_HASH } from './regulator-verifier';

export interface SyntheticSupervisorPackFixture {
  packJson: string;
  publicKeyHex: string;
}

let cachedPackFixture: SyntheticSupervisorPackFixture | null = null;

/** Build a deterministic, Ed25519-signed synthetic FATF supervisor evidence pack (zero PII) for the browser verifier. */
export function loadSyntheticSupervisorPackFixture(): SyntheticSupervisorPackFixture {
  if (cachedPackFixture !== null) return cachedPackFixture;
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const seed = Buffer.alloc(32, 0x42);
  const privateKey = createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: 'der', type: 'pkcs8' });
  const spki = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const publicKeyHex = spki.subarray(spki.length - 32).toString('hex');
  const keyId = createHash('sha256')
    .update('clearproof/worm-checkpoint-key/v1\0', 'ascii')
    .update(Buffer.from(publicKeyHex, 'hex'))
    .digest('hex');

  const tenantId = 'vasp-demo-eu';
  const entry1Base = {
    tenant_id: tenantId,
    sequence: 1,
    prev_hash: GENESIS_WORM_HASH,
    event_type: 'policy_approved',
    actor_id: 'did:web:vasp-a.example',
    transfer_ref: 'tr-demo-0001',
    occurred_at: 1770000010,
    metadata: { policy_version: 1, profile: 'pilot-transfer-v3' },
  };
  const hash1 = createHash('sha256')
    .update('clearproof/worm-audit-entry/v1\0', 'ascii')
    .update(canonicalJsonString(entry1Base), 'utf8')
    .digest('hex');
  const entry2Base = {
    tenant_id: tenantId,
    sequence: 2,
    prev_hash: hash1,
    event_type: 'authorization_consumed',
    actor_id: 'did:web:vasp-a.example',
    transfer_ref: 'tr-demo-0001',
    occurred_at: 1770000025,
    metadata: { chain_id: 11155111, asset_kind: 'slip44:60', result: 'ALLOW' },
  };
  const hash2 = createHash('sha256')
    .update('clearproof/worm-audit-entry/v1\0', 'ascii')
    .update(canonicalJsonString(entry2Base), 'utf8')
    .digest('hex');

  const entries = [
    { ...entry1Base, entry_hash: hash1, metadata_redacted: false },
    { ...entry2Base, entry_hash: hash2, metadata_redacted: false },
  ];
  const csv = [
    'sequence,event_type,actor_id,transfer_ref,occurred_at,entry_hash',
    `1,policy_approved,did:web:vasp-a.example,tr-demo-0001,1770000010,${hash1}`,
    `2,authorization_consumed,did:web:vasp-a.example,tr-demo-0001,1770000025,${hash2}`,
  ].join('\n');

  const unsignedCheckpoint = {
    schema_version: 'clearproof-worm-checkpoint-v1',
    tenant_id: tenantId,
    from_sequence: 1,
    to_sequence: 2,
    entry_count: 2,
    head_hash: hash2,
    signed_at: 1770000030,
    key_id: keyId,
  };
  const sigMsg = Buffer.concat([
    Buffer.from('clearproof/worm-checkpoint/v1\0', 'ascii'),
    Buffer.from(canonicalJsonString(unsignedCheckpoint), 'utf8'),
  ]);
  const signature = cryptoSign(null, sigMsg, privateKey).toString('hex');

  const entriesSha256 = createHash('sha256').update(canonicalJsonString(entries), 'utf8').digest('hex');
  const csvSha256 = createHash('sha256').update(csv, 'utf8').digest('hex');
  const supervisionSummary = {
    framework: 'FATF-R15-R16-Supervision-2025',
    chain_verified: true,
    entry_count: entries.length,
    total_ledger_entries: entries.length,
    sar_anti_tipping_off_enforced: true,
    redacted_field_count: 0,
    first_occurred_at: 1770000010,
    last_occurred_at: 1770000025,
  };
  const packManifest = {
    schema_version: 'clearproof-supervisor-evidence-pack-v1',
    tenant_id: tenantId,
    exported_at: 1770000030,
    key_id: keyId,
    from_sequence: 1,
    to_sequence: 2,
    entry_count: 2,
    head_hash: hash2,
    entries_sha256: entriesSha256,
    csv_sha256: csvSha256,
    supervision_summary: supervisionSummary,
  };
  const packSigMsg = Buffer.concat([
    Buffer.from('clearproof/supervisor-pack/v1\0', 'ascii'),
    Buffer.from(canonicalJsonString(packManifest), 'utf8'),
  ]);
  const packSignature = cryptoSign(null, packSigMsg, privateKey).toString('hex');

  const pack = {
    schema_version: 'clearproof-supervisor-evidence-pack-v1',
    tenant_id: tenantId,
    exported_at: 1770000030,
    entries,
    csv,
    checksums: {
      entries_sha256: entriesSha256,
      csv_sha256: csvSha256,
    },
    checkpoint: { ...unsignedCheckpoint, signature },
    supervision_summary: supervisionSummary,
    pack_signature: packSignature,
  };
  cachedPackFixture = { packJson: JSON.stringify(pack, null, 2), publicKeyHex };
  return cachedPackFixture;
}

export interface SyntheticQuorumFixture {
  policyJson: string;
  validBundlesJson: string;
  conflictBundlesJson: string;
  referenceNow: number;
}

let cachedQuorumFixture: SyntheticQuorumFixture | null = null;

/** Build deterministic 2-of-3 Ed25519-signed root quorum fixtures (valid agreement + disagreement halt, zero PII). */
export function loadSyntheticQuorumFixture(): SyntheticQuorumFixture {
  if (cachedQuorumFixture !== null) return cachedQuorumFixture;
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const makeOperator = (fillByte: number) => {
    const seed = Buffer.alloc(32, fillByte);
    const privateKey = createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: 'der', type: 'pkcs8' });
    const spki = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
    const publicKeyHex = spki.subarray(spki.length - 32).toString('hex');
    const keyId = createHash('sha256')
      .update('clearproof/root-key/v1\0', 'ascii')
      .update(Buffer.from(publicKeyHex, 'hex'))
      .digest('hex');
    return { privateKey, publicKeyHex, keyId };
  };

  const op1 = makeOperator(0x51);
  const op2 = makeOperator(0x52);
  const op3 = makeOperator(0x53);

  const tenantId = 'vasp-demo-eu';
  const chainId = 11155111;
  const registryAddress = '0x1111111111111111111111111111111111111111';
  const kind = 'sanctions-root';
  const issuedAt = 1770000000;
  const expiresAt = 1770003600;
  const referenceNow = 1770000100;

  const policy = {
    tenant_id: tenantId,
    chain_id: chainId,
    registry_address: registryAddress,
    kind,
    threshold: 2,
    max_staleness_seconds: 3600,
    authorities: [op1, op2, op3].map(op => ({
      public_key: op.publicKeyHex,
      tenant_id: tenantId,
      chain_id: chainId,
      registry_address: registryAddress,
      kinds: [kind],
      not_before: issuedAt - 3600,
      not_after: expiresAt + 86400,
      compromised_at: null,
      issuer_dids: [],
    })),
  };

  const signBundle = (root: string, signers: Array<{ privateKey: ReturnType<typeof createPrivateKey>; keyId: string }>) => {
    const snapshot = {
      schema_version: 'clearproof-root-snapshot-v1',
      proof_profile: 'clearproof-credential-v1',
      tenant_id: tenantId,
      chain_id: chainId,
      registry_address: registryAddress,
      kind,
      issuer_did: null,
      root,
      tree_depth: 20,
      source_digest: 'a'.repeat(64),
      revision: 1,
      previous_digest: null,
      issued_at: issuedAt,
      expires_at: expiresAt,
      key_id: signers[0].keyId,
    };
    const msg = Buffer.concat([
      Buffer.from('clearproof/root-approval/v1\0', 'ascii'),
      Buffer.from(canonicalJsonString(snapshot), 'utf8'),
    ]);
    return {
      schema_version: 'clearproof-root-quorum-v1',
      snapshot,
      attestations: signers.map((signer, idx) => ({
        key_id: signer.keyId,
        signed_at: issuedAt + 10 + idx,
        signature: cryptoSign(null, msg, signer.privateKey).toString('hex'),
      })),
    };
  };

  const bundleA = signBundle('5184729184729184729184729184729184729184729184729184729184729', [op1, op2]);
  const bundleB = signBundle('9994729184729184729184729184729184729184729184729184729184729', [op2, op3]);

  cachedQuorumFixture = {
    policyJson: JSON.stringify(policy, null, 2),
    validBundlesJson: JSON.stringify([bundleA], null, 2),
    conflictBundlesJson: JSON.stringify([bundleA, bundleB], null, 2),
    referenceNow,
  };
  return cachedQuorumFixture;
}
