import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import {
  GENESIS_WORM_HASH,
  bilateralKeyId,
  canonicalBytes,
  computeWormEntryHash,
  recordDigest,
  verifyBilateralRequestOffline,
  verifyBilateralResponseOffline,
  verifySupervisorPackOffline,
  wormCheckpointKeyId,
} from '@clearproof/proof';

export interface SandboxSummary {
  profile: 'pilot-transfer-v3';
  originatorDid: string;
  beneficiaryDid: string;
  requestId: string;
  receiptId: string;
  requestVerified: boolean;
  responseVerified: boolean;
  supervisorPackVerified: boolean;
  tamperDetected: boolean;
  tamperReasons: string[];
  checkpointPublicKeyHex: string;
  outDir: string | null;
}

function generateEd25519Pair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const publicKeyHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');
  return { publicKeyHex, privateKey };
}

function signDomainMessage(domain: string, unsignedBody: Record<string, unknown>, privateKey: ReturnType<typeof generateEd25519Pair>['privateKey']): string {
  const msg = Buffer.concat([Buffer.from(`${domain}\0`, 'ascii'), canonicalBytes(unsignedBody)]);
  return cryptoSign(null, msg, privateKey).toString('hex');
}

export function runTwoVaspSandbox(options: { outDir?: string; now?: number } = {}): SandboxSummary {
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const originatorDid = 'did:web:vasp-a.sandbox.clearproof.example';
  const beneficiaryDid = 'did:web:vasp-b.sandbox.clearproof.example';
  const tenantId = 'sandbox-vasp-a';

  const vaspA = generateEd25519Pair();
  const vaspB = generateEd25519Pair();
  const auditSigner = generateEd25519Pair();

  const receiptId = recordDigest('clearproof/sandbox-receipt/v1', {
    originator: originatorDid,
    beneficiary: beneficiaryDid,
    issued_at: now,
  });

  const payload: Record<string, unknown> = {
    profile: 'clearproof-trp-pilot-v3',
    ivms101_profile: 'clearproof-transfer-information-v1',
    receipt_id: receiptId,
    transfer_summary: {
      asset: 'USDC',
      chain_id: 11155111,
      amount_minor: '5000000000',
      evaluated_at: now,
    },
    privacy_note: 'Synthetic sandbox demonstration only; zero real PII.',
  };
  const requestId = recordDigest('clearproof/trp-pilot-payload/v3', payload);

  const unsignedRequest: Record<string, unknown> = {
    schema_version: 'clearproof-trp-pilot-request-v3',
    profile: 'clearproof-trp-pilot-v3',
    trp_version: '3.1.0',
    request_id: requestId,
    sender_did: originatorDid,
    recipient_did: beneficiaryDid,
    sent_at: now,
    key_id: bilateralKeyId(vaspA.publicKeyHex),
    payload,
  };
  const signedRequest = {
    ...unsignedRequest,
    signature: signDomainMessage('clearproof/trp-pilot-request/v3', unsignedRequest, vaspA.privateKey),
  };
  const requestCheck = verifyBilateralRequestOffline(signedRequest, vaspA.publicKeyHex, {
    expectedSenderDid: originatorDid,
    expectedRecipientDid: beneficiaryDid,
    now,
  });

  const unsignedResponse: Record<string, unknown> = {
    schema_version: 'clearproof-trp-pilot-response-v3',
    profile: 'clearproof-trp-pilot-v3',
    trp_version: '3.1.0',
    request_id: requestId,
    receipt_id: receiptId,
    responder_did: beneficiaryDid,
    sender_did: originatorDid,
    responded_at: now,
    key_id: bilateralKeyId(vaspB.publicKeyHex),
    outcome: 'accepted',
    reason: 'Verified pilot-transfer-v3 sandbox evidence',
  };
  const signedResponse = {
    ...unsignedResponse,
    signature: signDomainMessage('clearproof/trp-pilot-response/v3', unsignedResponse, vaspB.privateKey),
  };
  const responseCheck = verifyBilateralResponseOffline(signedResponse, vaspB.publicKeyHex, {
    expectedRequestId: requestId,
    expectedReceiptId: receiptId,
    expectedResponderDid: beneficiaryDid,
    now,
  });

  // Build hash-chained WORM audit entries with BSA § 5318(g)(2) SAR anti-tipping-off redaction.
  const entry1Hash = computeWormEntryHash({
    tenant_id: tenantId,
    sequence: 1,
    prev_hash: GENESIS_WORM_HASH,
    event_type: 'bilateral_request_sent',
    actor_id: 'sandbox-operator',
    transfer_ref: requestId,
    occurred_at: now,
    metadata: { recipient_did: beneficiaryDid, trp_version: '3.1.0' },
  });
  const entry2InternalMeta = {
    outcome: 'accepted',
    responder_did: beneficiaryDid,
    sar_review_flag: true, // Redacted prior to supervisor export per BSA § 5318(g)(2).
  };
  const entry2Hash = computeWormEntryHash({
    tenant_id: tenantId,
    sequence: 2,
    prev_hash: entry1Hash,
    event_type: 'bilateral_response_accepted',
    actor_id: 'sandbox-operator',
    transfer_ref: requestId,
    occurred_at: now + 1,
    metadata: entry2InternalMeta,
  });

  const exportedEntries = [
    {
      sequence: 1,
      entry_id: 'sandbox-entry-1',
      prev_hash: GENESIS_WORM_HASH,
      entry_hash: entry1Hash,
      event_type: 'bilateral_request_sent',
      actor_id: 'sandbox-operator',
      transfer_ref: requestId,
      occurred_at: now,
      metadata: { recipient_did: beneficiaryDid, trp_version: '3.1.0' },
      metadata_redacted: false,
    },
    {
      sequence: 2,
      entry_id: 'sandbox-entry-2',
      prev_hash: entry1Hash,
      entry_hash: entry2Hash,
      event_type: 'bilateral_response_accepted',
      actor_id: 'sandbox-operator',
      transfer_ref: requestId,
      occurred_at: now + 1,
      metadata: { outcome: 'accepted', responder_did: beneficiaryDid },
      metadata_redacted: true,
    },
  ];

  const csvLines = [
    'sequence,entry_id,event_type,actor_id,transfer_ref,occurred_at,entry_hash',
    ...exportedEntries.map((e) =>
      [e.sequence, e.entry_id, e.event_type, e.actor_id, e.transfer_ref, e.occurred_at, e.entry_hash].join(','),
    ),
  ];
  const csvText = `${csvLines.join('\n')}\n`;

  const unsignedCheckpoint: Record<string, unknown> = {
    schema_version: 'clearproof-worm-checkpoint-v1',
    tenant_id: tenantId,
    from_sequence: 1,
    to_sequence: 2,
    entry_count: 2,
    head_hash: entry2Hash,
    signed_at: now + 2,
    key_id: wormCheckpointKeyId(auditSigner.publicKeyHex),
  };
  const checkpoint = {
    ...unsignedCheckpoint,
    signature: signDomainMessage('clearproof/worm-checkpoint/v1', unsignedCheckpoint, auditSigner.privateKey),
  };

  const entriesSha256 = createHash('sha256').update(canonicalBytes(exportedEntries)).digest('hex');
  const csvSha256 = createHash('sha256').update(Buffer.from(csvText, 'utf8')).digest('hex');
  const supervisionSummary = {
    framework: 'FATF-R15-R16-Supervision-2025',
    chain_verified: true,
    entry_count: 2,
    total_ledger_entries: 2,
    sar_anti_tipping_off_enforced: true,
    redacted_field_count: 1,
    first_occurred_at: now,
    last_occurred_at: now + 1,
  };
  const packManifest: Record<string, unknown> = {
    schema_version: 'clearproof-supervisor-evidence-pack-v1',
    tenant_id: tenantId,
    exported_at: now + 2,
    key_id: unsignedCheckpoint.key_id,
    from_sequence: 1,
    to_sequence: 2,
    entry_count: 2,
    head_hash: entry2Hash,
    entries_sha256: entriesSha256,
    csv_sha256: csvSha256,
    supervision_summary: supervisionSummary,
  };

  const supervisorPack = {
    schema_version: 'clearproof-supervisor-evidence-pack-v1',
    tenant_id: tenantId,
    exported_at: now + 2,
    checkpoint,
    entries: exportedEntries,
    csv: csvText,
    checksums: {
      entries_sha256: entriesSha256,
      csv_sha256: csvSha256,
    },
    supervision_summary: supervisionSummary,
    pack_signature: signDomainMessage('clearproof/supervisor-pack/v1', packManifest, auditSigner.privateKey),
  };

  const packCheck = verifySupervisorPackOffline(supervisorPack, auditSigner.publicKeyHex);
  const tamperedPack = structuredClone(supervisorPack);
  tamperedPack.entries[0].event_type = 'tampered_event';
  const tamperCheck = verifySupervisorPackOffline(tamperedPack, auditSigner.publicKeyHex);

  let resolvedOutDir: string | null = null;
  if (options.outDir) {
    resolvedOutDir = path.resolve(options.outDir);
    fs.mkdirSync(resolvedOutDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(resolvedOutDir, 'bilateral-request.json'), JSON.stringify(signedRequest, null, 2) + '\n', { mode: 0o600 });
    fs.writeFileSync(path.join(resolvedOutDir, 'bilateral-response.json'), JSON.stringify(signedResponse, null, 2) + '\n', { mode: 0o600 });
    fs.writeFileSync(path.join(resolvedOutDir, 'supervisor-pack.json'), JSON.stringify(supervisorPack, null, 2) + '\n', { mode: 0o600 });
    fs.writeFileSync(path.join(resolvedOutDir, 'checkpoint-public-key.hex'), `${auditSigner.publicKeyHex}\n`, { mode: 0o600 });
  }

  return {
    profile: 'pilot-transfer-v3',
    originatorDid,
    beneficiaryDid,
    requestId,
    receiptId,
    requestVerified: requestCheck.valid,
    responseVerified: responseCheck.valid,
    supervisorPackVerified: packCheck.valid,
    tamperDetected: !tamperCheck.valid,
    tamperReasons: tamperCheck.reasons,
    checkpointPublicKeyHex: auditSigner.publicKeyHex,
    outDir: resolvedOutDir,
  };
}

export const sandboxCommand = new Command('sandbox')
  .description('Run a turnkey pure-Node two-VASP TRP-v3 bilateral + WORM supervisor-pack sandbox (no Python or DB required)')
  .option('--out <dir>', 'Write synthetic bilateral messages, supervisor pack, and checkpoint public key to this directory')
  .option('--json', 'Emit machine-readable JSON summary', false)
  .action((opts: { out?: string; json?: boolean }) => {
    const summary = runTwoVaspSandbox({ outDir: opts.out });
    if (opts.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log('=== Clearproof Two-VASP Bilateral & Supervision Sandbox (synthetic) ===');
      console.log(`Originator:  ${summary.originatorDid}`);
      console.log(`Beneficiary: ${summary.beneficiaryDid}`);
      console.log(`[1/4] TRP-v3 bilateral request verified:   ${summary.requestVerified}`);
      console.log(`[2/4] TRP-v3 bilateral response verified:  ${summary.responseVerified}`);
      console.log(`[3/4] FATF supervisor pack verified:       ${summary.supervisorPackVerified}`);
      console.log(`[4/4] Tamper detection triggered:          ${summary.tamperDetected} (${summary.tamperReasons.join(', ')})`);
      if (summary.outDir) {
        console.log(`\nArtifacts written to: ${summary.outDir}`);
        console.log(`Verify offline with:  clearproof verify-pack --pack ${path.join(summary.outDir, 'supervisor-pack.json')} --public-key ${summary.checkpointPublicKeyHex}`);
      }
    }
    process.exitCode = 0;
  });
