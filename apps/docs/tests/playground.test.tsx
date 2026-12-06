import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

const hookControl = vi.hoisted(() => ({
  intercept: false,
  states: [] as unknown[],
  cursor: 0,
}));

vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  return {
    ...actual,
    useState: (initial?: unknown) => {
      if (!hookControl.intercept) {
        return actual.useState(initial);
      }
      const idx = hookControl.cursor++;
      if (hookControl.states.length <= idx) {
        hookControl.states.push(typeof initial === 'function' ? (initial as () => unknown)() : initial);
      }
      const setter = (value: unknown) => {
        hookControl.states[idx] =
          typeof value === 'function' ? (value as (prev: unknown) => unknown)(hookControl.states[idx]) : value;
      };
      return [hookControl.states[idx], setter];
    },
  };
});

vi.mock('next/link', () => ({
  default: ({ href, children, ...props }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...props}>
      {children}
    </a>
  ),
}));

import PlaygroundPage, { metadata } from '../app/playground/page';
import { RegulatorWorkbench } from '../app/playground/regulator-workbench';
import {
  loadSyntheticQuorumFixture,
  loadSyntheticSupervisorPackFixture,
} from '../src/playground-fixture';
import {
  BN254_SCALAR_MODULUS,
  PILOT_V3_BASELINE_SIGNALS,
  PILOT_V3_PRESETS,
  canonicalJsonString,
  containsForbiddenKeys,
  inspectPilotV3SignalsInBrowser,
  isFieldElementString,
  reconcileRootQuorumInBrowser,
  verifyRootQuorumInBrowser,
  verifySupervisorPackInBrowser,
} from '../src/regulator-verifier';

describe('playground page', () => {
  it('renders the PlaygroundPage server component with metadata and no retired legacy fixture', () => {
    expect(metadata.title).toBe('Proof verification playground');
    expect(metadata.alternates).toEqual({ canonical: '/playground' });
    const html = renderToStaticMarkup(PlaygroundPage());
    expect(html).toContain('In-browser proof verifier');
    expect(html).toContain('pilot-transfer-v3 (8-signal)');
    expect(html).not.toContain('Legacy 16-signal');
  });

  it('validates canonical BN254 field elements', () => {
    expect(isFieldElementString('0')).toBe(true);
    expect(isFieldElementString(BN254_SCALAR_MODULUS.toString())).toBe(false);
    expect(isFieldElementString((BN254_SCALAR_MODULUS - BigInt(1)).toString())).toBe(true);
    expect(isFieldElementString('01')).toBe(false);
    expect(isFieldElementString(1)).toBe(false);
  });
});

describe('RegulatorWorkbench, pilot-transfer-v3 inspector, and WebCrypto supervisor pack verifier', () => {
  it('inspects pilot-transfer-v3 8-signal statements and rejects invalid shapes/windows/domains', () => {
    const ok = inspectPilotV3SignalsInBrowser(PILOT_V3_BASELINE_SIGNALS, 11155111);
    expect(ok.valid).toBe(true);
    expect(ok.decoded?.domain_chain_id).toBe(11155111);
    expect(ok.decoded?.lifetime_seconds).toBe(300);

    expect(inspectPilotV3SignalsInBrowser(['1']).rejection_reasons).toEqual(['invalid_signal_count']);
    expect(inspectPilotV3SignalsInBrowser(Array(8).fill('bad')).rejection_reasons).toEqual(['malformed_public_signals']);
    expect(inspectPilotV3SignalsInBrowser(PILOT_V3_BASELINE_SIGNALS, 1).rejection_reasons).toEqual(['chain_id_mismatch']);

    for (const preset of PILOT_V3_PRESETS) {
      const mutated = preset.mutate(PILOT_V3_BASELINE_SIGNALS);
      expect(mutated).toHaveLength(8);
      const res = inspectPilotV3SignalsInBrowser(mutated, 11155111);
      expect(res.valid).toBe(preset.id === 'valid-sepolia');
    }
  });

  it('verifies deterministic synthetic FATF supervisor pack via WebCrypto and detects every tamper mode', async () => {
    const fixture = loadSyntheticSupervisorPackFixture();
    // Second call exercises fixture cache.
    expect(loadSyntheticSupervisorPackFixture()).toBe(fixture);

    const valid = await verifySupervisorPackInBrowser(fixture.packJson, fixture.publicKeyHex);
    expect(valid.valid).toBe(true);
    expect(valid.entry_count).toBe(2);
    expect(valid.reasons).toEqual([]);

    // Canonical JSON & forbidden key edge cases
    expect(canonicalJsonString([null, true, 'a', 42, { b: 1, a: 2 }])).toBe('[null,true,"a",42,{"a":2,"b":1}]');
    expect(() => canonicalJsonString(1.5)).toThrow('Non-integer number');
    expect(() => canonicalJsonString(undefined)).toThrow('Unsupported value');
    expect(containsForbiddenKeys([{ nested: { sar_filed: true } }])).toBe(true);
    expect(containsForbiddenKeys(['ok'])).toBe(false);

    // Invalid JSON / schema / malformed pack
    expect((await verifySupervisorPackInBrowser('{bad', fixture.publicKeyHex)).reasons).toEqual(['invalid_json']);
    expect((await verifySupervisorPackInBrowser('{}', fixture.publicKeyHex)).reasons).toEqual(['invalid_schema']);
    expect(
      (await verifySupervisorPackInBrowser(
        JSON.stringify({ schema_version: 'clearproof-supervisor-evidence-pack-v1', entries: [] }),
        fixture.publicKeyHex,
      )).reasons,
    ).toEqual(['malformed_pack']);

    // Bad pubkey, bad signature, tenant mismatch, csv/entries checksum mismatch, SAR flag, broken chain, entry hash, head hash, redacted entry
    const base = JSON.parse(fixture.packJson) as Record<string, unknown>;
    expect((await verifySupervisorPackInBrowser(fixture.packJson, 'badkey')).reasons).toContain('invalid_checkpoint_signature');

    const badSig = structuredClone(base) as Record<string, unknown>;
    (badSig.checkpoint as Record<string, unknown>).signature = '0'.repeat(128);
    expect((await verifySupervisorPackInBrowser(JSON.stringify(badSig), fixture.publicKeyHex)).reasons).toContain(
      'invalid_checkpoint_signature',
    );
    const badSigFormat = structuredClone(base) as Record<string, unknown>;
    (badSigFormat.checkpoint as Record<string, unknown>).signature = 'short';
    expect((await verifySupervisorPackInBrowser(JSON.stringify(badSigFormat), fixture.publicKeyHex)).reasons).toContain(
      'invalid_checkpoint_signature',
    );

    const badTenant = structuredClone(base) as Record<string, unknown>;
    badTenant.tenant_id = 'other-tenant';
    expect((await verifySupervisorPackInBrowser(JSON.stringify(badTenant), fixture.publicKeyHex)).reasons).toContain(
      'checkpoint_tenant_mismatch',
    );

    const badCsvAndSar = structuredClone(base) as Record<string, unknown>;
    badCsvAndSar.csv = 'tampered';
    ((badCsvAndSar.entries as Array<Record<string, unknown>>)[0].metadata as Record<string, unknown>).sar_review_flag = true;
    const sarRes = await verifySupervisorPackInBrowser(JSON.stringify(badCsvAndSar), fixture.publicKeyHex);
    expect(sarRes.reasons).toContain('entries_checksum_mismatch');
    expect(sarRes.reasons).toContain('csv_checksum_mismatch');
    expect(sarRes.reasons).toContain('forbidden_sar_or_pii_key_present');
    expect(sarRes.reasons).toContain('entry_hash_mismatch');

    const brokenChain = structuredClone(base) as Record<string, unknown>;
    (brokenChain.entries as Array<Record<string, unknown>>)[1].sequence = 99;
    const chainRes = await verifySupervisorPackInBrowser(JSON.stringify(brokenChain), fixture.publicKeyHex);
    expect(chainRes.reasons).toContain('broken_hash_chain');
    expect(chainRes.reasons).toContain('head_hash_mismatch');

    const redacted = structuredClone(base) as Record<string, unknown>;
    (redacted.entries as Array<Record<string, unknown>>)[0].metadata_redacted = true;
    (redacted.checkpoint as Record<string, unknown>).key_id = 123;
    const redRes = await verifySupervisorPackInBrowser(JSON.stringify(redacted), fixture.publicKeyHex);
    expect(redRes.checkpoint_key_id).toBeNull();
    expect(redRes.reasons).toContain('entries_checksum_mismatch');

    // Truncated chain with recomputed (unsigned) checksums must not verify against the signed checkpoint.
    const { createHash } = await import('node:crypto');
    const truncated = structuredClone(base) as Record<string, unknown>;
    const keptEntries = (truncated.entries as unknown[]).slice(0, 1);
    truncated.entries = keptEntries;
    (truncated.checksums as Record<string, unknown>).entries_sha256 = createHash('sha256')
      .update(canonicalJsonString(keptEntries))
      .digest('hex');
    const truncRes = await verifySupervisorPackInBrowser(JSON.stringify(truncated), fixture.publicKeyHex);
    expect(truncRes.valid).toBe(false);
    expect(truncRes.reasons).toContain('checkpoint_range_mismatch');
    expect(truncRes.reasons).toContain('invalid_pack_signature');
    expect(truncRes.reasons).not.toContain('entries_checksum_mismatch');

    // Forging a redacted entry (even with recomputed checksums) must fail pack_signature.
    const forgedRedacted = structuredClone(base) as Record<string, unknown>;
    const forgedEntries = forgedRedacted.entries as Array<Record<string, unknown>>;
    forgedEntries[0].metadata_redacted = true;
    forgedEntries[0].actor_id = 'forged-actor';
    (forgedRedacted.checksums as Record<string, unknown>).entries_sha256 = createHash('sha256')
      .update(canonicalJsonString(forgedEntries))
      .digest('hex');
    const forgedRes = await verifySupervisorPackInBrowser(JSON.stringify(forgedRedacted), fixture.publicKeyHex);
    expect(forgedRes.valid).toBe(false);
    expect(forgedRes.reasons).toEqual(['invalid_pack_signature']);

    // Caller-authored entry spoofing a reserved system event_type must fail with spoofed_system_event_type.
    const spoofedOrigin = structuredClone(base) as Record<string, unknown>;
    const spoofedEntries = spoofedOrigin.entries as Array<Record<string, unknown>>;
    spoofedEntries[0].entry_origin = 'caller';
    spoofedEntries[0].event_type = 'authorization-consumed';
    const spoofedRes = await verifySupervisorPackInBrowser(JSON.stringify(spoofedOrigin), fixture.publicKeyHex);
    expect(spoofedRes.valid).toBe(false);
    expect(spoofedRes.reasons).toContain('spoofed_system_event_type');
  });

  it('verifies and reconciles deterministic N-of-M root quorum bundles via WebCrypto with fail-closed edge cases', async () => {
    const q = loadSyntheticQuorumFixture();
    // Second call exercises cache.
    expect(loadSyntheticQuorumFixture()).toBe(q);

    const bundles = JSON.parse(q.validBundlesJson) as Array<Record<string, unknown>>;
    const singleBundleJson = JSON.stringify(bundles[0]);

    const okSingle = await verifyRootQuorumInBrowser(singleBundleJson, q.policyJson, q.referenceNow);
    expect(okSingle.valid).toBe(true);
    expect(okSingle.valid_signers).toBe(2);
    expect(okSingle.threshold).toBe(2);
    expect(okSingle.root).toBeTruthy();

    const okRec = await reconcileRootQuorumInBrowser(q.validBundlesJson, q.policyJson, q.referenceNow);
    expect(okRec.valid).toBe(true);
    expect(okRec.conflicting_roots).toEqual([]);

    const conflict = await reconcileRootQuorumInBrowser(q.conflictBundlesJson, q.policyJson, q.referenceNow);
    expect(conflict.valid).toBe(false);
    expect(conflict.reasons).toEqual(['quorum_disagreement']);
    expect(conflict.conflicting_roots).toHaveLength(2);

    // Clock / JSON / policy / empty bundles errors
    expect((await verifyRootQuorumInBrowser(singleBundleJson, q.policyJson, -1)).reasons).toEqual(['invalid_clock']);
    expect((await reconcileRootQuorumInBrowser(q.validBundlesJson, q.policyJson, -1)).reasons).toEqual(['invalid_clock']);
    expect((await verifyRootQuorumInBrowser('{bad', q.policyJson, q.referenceNow)).reasons).toEqual(['invalid_json']);
    expect((await reconcileRootQuorumInBrowser('{bad', q.policyJson, q.referenceNow)).reasons).toEqual(['invalid_json']);
    expect((await verifyRootQuorumInBrowser(singleBundleJson, 'null', q.referenceNow)).reasons).toEqual(['invalid_policy']);
    expect((await reconcileRootQuorumInBrowser(q.validBundlesJson, '{}', q.referenceNow)).reasons).toEqual(['invalid_policy']);
    expect((await reconcileRootQuorumInBrowser('[]', q.policyJson, q.referenceNow)).reasons).toEqual(['empty_bundles']);

    // Policy validation branches: bad authority, bad compromised_at, bad issuer_dids, duplicate authority key
    const basePolicy = JSON.parse(q.policyJson) as Record<string, unknown>;
    const badAuth = structuredClone(basePolicy) as { authorities: Array<Record<string, unknown>> };
    badAuth.authorities[0].public_key = 'not-hex';
    expect((await verifyRootQuorumInBrowser(singleBundleJson, JSON.stringify(badAuth), q.referenceNow)).reasons).toEqual([
      'invalid_policy',
    ]);

    const badComp = structuredClone(basePolicy) as { authorities: Array<Record<string, unknown>> };
    badComp.authorities[0].compromised_at = -5;
    expect((await verifyRootQuorumInBrowser(singleBundleJson, JSON.stringify(badComp), q.referenceNow)).reasons).toEqual([
      'invalid_policy',
    ]);

    const badIssuerDids = structuredClone(basePolicy) as { authorities: Array<Record<string, unknown>> };
    badIssuerDids.authorities[0].issuer_dids = [123];
    expect(
      (await verifyRootQuorumInBrowser(singleBundleJson, JSON.stringify(badIssuerDids), q.referenceNow)).reasons,
    ).toEqual(['invalid_policy']);

    const dupKey = structuredClone(basePolicy) as { authorities: Array<Record<string, unknown>> };
    dupKey.authorities[1].public_key = dupKey.authorities[0].public_key;
    expect((await verifyRootQuorumInBrowser(singleBundleJson, JSON.stringify(dupKey), q.referenceNow)).reasons).toEqual([
      'invalid_policy',
    ]);

    // Non-majority thresholds (e.g. 1-of-3) and >16 operators are rejected to match PilotQuorumCheckpoint.
    const nonMajority = structuredClone(basePolicy) as Record<string, unknown>;
    nonMajority.threshold = 1;
    expect((await verifyRootQuorumInBrowser(singleBundleJson, JSON.stringify(nonMajority), q.referenceNow)).reasons).toEqual([
      'invalid_policy',
    ]);
    const tooManyOps = structuredClone(basePolicy) as { threshold: number; authorities: Array<Record<string, unknown>> };
    tooManyOps.threshold = 9;
    tooManyOps.authorities = Array.from({ length: 17 }, () => tooManyOps.authorities[0]);
    expect((await verifyRootQuorumInBrowser(singleBundleJson, JSON.stringify(tooManyOps), q.referenceNow)).reasons).toEqual([
      'invalid_policy',
    ]);

    // Bundle / snapshot / scope / staleness / attestation / duplicate / insufficient quorum
    expect((await verifyRootQuorumInBrowser('{}', q.policyJson, q.referenceNow)).reasons).toEqual(['malformed_bundle']);
    const badSnap = structuredClone(bundles[0]) as Record<string, unknown>;
    (badSnap.snapshot as Record<string, unknown>).root = '';
    expect((await verifyRootQuorumInBrowser(JSON.stringify(badSnap), q.policyJson, q.referenceNow)).reasons).toEqual([
      'malformed_snapshot',
    ]);

    const badScope = structuredClone(bundles[0]) as Record<string, unknown>;
    (badScope.snapshot as Record<string, unknown>).tenant_id = 'other-tenant';
    expect((await verifyRootQuorumInBrowser(JSON.stringify(badScope), q.policyJson, q.referenceNow)).reasons).toEqual([
      'scope_mismatch',
    ]);

    expect((await verifyRootQuorumInBrowser(singleBundleJson, q.policyJson, q.referenceNow + 10000)).reasons).toEqual([
      'stale_or_expired_snapshot',
    ]);

    const badAtt = structuredClone(bundles[0]) as { attestations: Array<Record<string, unknown>> };
    badAtt.attestations[0] = { key_id: 123 };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(badAtt), q.policyJson, q.referenceNow)).reasons).toEqual([
      'malformed_attestation',
    ]);

    const dupAtt = structuredClone(bundles[0]) as { attestations: Array<Record<string, unknown>> };
    dupAtt.attestations[1] = structuredClone(dupAtt.attestations[0]);
    expect((await verifyRootQuorumInBrowser(JSON.stringify(dupAtt), q.policyJson, q.referenceNow)).reasons).toEqual([
      'duplicate_operator_attestation',
    ]);

    // Unknown operator + compromised operator + issuance-root issuer_did check + bad signature -> insufficient_quorum
    const compPolicy = structuredClone(basePolicy) as { authorities: Array<Record<string, unknown>> };
    compPolicy.authorities[0].compromised_at = q.referenceNow - 1;
    delete compPolicy.authorities[1].compromised_at;
    delete compPolicy.authorities[1].issuer_dids;
    const compRes = await verifyRootQuorumInBrowser(singleBundleJson, JSON.stringify(compPolicy), q.referenceNow);
    expect(compRes.reasons).toEqual(['insufficient_quorum']);
    expect(compRes.valid_signers).toBe(1);

    const issuancePolicy = structuredClone(basePolicy) as Record<string, unknown> & {
      authorities: Array<Record<string, unknown>>;
    };
    issuancePolicy.kind = 'issuance-root';
    for (const a of issuancePolicy.authorities) {
      a.kinds = ['issuance-root'];
      a.issuer_dids = ['did:web:issuer.example'];
    }
    const issuanceBundle = structuredClone(bundles[0]) as { snapshot: Record<string, unknown> };
    issuanceBundle.snapshot.kind = 'issuance-root';
    issuanceBundle.snapshot.issuer_did = 'did:web:other.example';
    expect(
      (await verifyRootQuorumInBrowser(JSON.stringify(issuanceBundle), JSON.stringify(issuancePolicy), q.referenceNow))
        .reasons,
    ).toEqual(['insufficient_quorum']);

    // signed_at is outside the signature: authority validity uses the signed snapshot issued_at.
    const issuedAt = (bundles[0].snapshot as { issued_at: number }).issued_at;
    const lateAuthPolicy = structuredClone(basePolicy) as { authorities: Array<Record<string, unknown>> };
    lateAuthPolicy.authorities[1].not_before = issuedAt + 5; // op2 activated after the snapshot was issued
    const forgedSignedAt = structuredClone(bundles[0]) as { attestations: Array<Record<string, unknown>> };
    forgedSignedAt.attestations[1].signed_at = issuedAt + 50; // forged into op2's window
    const lateRes = await verifyRootQuorumInBrowser(
      JSON.stringify(forgedSignedAt),
      JSON.stringify(lateAuthPolicy),
      q.referenceNow,
    );
    expect(lateRes.reasons).toEqual(['insufficient_quorum']);
    expect(lateRes.valid_signers).toBe(1);
    for (const signedAt of [0, q.referenceNow + 999_999]) {
      const rewritten = structuredClone(bundles[0]) as { attestations: Array<Record<string, unknown>> };
      for (const att of rewritten.attestations) att.signed_at = signedAt;
      const res = await verifyRootQuorumInBrowser(JSON.stringify(rewritten), q.policyJson, q.referenceNow);
      expect(res.valid).toBe(true);
      expect(res.valid_signers).toBe(2);
    }

    // Root kinds must match the Python RootKind literal: 'issuer-root' is a valid policy kind,
    // and the old browser-only 'authorized-issuer-root' spelling is refused.
    for (const [kind, isPolicyValid] of [
      ['issuer-root', true],
      ['authorized-issuer-root', false],
    ] as const) {
      const kindPolicy = structuredClone(basePolicy) as Record<string, unknown> & {
        authorities: Array<Record<string, unknown>>;
      };
      kindPolicy.kind = kind;
      for (const a of kindPolicy.authorities) a.kinds = [kind];
      const kindBundle = structuredClone(bundles[0]) as { snapshot: Record<string, unknown> };
      kindBundle.snapshot.kind = kind;
      const kindRes = await verifyRootQuorumInBrowser(JSON.stringify(kindBundle), JSON.stringify(kindPolicy), q.referenceNow);
      expect(kindRes.valid).toBe(false); // snapshot was signed as sanctions-root
      expect(kindRes.reasons.includes('invalid_policy')).toBe(!isPolicyValid);
    }

    const tamperedBundle = structuredClone(bundles[0]) as { attestations: Array<Record<string, unknown>> };
    tamperedBundle.attestations[0].signature = '0'.repeat(128);
    expect(
      (await reconcileRootQuorumInBrowser(JSON.stringify([tamperedBundle]), q.policyJson, q.referenceNow)).reasons,
    ).toEqual(['insufficient_quorum']);
  });

  it('exercises all three RegulatorWorkbench tabs and interactive handlers', async () => {
    const pack = loadSyntheticSupervisorPackFixture();
    const quorum = loadSyntheticQuorumFixture();
    hookControl.intercept = true;
    hookControl.states = [];
    hookControl.cursor = 0;

    try {
      const renderWorkbench = () => {
        hookControl.cursor = 0;
        return RegulatorWorkbench({
          samplePackJson: pack.packJson,
          samplePackPublicKeyHex: pack.publicKeyHex,
          sampleQuorumPolicyJson: quorum.policyJson,
          sampleQuorumValidBundlesJson: quorum.validBundlesJson,
          sampleQuorumConflictBundlesJson: quorum.conflictBundlesJson,
          sampleQuorumReferenceNow: quorum.referenceNow,
        });
      };

      const findAll = (node: unknown, predicate: (el: React.ReactElement) => boolean): React.ReactElement[] => {
        const matches: React.ReactElement[] = [];
        const visit = (current: unknown) => {
          if (Array.isArray(current)) {
            current.forEach(visit);
            return;
          }
          if (current && typeof current === 'object' && 'type' in current && 'props' in current) {
            const el = current as React.ReactElement<{ children?: unknown }>;
            if (predicate(el)) matches.push(el);
            visit(el.props.children);
          }
        };
        visit(node);
        return matches;
      };

      const flush = () => new Promise(resolve => setTimeout(resolve, 25));

      // Tab 1 (pilot-v3 default)
      let tree = renderWorkbench();
      const tabButtons = findAll(tree, el => el.type === 'button' && (el.props as { role?: string }).role === 'tab');
      expect(tabButtons).toHaveLength(3);
      expect(JSON.stringify(tree)).not.toContain('Legacy 16-signal');
      expect(JSON.stringify(tree)).toContain('pilot-transfer-v3 (8-signal) boundary inspector');
      const pilotButtons = findAll(tree, el => el.type === 'button');
      (pilotButtons[4].props as { onClick: () => void }).onClick(); // second preset (Lifetime > 300s)
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('invalid_proof_window');
      const pilotInputs = findAll(tree, el => el.type === 'input');
      (pilotInputs[3].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: '0' },
      });
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('zero_nullifier');

      // Switch to Tab 2 (FATF supervisor pack)
      (tabButtons[1].props as { onClick: () => void }).onClick();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('FATF Supervisor Pack offline verifier');
      const packButtons = findAll(tree, el => el.type === 'button');
      // Verify button
      (packButtons[3].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Supervisor pack: VALID');

      // Presets: valid, inject SAR flag, tamper signature
      (findAll(tree, el => el.type === 'button')[4].props as { onClick: () => void }).onClick();
      await flush();
      (findAll(tree, el => el.type === 'button')[5].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Supervisor pack: REJECTED');
      (findAll(tree, el => el.type === 'button')[6].props as { onClick: () => void }).onClick();
      await flush();

      // Edit pubkey input & textarea + running state
      const pubInput = findAll(tree, el => el.type === 'input')[0];
      (pubInput.props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: pack.publicKeyHex },
      });
      const textArea = findAll(tree, el => el.type === 'textarea')[0];
      (textArea.props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: pack.packJson },
      });
      hookControl.states[5] = true;
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Verifying WebCrypto');

      // Switch to Tab 3 (N-of-M root quorum)
      (tabButtons[2].props as { onClick: () => void }).onClick();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('N-of-M Root Quorum offline verifier');
      // Verify quorum offline button
      (findAll(tree, el => el.type === 'button')[3].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Root quorum: ACCEPTED');

      // Preset 1: Valid 2-of-3 quorum
      (findAll(tree, el => el.type === 'button')[4].props as { onClick: () => void }).onClick();
      await flush();
      // Preset 2: Trigger operator disagreement halt
      (findAll(tree, el => el.type === 'button')[5].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Root quorum: HALTED (DISAGREEMENT)');
      // Preset 3: Tamper operator signature
      (findAll(tree, el => el.type === 'button')[6].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Root quorum: REJECTED');

      // Edit policy & bundles textareas back to valid inputs, then test independent now & verified_at clocks
      const quorumTextAreas = findAll(tree, el => el.type === 'textarea');
      (quorumTextAreas[0].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: quorum.policyJson },
      });
      (quorumTextAreas[1].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: quorum.validBundlesJson },
      });
      tree = renderWorkbench();

      // Edit freshness clock (now) and compromise review clock (verified_at) independently
      const quorumInputs = findAll(tree, el => el.type === 'input');
      expect(quorumInputs).toHaveLength(2);
      // Invalid non-numeric clock fails closed with invalid_clock
      (quorumInputs[0].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: 'not-a-timestamp' },
      });
      tree = renderWorkbench();
      (findAll(tree, el => el.type === 'button')[3].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('invalid_clock');

      // Blank verified_at defaults review clock to now
      (quorumInputs[0].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: String(quorum.referenceNow) },
      });
      (quorumInputs[1].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: '' },
      });
      tree = renderWorkbench();
      (findAll(tree, el => el.type === 'button')[3].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Root quorum: ACCEPTED');

      // Independent historical now + later verified_at review clock (e.g. post-signing compromise review)
      (quorumInputs[1].props as { onChange: (e: { target: { value: string } }) => void }).onChange({
        target: { value: String(quorum.referenceNow + 120) },
      });
      tree = renderWorkbench();
      (findAll(tree, el => el.type === 'button')[3].props as { onClick: () => void }).onClick();
      await flush();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Root quorum: ACCEPTED');

      hookControl.states[9] = true;
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('Verifying quorum');

      // Switch back to Tab 1
      (findAll(tree, el => el.type === 'button' && (el.props as { role?: string }).role === 'tab')[0].props as {
        onClick: () => void;
      }).onClick();
      tree = renderWorkbench();
      expect(JSON.stringify(tree)).toContain('pilot-transfer-v3 (8-signal) boundary inspector');
    } finally {
      hookControl.intercept = false;
      hookControl.states = [];
      hookControl.cursor = 0;
    }
  });
});
