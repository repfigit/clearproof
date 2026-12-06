import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  inspectPilotV3SignalsInBrowser,
  reconcileRootQuorumInBrowser,
  verifyRootQuorumInBrowser,
  verifySupervisorPackInBrowser,
} from '../src/regulator-verifier';

const here = dirname(fileURLToPath(import.meta.url));
const vectorPath = resolve(here, '../../../tests/vectors/parity/verifier_parity.json');
const vectors = JSON.parse(readFileSync(vectorPath, 'utf8'));

describe('cross-language verifier parity (Browser WebCrypto)', () => {
  it('enforces quorum strict majority and 16-operator cap identically to Python and Node', async () => {
    const q = vectors.quorum_reconciliation;
    const ok = await verifyRootQuorumInBrowser(
      JSON.stringify(q.bundle_a),
      JSON.stringify(vectors.quorum_policies.valid_2_of_3),
      q.valid_now,
    );
    expect(ok.valid).toBe(true);
    expect(ok.root).toBe('111');

    for (const invalid of vectors.quorum_policies.invalid_cases) {
      const res = await verifyRootQuorumInBrowser(
        JSON.stringify(q.bundle_a),
        JSON.stringify(invalid.policy),
        q.valid_now,
      );
      expect(res.valid, invalid.name).toBe(false);
      expect(res.reasons, invalid.name).toContain('invalid_policy');
    }
  });

  it('matches Python and Node half-open expiry and canonical snapshot-digest reconciliation', async () => {
    const q = vectors.quorum_reconciliation;
    const policyJson = JSON.stringify(q.policy);

    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), policyJson, q.valid_now)).valid).toBe(true);
    const expired = await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), policyJson, q.expired_now);
    expect(expired.valid).toBe(false);
    expect(expired.reasons).toContain('stale_or_expired_snapshot');

    const single = await reconcileRootQuorumInBrowser(JSON.stringify([q.bundle_a]), policyJson, q.valid_now);
    expect(single.valid).toBe(true);
    expect(single.root).toBe('111');

    // Same root, different expires_at -> distinct snapshot digest -> quorum_disagreement
    const sameRootConflict = await reconcileRootQuorumInBrowser(
      JSON.stringify([q.bundle_a, q.bundle_a_alt_expires_at]),
      policyJson,
      q.valid_now,
    );
    expect(sameRootConflict.valid).toBe(false);
    expect(sameRootConflict.reasons).toContain('quorum_disagreement');

    const diffRootConflict = await reconcileRootQuorumInBrowser(
      JSON.stringify([q.bundle_a, q.bundle_b]),
      policyJson,
      q.valid_now,
    );
    expect(diffRootConflict.valid).toBe(false);
    expect(diffRootConflict.reasons).toContain('quorum_disagreement');
    expect(diffRootConflict.conflicting_roots).toEqual(['111', '222']);

    // Mixed revision or mixed issuer scope must reject as mixed_scope_or_revision, not quorum_disagreement
    const mixedRev = await reconcileRootQuorumInBrowser(
      JSON.stringify([q.bundle_a, q.bundle_a_rev2]),
      policyJson,
      q.valid_now,
    );
    expect(mixedRev.valid).toBe(false);
    expect(mixedRev.reasons).toEqual(['mixed_scope_or_revision']);

    const mixedIssuer = await reconcileRootQuorumInBrowser(
      JSON.stringify([q.bundle_issuer_a, q.bundle_issuer_b]),
      JSON.stringify(q.issuance_policy),
      q.valid_now,
    );
    expect(mixedIssuer.valid).toBe(false);
    expect(mixedIssuer.reasons).toEqual(['mixed_scope_or_revision']);
  });

  it('enforces full RootSnapshot invariants in Browser WebCrypto (W1-#11)', async () => {
    const q = vectors.quorum_reconciliation;
    const policyJson = JSON.stringify(q.policy);
    const baseSnap = q.bundle_a.snapshot;
    const bn254Modulus = '21888242871839275222246405745257275088548364400416034343698204186575808495617';

    // Policy rejects zero registry address and non-canonical issuer_dids
    const zeroRegPolicy = { ...q.policy, registry_address: `0x${'0'.repeat(40)}` };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), JSON.stringify(zeroRegPolicy), q.valid_now)).reasons)
      .toEqual(['invalid_policy']);
    const badIssuerPolicy = {
      ...q.issuance_policy,
      authorities: q.issuance_policy.authorities.map((a: Record<string, unknown>) => ({ ...a, issuer_dids: ['did:web:a.example%3A443'] })),
    };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_issuer_a), JSON.stringify(badIssuerPolicy), q.valid_now)).reasons)
      .toEqual(['invalid_policy']);

    const malformedCases: Array<[string, Record<string, unknown>, string]> = [
      ['wrong proof_profile', { proof_profile: 'legacy' }, policyJson],
      ['root >= BN254 modulus', { root: bn254Modulus }, policyJson],
      ['root leading zero', { root: '01' }, policyJson],
      ['tree_depth > 32', { tree_depth: 33 }, policyJson],
      ['expires_at - issued_at > 86400', { expires_at: baseSnap.issued_at + 86401 }, policyJson],
      ['revision 1 with previous_digest', { revision: 1, previous_digest: 'b'.repeat(64) }, policyJson],
      ['revision 2 missing previous_digest', { revision: 2, previous_digest: null }, policyJson],
      ['sanctions-root carrying issuer_did', { issuer_did: 'did:web:issuer.example' }, policyJson],
      ['issuance-root missing issuer_did', { kind: 'issuance-root', issuer_did: null }, JSON.stringify(q.issuance_policy)],
      ['issuance-root non-canonical did:web', { kind: 'issuance-root', issuer_did: 'did:web:issuer.example:..' }, JSON.stringify(q.issuance_policy)],
      ['extra unexpected snapshot key', { extra_field: 'x' }, policyJson],
    ];
    for (const [label, overrides, pJson] of malformedCases) {
      const mutated = { ...q.bundle_a, snapshot: { ...baseSnap, ...overrides } };
      const res = await verifyRootQuorumInBrowser(JSON.stringify(mutated), pJson, q.valid_now);
      expect(res.valid, label).toBe(false);
      expect(res.reasons, label).toEqual(['malformed_snapshot']);
    }

    // Non-safe integer field triggers noncanonical_snapshot
    const nonCanon = { ...q.bundle_a, snapshot: { ...baseSnap, float_field: 1.5 } };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(nonCanon), policyJson, q.valid_now)).reasons)
      .toEqual(['noncanonical_snapshot']);

    // > 64 attestations rejected as malformed_bundle
    const tooMany = { ...q.bundle_a, attestations: Array.from({ length: 65 }, () => q.bundle_a.attestations[0]) };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(tooMany), policyJson, q.valid_now)).reasons)
      .toEqual(['malformed_bundle']);

    // Duplicate/invalid authority kinds rejected as invalid_policy
    const dupKindsPolicy = {
      ...q.policy,
      authorities: q.policy.authorities.map((a: Record<string, unknown>) => ({ ...a, kinds: ['sanctions-root', 'sanctions-root'] })),
    };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), JSON.stringify(dupKindsPolicy), q.valid_now)).reasons)
      .toEqual(['invalid_policy']);

    // Unknown attestation with malformed key_id or signature rejected even if other signers reach quorum
    const badAttBundle = {
      ...q.bundle_a,
      attestations: [...q.bundle_a.attestations, { key_id: 'not-hex', signature: '0'.repeat(128), signed_at: 1500 }],
    };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(badAttBundle), policyJson, q.valid_now)).reasons)
      .toEqual(['malformed_attestation']);

    // Omitted Python-defaultable snapshot fields normalize identically and reconcile with the full snapshot
    const omittedSnap = { ...baseSnap } as Record<string, unknown>;
    delete omittedSnap.schema_version;
    delete omittedSnap.proof_profile;
    delete omittedSnap.issuer_did;
    delete omittedSnap.previous_digest;
    const omittedBundle = { ...q.bundle_a, snapshot: omittedSnap };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(omittedBundle), policyJson, q.valid_now)).valid).toBe(true);
    expect((await reconcileRootQuorumInBrowser(JSON.stringify([q.bundle_a, omittedBundle]), policyJson, q.valid_now)).valid).toBe(true);

    // Extra keys on bundle/policy/authority and explicit issuer_dids: null rejected; omitted bundle schema_version defaults
    expect((await verifyRootQuorumInBrowser(JSON.stringify({ ...q.bundle_a, extra: 1 }), policyJson, q.valid_now)).reasons)
      .toEqual(['malformed_bundle']);
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), JSON.stringify({ ...q.policy, extra: 1 }), q.valid_now)).reasons)
      .toEqual(['invalid_policy']);
    const nullIssuerPolicy = {
      ...q.policy,
      authorities: q.policy.authorities.map((a: Record<string, unknown>) => ({ ...a, issuer_dids: null })),
    };
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), JSON.stringify(nullIssuerPolicy), q.valid_now)).reasons)
      .toEqual(['invalid_policy']);
    const omittedBundleSchema = { ...q.bundle_a } as Record<string, unknown>;
    delete omittedBundleSchema.schema_version;
    expect((await verifyRootQuorumInBrowser(JSON.stringify(omittedBundleSchema), policyJson, q.valid_now)).valid).toBe(true);

    // Separate historical review clock (verifiedAt) enforces compromise cutoffs identically to Python and Node
    const histCompPolicy = {
      ...q.policy,
      authorities: q.policy.authorities.map((a: Record<string, unknown>, i: number) =>
        i === 1 ? { ...a, compromised_at: q.valid_now + 500 } : a,
      ),
    };
    const histPolicyJson = JSON.stringify(histCompPolicy);
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), histPolicyJson, q.valid_now, q.valid_now - 1)).reasons)
      .toEqual(['invalid_clock']);
    expect((await reconcileRootQuorumInBrowser(JSON.stringify([q.bundle_a]), histPolicyJson, q.valid_now, q.valid_now - 1)).reasons)
      .toEqual(['invalid_clock']);
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), histPolicyJson, q.valid_now, q.valid_now + 499)).valid)
      .toBe(true);
    expect((await verifyRootQuorumInBrowser(JSON.stringify(q.bundle_a), histPolicyJson, q.valid_now, q.valid_now + 500)).reasons)
      .toEqual(['insufficient_quorum']);
    expect((await reconcileRootQuorumInBrowser(JSON.stringify([q.bundle_a]), histPolicyJson, q.valid_now, q.valid_now + 500)).reasons)
      .toEqual(['insufficient_quorum']);
  });

  it('matches Python and Node supervisor pack verification', async () => {
    const s = vectors.supervisor_packs;
    const ok = await verifySupervisorPackInBrowser(JSON.stringify(s.valid_pack), s.public_key_hex);
    expect(ok.valid).toBe(true);
    expect(ok.reasons).toEqual([]);

    const forged = await verifySupervisorPackInBrowser(JSON.stringify(s.forged_redacted_pack), s.public_key_hex);
    expect(forged.valid).toBe(false);
    expect(forged.reasons).toContain('invalid_pack_signature');

    const upper = await verifySupervisorPackInBrowser(JSON.stringify(s.uppercase_signature_pack), s.public_key_hex);
    expect(upper.valid).toBe(false);
    expect(upper.reasons).toContain('invalid_pack_signature');
  });

  it('inspects the shared pilot-transfer-v3 proof signal vector cleanly', () => {
    const p = vectors.proof_signals;
    const res = inspectPilotV3SignalsInBrowser(p.signals, p.expected_chain_id);
    expect(res.valid).toBe(true);
    expect(res.decoded?.domain_registry).toBe(p.expected_registry);
  });
});
