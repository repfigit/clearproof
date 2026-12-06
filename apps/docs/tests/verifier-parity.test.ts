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
