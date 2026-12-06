import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';

vi.mock('snarkjs', () => ({
  groth16: {
    verify: vi.fn().mockResolvedValue(true),
  },
}));

import {
  reconcileRootQuorumOffline,
  verifyPilotProof,
  verifyRootQuorumOffline,
  verifySupervisorPackOffline,
} from '../src/pilot-verifier.js';

const here = dirname(fileURLToPath(import.meta.url));
const vectorPath = resolve(here, '../../../tests/vectors/parity/verifier_parity.json');
const vectors = JSON.parse(readFileSync(vectorPath, 'utf8'));

describe('cross-language verifier parity (Node SDK)', () => {
  it('enforces quorum strict majority and 16-operator cap identically to Python', () => {
    const q = vectors.quorum_reconciliation;
    const ok = verifyRootQuorumOffline(q.bundle_a, vectors.quorum_policies.valid_2_of_3, q.valid_now);
    expect(ok.valid).toBe(true);
    expect(ok.root).toBe('111');

    for (const invalid of vectors.quorum_policies.invalid_cases) {
      const res = verifyRootQuorumOffline(q.bundle_a, invalid.policy, q.valid_now);
      expect(res.valid, invalid.name).toBe(false);
      expect(res.reasons, invalid.name).toContain('invalid_policy');
    }
  });

  it('matches Python half-open expiry and canonical snapshot-digest reconciliation', () => {
    const q = vectors.quorum_reconciliation;
    expect(verifyRootQuorumOffline(q.bundle_a, q.policy, q.valid_now).valid).toBe(true);
    const expired = verifyRootQuorumOffline(q.bundle_a, q.policy, q.expired_now);
    expect(expired.valid).toBe(false);
    expect(expired.reasons).toContain('stale_or_expired_snapshot');

    expect(reconcileRootQuorumOffline([q.bundle_a], q.policy, q.valid_now)).toMatchObject({
      valid: true,
      root: '111',
    });

    // Same root, different expires_at -> distinct snapshot digest -> quorum_disagreement
    const sameRootConflict = reconcileRootQuorumOffline([q.bundle_a, q.bundle_a_alt_expires_at], q.policy, q.valid_now);
    expect(sameRootConflict.valid).toBe(false);
    expect(sameRootConflict.reasons).toContain('quorum_disagreement');

    const diffRootConflict = reconcileRootQuorumOffline([q.bundle_a, q.bundle_b], q.policy, q.valid_now);
    expect(diffRootConflict.valid).toBe(false);
    expect(diffRootConflict.reasons).toContain('quorum_disagreement');
    expect(diffRootConflict.conflictingRoots).toEqual(['111', '222']);

    // Mixed revision or mixed issuer scope must reject as mixed_scope_or_revision, not quorum_disagreement
    const mixedRev = reconcileRootQuorumOffline([q.bundle_a, q.bundle_a_rev2], q.policy, q.valid_now);
    expect(mixedRev).toEqual({ valid: false, root: null, conflictingRoots: [], reasons: ['mixed_scope_or_revision'] });

    const mixedIssuer = reconcileRootQuorumOffline(
      [q.bundle_issuer_a, q.bundle_issuer_b],
      q.issuance_policy,
      q.valid_now,
    );
    expect(mixedIssuer).toEqual({
      valid: false,
      root: null,
      conflictingRoots: [],
      reasons: ['mixed_scope_or_revision'],
    });
  });

  it('matches Python supervisor pack verification including forged redacted entry and hex case', () => {
    const s = vectors.supervisor_packs;
    expect(verifySupervisorPackOffline(s.valid_pack, s.public_key_hex)).toEqual({ valid: true, reasons: [] });

    const forged = verifySupervisorPackOffline(s.forged_redacted_pack, s.public_key_hex);
    expect(forged.valid).toBe(false);
    expect(forged.reasons).toContain('invalid_pack_signature');

    const upper = verifySupervisorPackOffline(s.uppercase_signature_pack, s.public_key_hex);
    expect(upper.valid).toBe(false);
    expect(upper.reasons).toContain('invalid_pack_signature');
  });

  it('enforces half-open proof expiry boundary [evaluated_at, proof_expires_at)', async () => {
    const p = vectors.proof_signals;
    const vkey = {
      protocol: 'groth16',
      curve: 'bn128',
      nPublic: 8,
      IC: Array.from({ length: 9 }, () => ['0', '1']),
    };
    const validRes = await verifyPilotProof({}, p.signals, vkey, {
      now: p.valid_now,
      expectedChainId: p.expected_chain_id,
      expectedRegistry: p.expected_registry,
    });
    expect(validRes.valid).toBe(true);

    const expiredRes = await verifyPilotProof({}, p.signals, vkey, {
      now: p.expired_now,
      expectedChainId: p.expected_chain_id,
      expectedRegistry: p.expected_registry,
    });
    expect(expiredRes.valid).toBe(false);
    expect(expiredRes.rejectionReasons).toContain('proof_expired');
  });
});
