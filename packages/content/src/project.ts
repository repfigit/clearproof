/** Public release facts. Both fields are this package's version; the release-version test rejects any other value. */
export const PROJECT_STATUS = Object.freeze({
  schemaVersion: 1,
  checkedAt: '2026-12-06',
  npmVersion: '0.11.0',
  sourceVersion: '0.11.0',
  proofProfile: 'pilot-transfer-v3',
  stage: 'Development pilot. The workflow runs locally with synthetic data, real proofs, a disposable database and a test chain. No customer deployment is established.',
  assurance: 'Circuits and contracts have not been independently audited. Proving keys are development-only.',
  capacity: 'Circuit capacity: 2^32 credential leaves per issuance root, 2^20 issuer leaves and 2^20 minus two sanctions addresses across configured 1–16 issuers. A persisted incremental issuance Merkle tree in PostgreSQL removes the former 1,024-enrollment rebuild ceiling, an optional native C Poseidon accelerator speeds up BN254 hashing, and pooled pairing workers reuse Node processes up to PAIRING_PROCESS_LIMIT (1–32, default 2). Production throughput has not been demonstrated; circuits and contracts remain unaudited with development-only proving keys.',
});
