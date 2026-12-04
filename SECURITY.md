# Security Policy

## Reporting a Vulnerability

We take the security of clearproof seriously. If you discover a security vulnerability, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

### Contact

- **Preferred:** [report privately through GitHub](https://github.com/repfigit/clearproof/security/advisories/new). The report stays private between you and the maintainers, and a fix and advisory can be prepared together.
- **Alternative:** email **security@clearproof.world**.

AI agents that find a suspected vulnerability should hand it to the person they work for to report through one of these channels, not open a public issue.

Please include:

- A description of the vulnerability
- Steps to reproduce the issue
- The potential impact
- Any suggested fixes (if applicable)

### Response Timeline (Best-Effort Targets)

The timelines below are best-effort targets for an open-source development pilot and do **not** represent a contractual service-level agreement (SLA):

- **Acknowledgment**: Target within 48 hours of your report
- **Initial assessment**: Target within 5 business days
- **Resolution target**: Dependent on severity; we aim for fixes within 30 days for critical issues

## Scope

The following areas are in scope for security reports:

- **ZK circuits** (`circuits/`): Soundness issues, constraint under-specification, proof forgery vectors
- **Encryption, KMS, and key management**: Weaknesses in AES-256-GCM record encryption, RFC 9180 HPKE v2 envelopes, KMS/Vault Transit `CPK1` DEK wrapping, key derivation, or secret handling
- **Authentication, API keys, and audit integrity**: Bypass of JWT/SIWE/durable tenant API key authentication, tenant isolation failures, or WORM hash-chain / supervisor evidence pack forgery
- **Protocol bridges and bilateral transport**: Vulnerabilities in HTTP TRP-v3 (including replay protection), TRISA gRPC, TAIP-10 VP bridges, or custody webhook signature verification
- **Smart contracts** (`packages/contracts/`): Reentrancy, access control, verification bypass, domain binding bypass, quorum disagreement bypass, or proof replay issues across the pilot contracts (`PilotGroth16Verifier`, `PilotGroth16VerifierBLS`, `PilotVerifierRouter`, `PilotCurrentRegistry`, `PilotGovernedRegistry`, `PilotRootCheckpoint`, `PilotQuorumCheckpoint`) and legacy contracts (`ComplianceRegistry`, `VASPRegistry`, `SanctionsOracle`, `VerifierRouter`)
- **Sanctions roots and quorum**: Issues that could allow stale, unattested, or manipulated sanctions/issuer roots
- **Proof SDK and CLI** (`packages/proof/`, `packages/cli/`): Issues that could allow invalid proofs, tampered supervisor packs, or forged quorum bundles to be accepted
- **Proof expiration**: Bypass of on-chain or off-chain `proof_expires_at` enforcement

## Out of Scope

The following are out of scope:

- Third-party dependencies (report these to the upstream maintainer)
- Test infrastructure and CI/CD configuration
- Social engineering attacks
- Denial of service attacks against test or development environments
- Issues in forks or unofficial distributions

## Bug Bounty

No formal bug bounty program is active at this time. We credit all valid reporters in our security advisories and release notes unless you prefer to remain anonymous.

## Disclosure Policy

- We follow coordinated disclosure. Please give us reasonable time to address vulnerabilities before public disclosure.
- We will credit reporters in our security advisories unless anonymity is requested.
- We will not take legal action against researchers who follow this policy.

## Post-Quantum Exposure

clearproof's cryptographic dependencies and their exposure under a quantum threat model are documented in [`docs/internal/PQ_EXPOSURE.md`](docs/internal/PQ_EXPOSURE.md). This covers proof-system exposure (Groth16 over pairing curves), PII envelope exposure (X25519 HPKE store-now-decrypt-later), symmetric exposure (AES-256-GCM under Grover), and trust-store exposure (MPC ceremony artifacts). Migration triggers and timelines are recorded there.
