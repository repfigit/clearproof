import Link from 'next/link';
import {
  loadLegacyPlaygroundFixture,
  loadSyntheticQuorumFixture,
  loadSyntheticSupervisorPackFixture,
} from '../../src/playground-fixture';
import { RegulatorWorkbench } from './regulator-workbench';

export const metadata = {
  title: 'Proof verification playground',
  description:
    'Run real BN254 Groth16 pairing, inspect pilot-transfer-v3 8-signal statements, verify Ed25519 FATF supervisor packs, and reconcile N-of-M root quorums locally in your browser.',
  alternates: {
    canonical: '/playground',
  },
};

export default function PlaygroundPage() {
  const fixture = loadLegacyPlaygroundFixture();
  const packFixture = loadSyntheticSupervisorPackFixture();
  const quorumFixture = loadSyntheticQuorumFixture();

  return (
    <main className="x:mx-auto x:w-full x:max-w-(--nextra-content-width) x:px-4 x:py-12">
      <h1 className="x:text-3xl x:font-bold x:tracking-tight">In-browser proof verifier</h1>
      <p className="x:mt-3 x:text-gray-700 x:dark:text-gray-300">
        Inspect Clearproof&rsquo;s committed <strong>historical legacy 16-signal development fixture</strong> using real
        BN254 Groth16 pairing, test <strong>pilot-transfer-v3 (8-signal)</strong> boundary checks, verify signed{' '}
        <strong>FATF supervisor evidence packs</strong>, or reconcile <strong>N-of-M multi-operator root quorums</strong>{' '}
        via WebCrypto inside your browser — zero server calls, zero cloning.
      </p>
      <p className="x:mt-2 x:text-sm x:text-gray-600 x:dark:text-gray-400">
        Pre-audit development artifact only; never authorizes a transfer. For the full{' '}
        <code>pilot-transfer-v3</code> workflow (encrypted PostgreSQL, RFC 9180 HPKE, EVM checkpoints), run{' '}
        <code>docker compose -f compose.pilot.yaml up --build</code> via the{' '}
        <Link className="x:underline" href="/docs/quickstart">
          Quick start
        </Link>{' '}
        or follow{' '}
        <Link className="x:underline" href="/docs/evaluate">
          Evaluate Clearproof
        </Link>
        .
      </p>

      <RegulatorWorkbench
        proof={fixture.proof}
        baselineSignals={fixture.publicSignals}
        vkey={fixture.vkey}
        vkeySha256={fixture.vkeySha256}
        samplePackJson={packFixture.packJson}
        samplePackPublicKeyHex={packFixture.publicKeyHex}
        sampleQuorumPolicyJson={quorumFixture.policyJson}
        sampleQuorumValidBundlesJson={quorumFixture.validBundlesJson}
        sampleQuorumConflictBundlesJson={quorumFixture.conflictBundlesJson}
        sampleQuorumReferenceNow={quorumFixture.referenceNow}
      />
    </main>
  );
}
