import Link from 'next/link';
import { loadLegacyPlaygroundFixture } from '../../src/playground-fixture';
import { PlaygroundVerifier } from './verifier-client';

export const metadata = {
  title: 'Proof verification playground',
  description:
    'Run real BN254 Groth16 pairing locally in your browser against the committed historical development fixture and test tamper rejection.',
  alternates: {
    canonical: '/playground',
  },
};

export default function PlaygroundPage() {
  const fixture = loadLegacyPlaygroundFixture();

  return (
    <main className="x:mx-auto x:w-full x:max-w-(--nextra-content-width) x:px-4 x:py-12">
      <h1 className="x:text-3xl x:font-bold x:tracking-tight">In-browser proof verifier</h1>
      <p className="x:mt-3 x:text-gray-700 x:dark:text-gray-300">
        Inspect Clearproof&rsquo;s committed <strong>historical legacy 16-signal development fixture</strong> using real
        BN254 Groth16 pairing inside your browser — zero server calls, zero cloning. Mutate any public signal to see
        pairing reject tampered statements, and observe why a cryptographically valid proof can still fail policy
        evaluation (<code>threshold_mismatch</code>).
      </p>
      <p className="x:mt-2 x:text-sm x:text-gray-600 x:dark:text-gray-400">
        Pre-audit development artifact only; never authorizes a transfer. For the current 8-signal{' '}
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

      <PlaygroundVerifier
        proof={fixture.proof}
        baselineSignals={fixture.publicSignals}
        vkey={fixture.vkey}
        vkeySha256={fixture.vkeySha256}
      />
    </main>
  );
}
