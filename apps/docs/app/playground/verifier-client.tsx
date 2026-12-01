'use client';

import { useState } from 'react';
import {
  LEGACY_SIGNAL_LABELS,
  PLAYGROUND_PRESETS,
  verifyLegacyInBrowser,
  type PairingFn,
  type PlaygroundPreset,
  type PlaygroundVerifyResult,
} from '../../src/playground-verifier';

export interface PlaygroundClientProps {
  proof: Record<string, unknown>;
  baselineSignals: string[];
  vkey: Record<string, unknown>;
  vkeySha256: string;
  pairFn?: PairingFn;
}

export function PlaygroundVerifier({
  proof,
  baselineSignals,
  vkey,
  vkeySha256,
  pairFn,
}: PlaygroundClientProps) {
  const [signals, setSignals] = useState<string[]>(() => [...baselineSignals]);
  const [activePreset, setActivePreset] = useState<string>('baseline');
  const [running, setRunning] = useState<boolean>(false);
  const [result, setResult] = useState<PlaygroundVerifyResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runVerification(nextSignals: string[]) {
    setRunning(true);
    setError(null);
    try {
      const outcome = await verifyLegacyInBrowser(proof, nextSignals, vkey, vkeySha256, pairFn);
      setResult(outcome);
    } catch {
      setResult(null);
      setError('In-browser pairing failed unexpectedly. Reset the fixture and retry.');
    } finally {
      setRunning(false);
    }
  }

  function applyPreset(preset: PlaygroundPreset) {
    const nextSignals = preset.mutate(baselineSignals);
    setActivePreset(preset.id);
    setSignals(nextSignals);
    void runVerification(nextSignals);
  }

  function updateSignal(index: number, value: string) {
    setActivePreset('custom');
    setSignals(current => current.map((item, idx) => (idx === index ? value : item)));
  }

  const activeSummary =
    PLAYGROUND_PRESETS.find(item => item.id === activePreset)?.summary ??
    'Custom signal edit — click "Verify in browser" to run the BN254 Groth16 pairing check.';

  return (
    <div className="x:mt-6 x:space-y-6">
      <section className="x:rounded-lg x:border x:border-gray-200 x:dark:border-gray-800 x:p-5 x:space-y-4">
        <div className="x:flex x:flex-wrap x:items-center x:justify-between x:gap-3">
          <div>
            <h2 className="x:text-lg x:font-semibold">1. Pick a scenario or tamper with any signal</h2>
            <p className="x:text-sm x:text-gray-600 x:dark:text-gray-400">{activeSummary}</p>
          </div>
          <button
            type="button"
            disabled={running}
            onClick={() => void runVerification(signals)}
            className="x:rounded-md x:bg-indigo-600 x:px-4 x:py-2 x:text-sm x:font-semibold x:text-white x:hover:bg-indigo-500 x:disabled:opacity-50"
          >
            {running ? 'Verifying BN254 pairing…' : 'Verify in browser'}
          </button>
        </div>

        <div className="x:flex x:flex-wrap x:gap-2">
          {PLAYGROUND_PRESETS.map(preset => (
            <button
              key={preset.id}
              type="button"
              disabled={running}
              onClick={() => applyPreset(preset)}
              aria-pressed={activePreset === preset.id}
              className={
                activePreset === preset.id
                  ? 'x:rounded-md x:border x:border-indigo-500 x:bg-indigo-600/15 x:px-3 x:py-1.5 x:text-sm x:font-medium'
                  : 'x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm x:hover:bg-gray-100 x:dark:hover:bg-gray-800'
              }
            >
              {preset.label}
            </button>
          ))}
        </div>
      </section>

      <section
        aria-live="polite"
        className="x:rounded-lg x:border x:border-gray-200 x:dark:border-gray-800 x:p-5 x:space-y-3"
      >
        <h2 className="x:text-lg x:font-semibold">2. Local browser verification result</h2>
        {error && (
          <p role="alert" className="x:text-sm x:font-medium x:text-red-600 x:dark:text-red-400">
            {error}
          </p>
        )}
        {result ? (
          <div className="x:space-y-3">
            <div className="x:flex x:flex-wrap x:gap-2 x:text-sm x:font-semibold">
              <span
                data-testid="crypto-badge"
                className={
                  result.cryptographic_valid
                    ? 'x:rounded-full x:bg-emerald-500/15 x:px-3 x:py-1 x:text-emerald-700 x:dark:text-emerald-300'
                    : 'x:rounded-full x:bg-red-500/15 x:px-3 x:py-1 x:text-red-700 x:dark:text-red-300'
                }
              >
                {result.cryptographic_valid ? 'Groth16 pairing: VALID' : 'Groth16 pairing: REJECTED'}
              </span>
              <span
                data-testid="policy-badge"
                className="x:rounded-full x:bg-amber-500/15 x:px-3 x:py-1 x:text-amber-700 x:dark:text-amber-300"
              >
                {result.policy_accepted ? 'Policy: ACCEPTED' : 'Policy: REJECTED'}
              </span>
              <span className="x:rounded-full x:bg-gray-500/15 x:px-3 x:py-1 x:text-gray-700 x:dark:text-gray-300">
                {`${result.elapsed_ms} ms (client-side)`}
              </span>
            </div>
            <pre
              data-testid="verification-json"
              className="x:overflow-x-auto x:rounded x:bg-gray-100 x:dark:bg-gray-900 x:p-4 x:text-xs"
            >
              {JSON.stringify(result, null, 2)}
            </pre>
          </div>
        ) : (
          <p className="x:text-sm x:text-gray-600 x:dark:text-gray-400">
            Click any preset or &ldquo;Verify in browser&rdquo; to execute real BN254 Groth16 pairing locally via
            snarkjs WebAssembly — no proof data leaves your browser.
          </p>
        )}
      </section>

      <section className="x:rounded-lg x:border x:border-gray-200 x:dark:border-gray-800 x:p-5 x:space-y-3">
        <div className="x:flex x:items-center x:justify-between x:gap-2">
          <h2 className="x:text-lg x:font-semibold">3. Public signals (16 legacy fixture inputs)</h2>
          <span className="x:font-mono x:text-xs x:text-gray-500">
            {`vkey sha256: ${vkeySha256.slice(0, 16)}…`}
          </span>
        </div>
        <div className="x:grid x:grid-cols-1 x:gap-2 x:sm:grid-cols-2">
          {signals.map((value, index) => (
            <label key={LEGACY_SIGNAL_LABELS[index]} className="x:flex x:flex-col x:gap-1 x:text-xs">
              <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">
                {`[${index}] ${LEGACY_SIGNAL_LABELS[index]}`}
              </span>
              <input
                type="text"
                value={value}
                onChange={event => updateSignal(index, event.target.value)}
                className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:px-2.5 x:py-1.5 x:font-mono x:text-xs"
              />
            </label>
          ))}
        </div>
      </section>
    </div>
  );
}
