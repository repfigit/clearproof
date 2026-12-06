'use client';

import { useState } from 'react';
import {
  PILOT_V3_BASELINE_SIGNALS,
  PILOT_V3_PRESETS,
  PILOT_V3_SIGNAL_LABELS,
  inspectPilotV3SignalsInBrowser,
  reconcileRootQuorumInBrowser,
  verifySupervisorPackInBrowser,
  type BrowserRootQuorumResult,
  type BrowserSupervisorVerifyResult,
  type PilotV3InspectionResult,
} from '../../src/regulator-verifier';

export type WorkbenchTab = 'pilot-v3' | 'supervisor-pack' | 'quorum';

export interface RegulatorWorkbenchProps {
  samplePackJson: string;
  samplePackPublicKeyHex: string;
  sampleQuorumPolicyJson: string;
  sampleQuorumValidBundlesJson: string;
  sampleQuorumConflictBundlesJson: string;
  sampleQuorumReferenceNow: number;
}

export function RegulatorWorkbench({
  samplePackJson,
  samplePackPublicKeyHex,
  sampleQuorumPolicyJson,
  sampleQuorumValidBundlesJson,
  sampleQuorumConflictBundlesJson,
  sampleQuorumReferenceNow,
}: RegulatorWorkbenchProps) {
  const [activeTab, setActiveTab] = useState<WorkbenchTab>('pilot-v3');

  // Tab 1: pilot-transfer-v3 8-signal inspector state
  const [pilotSignals, setPilotSignals] = useState<string[]>(() => [...PILOT_V3_BASELINE_SIGNALS]);
  const [pilotResult, setPilotResult] = useState<PilotV3InspectionResult>(() =>
    inspectPilotV3SignalsInBrowser(PILOT_V3_BASELINE_SIGNALS, 11155111),
  );

  // Tab 2: FATF Supervisor Evidence Pack WebCrypto verifier state
  const [packJson, setPackJson] = useState<string>(samplePackJson);
  const [pubKeyHex, setPubKeyHex] = useState<string>(samplePackPublicKeyHex);
  const [packRunning, setPackRunning] = useState<boolean>(false);
  const [packResult, setPackResult] = useState<BrowserSupervisorVerifyResult | null>(null);

  // Tab 3: N-of-M Root Quorum WebCrypto verifier & disagreement halt state
  const [quorumPolicyJson, setQuorumPolicyJson] = useState<string>(sampleQuorumPolicyJson);
  const [quorumBundlesJson, setQuorumBundlesJson] = useState<string>(sampleQuorumValidBundlesJson);
  const [quorumRunning, setQuorumRunning] = useState<boolean>(false);
  const [quorumResult, setQuorumResult] = useState<BrowserRootQuorumResult | null>(null);
  const [quorumNowInput, setQuorumNowInput] = useState<string>(String(sampleQuorumReferenceNow));
  const [quorumVerifiedAtInput, setQuorumVerifiedAtInput] = useState<string>(String(sampleQuorumReferenceNow));

  function applyPilotPreset(nextSignals: string[]) {
    setPilotSignals(nextSignals);
    setPilotResult(inspectPilotV3SignalsInBrowser(nextSignals, 11155111));
  }

  function updatePilotSignal(index: number, value: string) {
    const next = pilotSignals.map((item, idx) => (idx === index ? value : item));
    setPilotSignals(next);
    setPilotResult(inspectPilotV3SignalsInBrowser(next, 11155111));
  }

  async function runPackVerify(jsonText: string, keyHex: string) {
    setPackRunning(true);
    try {
      setPackResult(await verifySupervisorPackInBrowser(jsonText, keyHex));
    } finally {
      setPackRunning(false);
    }
  }

  function applyPackMutation(mutator: (parsed: Record<string, unknown>) => void) {
    const parsed = JSON.parse(samplePackJson) as Record<string, unknown>;
    mutator(parsed);
    const nextJson = JSON.stringify(parsed, null, 2);
    setPackJson(nextJson);
    setPubKeyHex(samplePackPublicKeyHex);
    void runPackVerify(nextJson, samplePackPublicKeyHex);
  }

  function parseQuorumEpochInput(raw: string): number {
    const trimmed = raw.trim();
    if (!/^(0|[1-9][0-9]*)$/.test(trimmed)) return Number.NaN;
    return Number(trimmed);
  }

  async function runQuorumVerify(
    bundlesText: string,
    policyText: string,
    nowText: string = quorumNowInput,
    verifiedAtText: string = quorumVerifiedAtInput,
  ) {
    setQuorumRunning(true);
    try {
      const nowEpoch = parseQuorumEpochInput(nowText);
      const verifiedAtEpoch = verifiedAtText.trim() === '' ? undefined : parseQuorumEpochInput(verifiedAtText);
      setQuorumResult(await reconcileRootQuorumInBrowser(bundlesText, policyText, nowEpoch, verifiedAtEpoch));
    } finally {
      setQuorumRunning(false);
    }
  }

  function applyQuorumPreset(nextBundlesJson: string) {
    const refNow = String(sampleQuorumReferenceNow);
    setQuorumPolicyJson(sampleQuorumPolicyJson);
    setQuorumBundlesJson(nextBundlesJson);
    setQuorumNowInput(refNow);
    setQuorumVerifiedAtInput(refNow);
    void runQuorumVerify(nextBundlesJson, sampleQuorumPolicyJson, refNow, refNow);
  }

  const tabButtonClass = (tab: WorkbenchTab) =>
    activeTab === tab
      ? 'x:rounded-md x:border x:border-indigo-500 x:bg-indigo-600/15 x:px-3.5 x:py-2 x:text-sm x:font-semibold'
      : 'x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3.5 x:py-2 x:text-sm x:hover:bg-gray-100 x:dark:hover:bg-gray-800';

  return (
    <div className="x:mt-6 x:space-y-6">
      <div role="tablist" aria-label="Verification workbench mode" className="x:flex x:flex-wrap x:gap-2">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'pilot-v3'}
          onClick={() => setActiveTab('pilot-v3')}
          className={tabButtonClass('pilot-v3')}
        >
          pilot-transfer-v3 (8-signal)
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'supervisor-pack'}
          onClick={() => setActiveTab('supervisor-pack')}
          className={tabButtonClass('supervisor-pack')}
        >
          FATF supervisor pack (WebCrypto)
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'quorum'}
          onClick={() => setActiveTab('quorum')}
          className={tabButtonClass('quorum')}
        >
          N-of-M root quorum (WebCrypto)
        </button>
      </div>

      {activeTab === 'pilot-v3' && (
        <div className="x:space-y-4">
          <section className="x:rounded-lg x:border x:border-gray-200 x:dark:border-gray-800 x:p-5 x:space-y-4">
            <h2 className="x:text-lg x:font-semibold">pilot-transfer-v3 (8-signal) boundary inspector</h2>
            <p className="x:text-sm x:text-gray-600 x:dark:text-gray-400">
              Inspects BN254 scalar bounds, 300-second proof lifetime ceiling, nonzero nullifier, and Sepolia (11155111)
              domain binding with zero server calls.
            </p>
            <div className="x:flex x:flex-wrap x:gap-2">
              {PILOT_V3_PRESETS.map(preset => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => applyPilotPreset(preset.mutate(PILOT_V3_BASELINE_SIGNALS))}
                  className="x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm x:hover:bg-gray-100 x:dark:hover:bg-gray-800"
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <div className="x:grid x:grid-cols-1 x:gap-2 x:sm:grid-cols-2">
              {pilotSignals.map((value, index) => (
                <label key={PILOT_V3_SIGNAL_LABELS[index]} className="x:flex x:flex-col x:gap-1 x:text-xs">
                  <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">
                    {`[${index}] ${PILOT_V3_SIGNAL_LABELS[index]}`}
                  </span>
                  <input
                    type="text"
                    value={value}
                    onChange={event => updatePilotSignal(index, event.target.value)}
                    className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:px-2.5 x:py-1.5 x:font-mono x:text-xs"
                  />
                </label>
              ))}
            </div>
            <pre
              data-testid="pilot-v3-json"
              className="x:overflow-x-auto x:rounded x:bg-gray-100 x:dark:bg-gray-900 x:p-4 x:text-xs"
            >
              {JSON.stringify(pilotResult, null, 2)}
            </pre>
          </section>
        </div>
      )}

      {activeTab === 'supervisor-pack' && (
        <div className="x:space-y-4">
          <section className="x:rounded-lg x:border x:border-gray-200 x:dark:border-gray-800 x:p-5 x:space-y-4">
            <div className="x:flex x:flex-wrap x:items-center x:justify-between x:gap-3">
              <div>
                <h2 className="x:text-lg x:font-semibold">FATF Supervisor Pack offline verifier</h2>
                <p className="x:text-sm x:text-gray-600 x:dark:text-gray-400">
                  Verifies SHA-256 checksums, BSA § 5318(g)(2) SAR redaction, WORM hash-chain continuity, and Ed25519
                  checkpoint signatures via browser WebCrypto.
                </p>
              </div>
              <button
                type="button"
                disabled={packRunning}
                onClick={() => void runPackVerify(packJson, pubKeyHex)}
                className="x:rounded-md x:bg-indigo-600 x:px-4 x:py-2 x:text-sm x:font-semibold x:text-white x:hover:bg-indigo-500 x:disabled:opacity-50"
              >
                {packRunning ? 'Verifying WebCrypto…' : 'Verify pack offline'}
              </button>
            </div>

            <div className="x:flex x:flex-wrap x:gap-2">
              <button
                type="button"
                onClick={() => applyPackMutation(() => undefined)}
                className="x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm"
              >
                Valid signed pack
              </button>
              <button
                type="button"
                onClick={() =>
                  applyPackMutation(p => {
                    const entries = p.entries as Array<Record<string, unknown>>;
                    entries[0].metadata = { ...(entries[0].metadata as Record<string, unknown>), sar_review_flag: true };
                  })
                }
                className="x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm"
              >
                Inject BSA SAR flag
              </button>
              <button
                type="button"
                onClick={() =>
                  applyPackMutation(p => {
                    const ck = p.checkpoint as Record<string, unknown>;
                    ck.signature = '0'.repeat(128);
                  })
                }
                className="x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm"
              >
                Tamper checkpoint signature
              </button>
            </div>

            <label className="x:flex x:flex-col x:gap-1 x:text-xs">
              <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">Ed25519 Checkpoint Public Key (64 hex)</span>
              <input
                type="text"
                value={pubKeyHex}
                onChange={event => setPubKeyHex(event.target.value)}
                className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:px-2.5 x:py-1.5 x:font-mono x:text-xs"
              />
            </label>

            <label className="x:flex x:flex-col x:gap-1 x:text-xs">
              <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">Supervisor Pack JSON</span>
              <textarea
                rows={10}
                value={packJson}
                onChange={event => setPackJson(event.target.value)}
                className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:p-2.5 x:font-mono x:text-xs"
              />
            </label>

            {packResult && (
              <div className="x:space-y-2">
                <span
                  data-testid="supervisor-pack-badge"
                  className={
                    packResult.valid
                      ? 'x:inline-block x:rounded-full x:bg-emerald-500/15 x:px-3 x:py-1 x:text-sm x:font-semibold x:text-emerald-700 x:dark:text-emerald-300'
                      : 'x:inline-block x:rounded-full x:bg-red-500/15 x:px-3 x:py-1 x:text-sm x:font-semibold x:text-red-700 x:dark:text-red-300'
                  }
                >
                  {packResult.valid ? 'Supervisor pack: VALID' : 'Supervisor pack: REJECTED'}
                </span>
                <pre
                  data-testid="supervisor-pack-json"
                  className="x:overflow-x-auto x:rounded x:bg-gray-100 x:dark:bg-gray-900 x:p-4 x:text-xs"
                >
                  {JSON.stringify(packResult, null, 2)}
                </pre>
              </div>
            )}
          </section>
        </div>
      )}

      {activeTab === 'quorum' && (
        <div className="x:space-y-4">
          <section className="x:rounded-lg x:border x:border-gray-200 x:dark:border-gray-800 x:p-5 x:space-y-4">
            <div className="x:flex x:flex-wrap x:items-center x:justify-between x:gap-3">
              <div>
                <h2 className="x:text-lg x:font-semibold">N-of-M Root Quorum offline verifier</h2>
                <p className="x:text-sm x:text-gray-600 x:dark:text-gray-400">
                  Verifies multi-operator Ed25519 root quorum bundles (<code>clearproof-root-quorum-v1</code>) via
                  browser WebCrypto and halts fail-closed on conflicting operator roots.
                </p>
              </div>
              <button
                type="button"
                disabled={quorumRunning}
                onClick={() => void runQuorumVerify(quorumBundlesJson, quorumPolicyJson)}
                className="x:rounded-md x:bg-indigo-600 x:px-4 x:py-2 x:text-sm x:font-semibold x:text-white x:hover:bg-indigo-500 x:disabled:opacity-50"
              >
                {quorumRunning ? 'Verifying quorum…' : 'Verify quorum offline'}
              </button>
            </div>

            <div className="x:flex x:flex-wrap x:gap-2">
              <button
                type="button"
                onClick={() => applyQuorumPreset(sampleQuorumValidBundlesJson)}
                className="x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm"
              >
                Valid 2-of-3 quorum
              </button>
              <button
                type="button"
                onClick={() => applyQuorumPreset(sampleQuorumConflictBundlesJson)}
                className="x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm"
              >
                Trigger operator disagreement halt
              </button>
              <button
                type="button"
                onClick={() => {
                  const parsed = JSON.parse(sampleQuorumValidBundlesJson) as Array<Record<string, unknown>>;
                  const attestations = parsed[0].attestations as Array<Record<string, unknown>>;
                  attestations[0].signature = '0'.repeat(128);
                  applyQuorumPreset(JSON.stringify(parsed, null, 2));
                }}
                className="x:rounded-md x:border x:border-gray-300 x:dark:border-gray-700 x:px-3 x:py-1.5 x:text-sm"
              >
                Tamper operator signature
              </button>
            </div>

            <div className="x:grid x:grid-cols-1 x:gap-3 x:sm:grid-cols-2">
              <label className="x:flex x:flex-col x:gap-1 x:text-xs">
                <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">
                  Freshness clock (now, Unix epoch)
                </span>
                <input
                  type="text"
                  inputMode="numeric"
                  aria-label="Quorum freshness clock (now)"
                  value={quorumNowInput}
                  onChange={event => setQuorumNowInput(event.target.value)}
                  className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:px-2.5 x:py-1.5 x:font-mono x:text-xs"
                />
              </label>
              <label className="x:flex x:flex-col x:gap-1 x:text-xs">
                <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">
                  Compromise review clock (verified_at, Unix epoch; blank = now)
                </span>
                <input
                  type="text"
                  inputMode="numeric"
                  aria-label="Quorum compromise review clock (verified_at)"
                  value={quorumVerifiedAtInput}
                  onChange={event => setQuorumVerifiedAtInput(event.target.value)}
                  className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:px-2.5 x:py-1.5 x:font-mono x:text-xs"
                />
              </label>
            </div>

            <label className="x:flex x:flex-col x:gap-1 x:text-xs">
              <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">Root Quorum Policy JSON (2-of-3)</span>
              <textarea
                rows={8}
                value={quorumPolicyJson}
                onChange={event => setQuorumPolicyJson(event.target.value)}
                className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:p-2.5 x:font-mono x:text-xs"
              />
            </label>

            <label className="x:flex x:flex-col x:gap-1 x:text-xs">
              <span className="x:font-mono x:text-gray-600 x:dark:text-gray-400">Candidate Quorum Bundles JSON</span>
              <textarea
                rows={10}
                value={quorumBundlesJson}
                onChange={event => setQuorumBundlesJson(event.target.value)}
                className="x:rounded x:border x:border-gray-300 x:dark:border-gray-700 x:bg-transparent x:p-2.5 x:font-mono x:text-xs"
              />
            </label>

            {quorumResult && (
              <div className="x:space-y-2">
                <span
                  data-testid="quorum-result-badge"
                  className={
                    quorumResult.valid
                      ? 'x:inline-block x:rounded-full x:bg-emerald-500/15 x:px-3 x:py-1 x:text-sm x:font-semibold x:text-emerald-700 x:dark:text-emerald-300'
                      : 'x:inline-block x:rounded-full x:bg-red-500/15 x:px-3 x:py-1 x:text-sm x:font-semibold x:text-red-700 x:dark:text-red-300'
                  }
                >
                  {quorumResult.valid
                    ? 'Root quorum: ACCEPTED'
                    : quorumResult.reasons.includes('quorum_disagreement')
                      ? 'Root quorum: HALTED (DISAGREEMENT)'
                      : 'Root quorum: REJECTED'}
                </span>
                <pre
                  data-testid="quorum-result-json"
                  className="x:overflow-x-auto x:rounded x:bg-gray-100 x:dark:bg-gray-900 x:p-4 x:text-xs"
                >
                  {JSON.stringify(quorumResult, null, 2)}
                </pre>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
