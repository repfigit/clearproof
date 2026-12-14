import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Command } from 'commander';
import { verifySupervisorPackOffline } from '@clearproof/proof';
import { runTwoVaspSandbox, type SandboxSummary } from './sandbox.js';
import { sha256, writeReview, type Timing } from '../review.js';

function check(summary: SandboxSummary) {
  if (!summary.requestVerified || !summary.responseVerified || !summary.supervisorPackVerified || !summary.tamperDetected) {
    throw new Error('Synthetic evaluation failed. Discard incomplete output.');
  }
}

export function timing(name: string, samples: number[]): Timing {
  const sorted = [...samples].sort((a, b) => a - b);
  const percentile = (p: number) => sorted[Math.ceil(p * samples.length) - 1];
  return { name, p50: percentile(0.5), p95: percentile(0.95), samples };
}

export function evaluate(out: string, count: string) {
  if (!/^[1-9][0-9]{0,3}$/.test(count) || Number(count) > 1000) throw new Error('Use 1–1000 cases');
  const cases = Number(count);
  mkdirSync(out, { mode: 0o700 }); // Never merge runs or overwrite a previous evaluation.
  const now = Math.floor(Date.now() / 1000);
  const sample = runTwoVaspSandbox({ outDir: out, now });
  check(sample);
  const bytes = readFileSync(join(out, 'supervisor-pack.json'));
  const pack = JSON.parse(bytes.toString('utf8'));
  const verify = () => {
    const result = verifySupervisorPackOffline(pack, sample.checkpointPublicKeyHex);
    if (!result.valid) throw new Error('Export verification failed. Discard incomplete output.');
    return result;
  };
  const result = verify();
  const runs: number[] = [];
  const checks: number[] = [];
  for (let i = 0; i < cases; i++) {
    const start = performance.now();
    check(runTwoVaspSandbox({ now }));
    const split = performance.now();
    verify();
    checks.push(performance.now() - split);
    runs.push(split - start);
  }
  const timings = [timing('Synthetic exchange and tamper test', runs), timing('Verification of saved pack', checks)];
  writeReview(join(out, 'summary.html'), bytes, pack, result, timings);
  const report = {
    schema_version: 'clearproof-evaluation-v1', profile: sample.profile, synthetic: true,
    groth16_proof_generated: false, production_eligible: false, evaluated_at: now,
    cli_version: require('../../package.json').version, node: process.version, platform: process.platform,
    arch: process.arch, cases, warmup_cases: 1, timings_ms: timings,
    checks: { request: sample.requestVerified, response: sample.responseVerified, pack: result.valid,
      tamper_detected: sample.tamperDetected, tamper_reasons: sample.tamperReasons },
    sha256: Object.fromEntries(['bilateral-request.json', 'bilateral-response.json', 'supervisor-pack.json',
      'checkpoint-public-key.hex', 'summary.html'].map(name => [name, sha256(readFileSync(join(out, name)))])),
  };
  writeFileSync(join(out, 'evaluation.json'), JSON.stringify(report, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  return report;
}

export const evaluateCommand = new Command('evaluate')
  .description('Run synthetic exchanges and benchmark offline pack verification without generating a proof')
  .requiredOption('--out <directory>', 'New private directory for evidence, JSON and HTML')
  .option('--cases <count>', 'Measured cases, from 1 to 1000', '25')
  .action((options: {out: string; cases: string}) => {
    const report = evaluate(options.out, options.cases);
    console.log(`Passed ${report.cases} synthetic cases. Open ${join(options.out, 'summary.html')}`);
  });
