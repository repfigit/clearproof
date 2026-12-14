import { execFileSync } from 'node:child_process';
import { Command } from 'commander';
import assessment from '../crypto-assessment.json';

export function meetsHybridPolicy(profile: Pick<typeof assessment, 'hybrid_recipient_required' | 'dual_signatures_required'>) {
  return profile.hybrid_recipient_required === true && profile.dual_signatures_required === true;
}

export const cryptoCommand = new Command('crypto')
  .description('Inspect the built-in cryptographic profile or run an isolated synthetic experiment');

cryptoCommand.command('assess')
  .description('Print the pilot algorithm inventory as JSON without contacting a deployment')
  .option('--require-hybrid', 'Fail unless the pilot requires hybrid encryption and both signatures')
  .action((options: {requireHybrid?: boolean}) => {
    console.log(JSON.stringify(assessment, null, 2));
    if (options.requireHybrid && !meetsHybridPolicy(assessment)) {
      process.exitCode = 1;
    }
  });

cryptoCommand.command('benchmark')
  .description('Compare synthetic HPKE v2 and signed hybrid packets from a trusted Python checkout')
  .requiredOption('--python <executable>', 'Trusted Python with Clearproof and the pq extra installed')
  .option('--cases <count>', 'Measured cases (1–1000)', '25')
  .action((opts: {python: string; cases: string}) => {
    if (!/^[1-9][0-9]{0,3}$/.test(opts.cases) || Number(opts.cases) > 1000) throw new Error('Use 1–1000 cases');
    try {
      const output = execFileSync(opts.python, ['-m', 'src.crypto', 'benchmark', '--cases', opts.cases],
        { shell: false, timeout: 120000, maxBuffer: 16384, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      const result = JSON.parse(output);
      if (result.schema_version !== 'clearproof-crypto-benchmark-v1' || result.profile !== assessment.experimental.profile ||
          result.cases !== Number(opts.cases) || result.production_eligible !== false || result.synthetic !== true ||
          result.end_to_end_post_quantum !== false) throw new Error();
      console.log(JSON.stringify(result, null, 2));
    } catch {
      throw new Error('Hybrid benchmark unavailable or failed. Check the trusted Python environment and pq extra.');
    }
  });
