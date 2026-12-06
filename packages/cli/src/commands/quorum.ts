import { Command } from 'commander';
import {
  getQuorumRootStatus,
  publishQuorumRoots,
  reconcileRootQuorumOffline,
  verifyRootQuorumOffline,
} from '@clearproof/proof';
import {
  printJson,
  readJsonObject,
  readJsonValue,
  resolveOperatorContext,
  type OperatorApiOptions,
} from '../operator-auth.js';

export const quorumCommand = new Command('quorum')
  .description('Verify N-of-M root quorum bundles offline or publish/inspect quorum roots via the pilot API');

quorumCommand
  .command('verify')
  .description('Pure-Node offline verification of a root quorum bundle or candidate bundle array (detects disagreement)')
  .requiredOption('--bundle <file>', 'Path to QuorumAttestedRoot JSON object or array of candidate bundles')
  .requiredOption('--policy <file>', 'Path to RootQuorumPolicy JSON file')
  .option('--now <epoch>', 'Unix epoch seconds for freshness checks (defaults to current time)')
  .option('--verified-at <epoch>', 'Unix epoch seconds for historical compromise review checks (defaults to --now)')
  .action((opts: { bundle: string; policy: string; now?: string; verifiedAt?: string }) => {
    const bundle = readJsonValue(opts.bundle);
    const policy = readJsonValue(opts.policy);
    const now = opts.now !== undefined ? Number(opts.now) : Math.floor(Date.now() / 1000);
    const verifiedAt = opts.verifiedAt !== undefined ? Number(opts.verifiedAt) : undefined;
    const result = Array.isArray(bundle)
      ? reconcileRootQuorumOffline(bundle, policy, now, verifiedAt)
      : verifyRootQuorumOffline(bundle, policy, now, verifiedAt);
    printJson(result);
    process.exitCode = result.valid ? 0 : 1;
  });

quorumCommand
  .command('publish')
  .description('Publish N-of-M operator-attested root candidates to the authenticated pilot API')
  .requiredOption('--input <file>', 'Path to QuorumPublishRequest JSON file')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { input: string }) => {
    const ctx = resolveOperatorContext(opts);
    const payload = readJsonObject(opts.input);
    printJson(await publishQuorumRoots(ctx, payload));
  });

quorumCommand
  .command('status')
  .description('Inspect configured root quorum policies and latest retained root heads for the tenant')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions) => {
    const ctx = resolveOperatorContext(opts);
    printJson(await getQuorumRootStatus(ctx));
  });
