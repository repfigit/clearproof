import { Command } from 'commander';
import { rescreenSanctionsDelta } from '@clearproof/proof';
import { printJson, readJsonObject, resolveOperatorContext, type OperatorApiOptions } from '../operator-auth.js';

export const rescreenCommand = new Command('rescreen')
  .description('Re-screen active tenant enrollments and transfer sessions against updated raw hex sanctions addresses')
  .requiredOption('--input <file>', 'Path to SanctionsRescreenRequest JSON file')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { input: string }) => {
    const ctx = resolveOperatorContext(opts);
    printJson(await rescreenSanctionsDelta(ctx, readJsonObject(opts.input)));
  });
