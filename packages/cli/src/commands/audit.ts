import fs from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import { exportSupervisorPack, verifyAuditChain } from '@clearproof/proof';
import { printJson, resolveOperatorContext, type OperatorApiOptions } from '../operator-auth.js';

export const auditCommand = new Command('audit')
  .description('Verify the tenant WORM hash-chained audit ledger or export a signed FATF supervisor pack');

auditCommand
  .command('verify')
  .description('Verify contiguous hash-chain integrity of the tenant WORM audit log')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions) => {
    const ctx = resolveOperatorContext(opts);
    printJson(await verifyAuditChain(ctx));
  });

auditCommand
  .command('export')
  .description('Export a signed, BSA-redacted FATF supervision evidence pack')
  .option('--max-entries <n>', 'Optional maximum entries to include')
  .option('--output <file>', 'Write exported pack JSON to file instead of stdout')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { maxEntries?: string; output?: string }) => {
    const ctx = resolveOperatorContext(opts);
    const body = opts.maxEntries !== undefined ? { max_entries: Number(opts.maxEntries) } : {};
    const pack = await exportSupervisorPack(ctx, body);
    if (opts.output) {
      fs.writeFileSync(path.resolve(opts.output), JSON.stringify(pack, null, 2) + '\n', 'utf8');
      printJson({ exported: path.resolve(opts.output), schema_version: pack.schema_version });
      return;
    }
    printJson(pack);
  });
