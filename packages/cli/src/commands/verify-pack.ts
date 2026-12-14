import { writeReview } from '../review.js';
import fs from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import { verifySupervisorPackOffline } from '@clearproof/proof';

export const verifyPackCommand = new Command('verify-pack')
  .description('Offline pure-Node verification of a FATF supervision evidence pack (no Python runtime required)')
  .requiredOption('--pack <file>', 'Path to clearproof-supervisor-evidence-pack-v1 JSON file')
  .requiredOption('--public-key <hex>', '64-hex Ed25519 checkpoint verification public key')
  .option('--html <file>', 'Write an offline review summary to a new HTML file')
  .option('--json', 'Emit machine-readable JSON output', false)
  .action((opts: { pack: string; publicKey: string; html?: string; json?: boolean }) => {
    let parsed: unknown;
    let bytes: Buffer;
    try {
      bytes = fs.readFileSync(path.resolve(opts.pack));
      parsed = JSON.parse(bytes.toString('utf8'));
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (opts.json) {
        console.log(JSON.stringify({ valid: false, reasons: ['pack_read_or_parse_failed'], error: message }));
      } else {
        console.error(`Failed to read supervisor pack: ${message}`);
      }
      process.exitCode = 2;
      return;
    }

    const publicKey = opts.publicKey.trim();
    const result = verifySupervisorPackOffline(parsed, publicKey);
    if (opts.html) writeReview(opts.html, bytes, parsed, result);
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.valid) {
      console.log('Supervisor evidence pack VERIFIED (checksums, SAR redaction, WORM hash chain, and Ed25519 checkpoint valid).');
    } else {
      console.error(`Supervisor evidence pack REJECTED: ${result.reasons.join(', ')}`);
    }
    process.exitCode = result.valid ? 0 : 1;
  });
