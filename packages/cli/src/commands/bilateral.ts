import { Command } from 'commander';
import {
  probeBilateralPeer,
  sendBilateralEvidence,
  verifyBilateralRequestOffline,
  verifyBilateralResponseOffline,
} from '@clearproof/proof';
import {
  printJson,
  readJsonObject,
  readJsonValue,
  resolveOperatorContext,
  type OperatorApiOptions,
} from '../operator-auth.js';

export const bilateralCommand = new Command('bilateral')
  .description('Probe/deliver live HTTP TRP-v3 bilateral evidence or verify signed messages offline');

bilateralCommand
  .command('probe')
  .description('Probe counterparty TRP-v3 peer trust and optional .well-known HPKE continuity')
  .requiredOption('--recipient-did <did>', 'Counterparty VASP did:web identifier')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { recipientDid: string }) => {
    const ctx = resolveOperatorContext(opts);
    printJson(await probeBilateralPeer(ctx, { recipient_did: opts.recipientDid }));
  });

bilateralCommand
  .command('send')
  .description('Deliver an authorized pilot-transfer-v3 receipt and HPKE envelope to a counterparty')
  .requiredOption('--input <file>', 'Path to BilateralSendRequest JSON file')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { input: string }) => {
    const ctx = resolveOperatorContext(opts);
    printJson(await sendBilateralEvidence(ctx, readJsonObject(opts.input)));
  });

bilateralCommand
  .command('verify-request')
  .description('Pure-Node offline verification of a signed HTTP TRP-v3 bilateral request')
  .requiredOption('--input <file>', 'Path to SignedBilateralRequest JSON file')
  .requiredOption('--public-key <hex>', '64-hex Ed25519 sender verification public key')
  .option('--expected-sender <did>', 'Expected sender did:web')
  .option('--expected-recipient <did>', 'Expected recipient did:web')
  .option('--now <epoch>', 'Unix epoch seconds for future-timestamp checks')
  .action(
    (opts: {
      input: string;
      publicKey: string;
      expectedSender?: string;
      expectedRecipient?: string;
      now?: string;
    }) => {
      const result = verifyBilateralRequestOffline(readJsonValue(opts.input), opts.publicKey.trim(), {
        ...(opts.expectedSender !== undefined ? { expectedSenderDid: opts.expectedSender } : {}),
        ...(opts.expectedRecipient !== undefined ? { expectedRecipientDid: opts.expectedRecipient } : {}),
        ...(opts.now !== undefined ? { now: Number(opts.now) } : {}),
      });
      printJson(result);
      process.exitCode = result.valid ? 0 : 1;
    },
  );

bilateralCommand
  .command('verify-response')
  .description('Pure-Node offline verification of a signed HTTP TRP-v3 bilateral response')
  .requiredOption('--input <file>', 'Path to SignedBilateralResponse JSON file')
  .requiredOption('--public-key <hex>', '64-hex Ed25519 responder verification public key')
  .option('--expected-request-id <hex>', 'Expected 64-hex request_id')
  .option('--expected-receipt-id <hex>', 'Expected 64-hex receipt_id')
  .option('--expected-responder <did>', 'Expected responder did:web')
  .option('--now <epoch>', 'Unix epoch seconds for future-timestamp checks')
  .action(
    (opts: {
      input: string;
      publicKey: string;
      expectedRequestId?: string;
      expectedReceiptId?: string;
      expectedResponder?: string;
      now?: string;
    }) => {
      const result = verifyBilateralResponseOffline(readJsonValue(opts.input), opts.publicKey.trim(), {
        ...(opts.expectedRequestId !== undefined ? { expectedRequestId: opts.expectedRequestId } : {}),
        ...(opts.expectedReceiptId !== undefined ? { expectedReceiptId: opts.expectedReceiptId } : {}),
        ...(opts.expectedResponder !== undefined ? { expectedResponderDid: opts.expectedResponder } : {}),
        ...(opts.now !== undefined ? { now: Number(opts.now) } : {}),
      });
      printJson(result);
      process.exitCode = result.valid ? 0 : 1;
    },
  );
