import { Command } from 'commander';
import {
  createTenantApiKey,
  listTenantApiKeys,
  revokeTenantApiKey,
  rotateTenantApiKey,
} from '@clearproof/proof';
import { printJson, readJsonObject, resolveOperatorContext, type OperatorApiOptions } from '../operator-auth.js';

export const apiKeysCommand = new Command('api-keys')
  .description('Manage durable multi-tenant RBAC API keys via the authenticated pilot API');

apiKeysCommand
  .command('create')
  .description('Create a durable tenant API key (secret returned once)')
  .requiredOption('--input <file>', 'Path to JSON body (actor_id, roles, optional label/expires_at/issuer_dids)')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { input: string }) => {
    const ctx = resolveOperatorContext(opts);
    const payload = readJsonObject(opts.input);
    printJson(await createTenantApiKey(ctx, payload));
  });

apiKeysCommand
  .command('list')
  .description('List durable API key metadata for the authenticated tenant')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions) => {
    const ctx = resolveOperatorContext(opts);
    printJson(await listTenantApiKeys(ctx));
  });

apiKeysCommand
  .command('rotate')
  .description('Atomically rotate a tenant API key and revoke the predecessor')
  .requiredOption('--key-id <id>', 'Existing key_id to rotate')
  .option('--input <file>', 'Optional JSON body (expires_at)')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { keyId: string; input?: string }) => {
    const ctx = resolveOperatorContext(opts);
    const payload = opts.input ? readJsonObject(opts.input) : {};
    printJson(await rotateTenantApiKey(ctx, opts.keyId, payload));
  });

apiKeysCommand
  .command('revoke')
  .description('Immediately revoke a tenant API key')
  .requiredOption('--key-id <id>', 'Existing key_id to revoke')
  .option('--api-url <url>', 'Pilot API base URL (or CLEARPROOF_API_URL)')
  .option('--token-env <name>', 'Environment variable holding bearer token', 'CLEARPROOF_API_TOKEN')
  .action(async (opts: OperatorApiOptions & { keyId: string }) => {
    const ctx = resolveOperatorContext(opts);
    printJson(await revokeTenantApiKey(ctx, opts.keyId));
  });
