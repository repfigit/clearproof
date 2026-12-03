import { afterEach, expect, it, vi } from 'vitest';

const originalArgv = process.argv;
afterEach(() => {
  process.argv = originalArgv;
  vi.restoreAllMocks();
});

it('registers the supported command set and dispatches real documentation help', async () => {
  vi.resetModules();
  const { Command } = await import('commander');
  const parse = vi.spyOn(Command.prototype, 'parseAsync');
  const output = vi.spyOn(console, 'log').mockImplementation(() => {});
  process.argv = [process.execPath, 'clearproof', 'help', 'api'];
  await import('../src/index.js');
  expect(parse).toHaveBeenCalledOnce();
  await parse.mock.results[0].value;
  const program = parse.mock.contexts[0];
  expect(program.commands.map(command => command.name()).sort()).toEqual([
    'api-keys', 'audit', 'authorize-current', 'bilateral', 'counterparty', 'custody-sign',
    'demo', 'doctor', 'explain', 'help', 'inspect-current', 'investigation', 'observation',
    'policy', 'prove', 'quorum', 'recipes', 'report', 'rescreen', 'sandbox',
    'verify', 'verify-history', 'verify-pack',
  ]);
  expect(output.mock.calls.flat().join('\n')).toContain('/wallet/ownership/verify');
});

it.each([[new Error('synthetic failure'), 'synthetic failure'], ['plain failure', 'plain failure']])(
  'prints a rejected command and sets a failing exit code (%#)', async (failure, message) => {
    vi.resetModules();
    const originalExitCode = process.exitCode;
    const { Command } = await import('commander');
    vi.spyOn(Command.prototype, 'parseAsync').mockRejectedValue(failure);
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    process.argv = [process.execPath, 'clearproof', 'verify'];
    await import('../src/index.js');
    await vi.waitFor(() => expect(process.exitCode).toBe(1));
    expect(errors).toHaveBeenCalledWith(message);
    process.exitCode = originalExitCode;
  });
