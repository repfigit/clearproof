import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cryptoCommand, meetsHybridPolicy } from '../src/commands/crypto.js';
import assessment from '../src/crypto-assessment.json';

const run = vi.hoisted(() => vi.fn());
vi.mock('node:child_process', () => ({execFileSync: run}));
const saved = process.exitCode;
beforeEach(() => {
  process.exitCode = 0;
  run.mockReset();
  vi.spyOn(console, 'log').mockImplementation(() => {});
});
afterEach(() => {
  process.exitCode = saved;
  vi.restoreAllMocks();
});

const cli = (...args: string[]) => cryptoCommand.parseAsync(args, {from: 'user'});
const bench = (count: string) => cli('benchmark', '--python', '/trusted/python', '--cases', count);

it('reports the pilot without a network or Python dependency and enforces the hybrid gate', async () => {
  await cli('assess');
  expect(process.exitCode).toBe(0);
  expect(console.log).toHaveBeenCalledWith(JSON.stringify(assessment, null, 2));
  await cli('assess', '--require-hybrid');
  expect(process.exitCode).toBe(1);
  expect(run).not.toHaveBeenCalled();
});

it('passes only bounded counts to a non-shell benchmark', async () => {
  const report = {schema_version: 'clearproof-crypto-benchmark-v1', profile: assessment.experimental.profile,
    cases: 10, production_eligible: false, synthetic: true, end_to_end_post_quantum: false};
  run.mockReturnValue(JSON.stringify(report));
  await bench('10');
  expect(run).toHaveBeenCalledWith('/trusted/python', ['-m', 'src.crypto', 'benchmark', '--cases', '10'],
    expect.objectContaining({shell: false}));
  expect(console.log).toHaveBeenCalledWith(JSON.stringify(report, null, 2));
  for (const value of ['0', '1001', '1;exit']) await expect(bench(value)).rejects.toThrow(/cases/);
  for (const field of Object.keys(report)) {
    run.mockReturnValue(JSON.stringify({...report, [field]: null}));
    await expect(bench('10')).rejects.toThrow(/unavailable/);
  }
  run.mockImplementation(() => {throw new Error('private diagnostic');});
  await expect(bench('10')).rejects.toThrow(/unavailable/);
  expect(console.log).toHaveBeenCalledTimes(1);
});

it('requires both policy guarantees', () => {
  expect(meetsHybridPolicy({hybrid_recipient_required: true, dual_signatures_required: false})).toBe(false);
  expect(meetsHybridPolicy({hybrid_recipient_required: true, dual_signatures_required: true})).toBe(true);
});
