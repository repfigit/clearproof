import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import * as proof from '@clearproof/proof';
import * as sandbox from '../src/commands/sandbox.js';
import { evaluate, evaluateCommand, timing } from '../src/commands/evaluate.js';
import { verifyPackCommand } from '../src/commands/verify-pack.js';

let dir: string;
let out: string;
const originalCode = process.exitCode;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearproof-evaluation-'));
  out = path.join(dir, 'results');
  vi.spyOn(console, 'log').mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
  process.exitCode = originalCode;
  fs.rmSync(dir, {recursive: true, force: true});
});

it('retains samples in run order and uses nearest-rank percentiles', () => {
  expect(timing('test', [9, 2, 3, 1])).toEqual({ name: 'test', p50: 2, p95: 9, samples: [9, 2, 3, 1] });
});

it('produces a complete offline evaluation with verifiable file digests and private permissions', async () => {
  await evaluateCommand.parseAsync(['--out', out, '--cases', '3'], {from: 'user'});
  const report = JSON.parse(fs.readFileSync(path.join(out, 'evaluation.json'), 'utf8'));
  expect(report).toMatchObject({cases: 3, synthetic: true, groth16_proof_generated: false, production_eligible: false});
  expect(report.timings_ms.map((t: {samples: number[]}) => t.samples.length)).toEqual([3, 3]);
  for (const [name, sha] of Object.entries(report.sha256)) {
    const file = path.join(out, name);
    expect(createHash('sha256').update(fs.readFileSync(file)).digest('hex')).toBe(sha);
    expect(fs.statSync(file).mode & 0o077).toBe(0);
  }
  const html = fs.readFileSync(path.join(out, 'summary.html'), 'utf8');
  expect(html).toContain('SYNTHETIC EVALUATION');
  expect(html).toContain(report.sha256['supervisor-pack.json']);
  expect(html).not.toContain('sandbox-operator');
  expect(() => evaluate(out, '1')).toThrow(/EEXIST/);
});

it('requires bounded positive case counts before creating files', () => {
  for (const value of ['0', '1001', '-1', '1.5', 'NaN']) expect(() => evaluate(out, value)).toThrow(/cases/);
  expect(fs.existsSync(out)).toBe(false);
});

it.each(['requestVerified', 'responseVerified', 'supervisorPackVerified', 'tamperDetected'])(
  'does not publish a report when %s fails', (field) => {
    const summary = sandbox.runTwoVaspSandbox();
    vi.spyOn(sandbox, 'runTwoVaspSandbox').mockReturnValueOnce({...summary, [field]: false});
    expect(() => evaluate(out, '1')).toThrow(/Synthetic evaluation failed/);
    expect(fs.existsSync(path.join(out, 'evaluation.json'))).toBe(false);
  });

it('rejects a pack if verification after writing fails', () => {
  const original = proof.verifySupervisorPackOffline;
  vi.spyOn(proof, 'verifySupervisorPackOffline').mockImplementationOnce(original).mockImplementationOnce(original)
    .mockReturnValueOnce({ valid: false, reasons: ['invalid_schema'] });
  expect(() => evaluate(out, '1')).toThrow(/Export verification failed/);
});

it('reviews a supplied pack offline and withholds entry data from a failed review', async () => {
  const sample = sandbox.runTwoVaspSandbox({outDir: out});
  const pack = path.join(out, 'supervisor-pack.json');
  const review = async (file: string) => verifyPackCommand.parseAsync(
    ['--pack', pack, '--public-key', sample.checkpointPublicKeyHex, '--html', file, '--json'], {from:'user'});
  const good = path.join(dir, 'good.html');
  await review(good);
  expect(fs.readFileSync(good, 'utf8')).toContain('OFFLINE REVIEW');
  expect(process.exitCode).toBe(0);
  const data = JSON.parse(fs.readFileSync(pack, 'utf8'));
  data.entries[0].event_type = '<script>bad()</script>';
  fs.writeFileSync(pack, JSON.stringify(data));
  const bad = path.join(dir, 'bad.html');
  await review(bad);
  const html = fs.readFileSync(bad, 'utf8');
  expect(process.exitCode).toBe(1);
  expect(html).toContain('Rejected');
  expect(html).not.toContain('<script>');
  expect(html).not.toContain('Signed entries');
});
