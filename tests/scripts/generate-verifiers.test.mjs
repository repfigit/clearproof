import { mkdtempSync, readFileSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';

const root = resolve(import.meta.dirname, '../..');
// Synthetic eight-signal (pilot-transfer-v3 shaped) key: the generator only renders
// coordinates, so curve generators are enough; no committed legacy key or contract.
const G1 = ['1', '2', '1'];
const G2 = [['10857046999023057135944570762232829481370756359578518086990519993285655852781',
  '11559732032986387107991004021392285783925812861821192530917403151452391805634'],
['8495653923123431417604973247489272438418190587263600148770280649306958101930',
  '4082367875863433681332203403145435568316851327593401208105741076214120093531'], ['1', '0']];
const syntheticKey = (nPublic = 8) => ({
  protocol: 'groth16', curve: 'bn128', nPublic,
  vk_alpha_1: G1, vk_beta_2: G2, vk_gamma_2: G2, vk_delta_2: G2,
  IC: Array.from({ length: nPublic + 1 }, () => G1),
});
const generator = {
  name: 'BN254',
  script: 'scripts/generate_verifier.mjs',
  load: () => import('../../scripts/generate_verifier.mjs'),
};
class Exit extends Error {
  constructor(code) { super('captured generator exit'); this.code = code; }
}
let directory, originalArgs, keyPath, outputPath;
beforeEach(() => {
  vi.resetModules();
  directory = mkdtempSync(join(tmpdir(), 'cp-verifier-test-'));
  keyPath = join(directory, 'key.json');
  outputPath = join(directory, 'Verifier.sol');
  originalArgs = process.argv;
  process.argv = ['node', 'generator', keyPath, outputPath];
  vi.spyOn(process, 'exit').mockImplementation(code => { throw new Exit(code); });
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  process.argv = originalArgs;
  vi.restoreAllMocks();
  rmSync(directory, { recursive: true, force: true });
});

test(`${generator.name} renders a fixed-size verifier from the key`, async () => {
  writeFileSync(keyPath, JSON.stringify(syntheticKey()));
  await generator.load();
  const source = readFileSync(outputPath, 'utf8');
  expect(source).toContain('contract Groth16Verifier {');
  expect(source).toContain('uint256[8] calldata _pubSignals');
  expect(source).toContain('_pubSignals[7]');
  expect(source).not.toContain('_pubSignals[8]');
  expect(console.log).toHaveBeenCalledWith(expect.stringContaining('8 public signals, 9 IC points'));
});

test(`${generator.name} CLI works from a foreign working directory`, () => {
  writeFileSync(keyPath, JSON.stringify(syntheticKey()));
  const output = execFileSync(process.execPath, [
    join(root, generator.script), keyPath, outputPath,
  ], { cwd: directory, encoding: 'utf8', timeout: 15_000 });
  expect(output).toContain('8 public signals, 9 IC points');
  expect(readFileSync(outputPath, 'utf8')).toContain('uint256[8] calldata _pubSignals');
});

test.each([{ args: [] }, { args: ['key-only'] }])(`${generator.name} rejects missing arguments $args`, async ({ args }) => {
  process.argv = ['node', 'generator', ...args];
  await expect(generator.load()).rejects.toMatchObject({ code: 1 });
  expect(console.error).toHaveBeenCalledWith(expect.stringContaining('usage:'));
  expect(existsSync(outputPath)).toBe(false);
});

test.each(['protocol', 'curve'])(`${generator.name} rejects an unsupported %s`, async field => {
  const key = syntheticKey();
  key[field] = 'unsupported';
  writeFileSync(keyPath, JSON.stringify(key));
  await expect(generator.load()).rejects.toMatchObject({ code: 1 });
  expect(console.error).toHaveBeenCalledWith(expect.stringContaining('unsupported key:'));
  expect(existsSync(outputPath)).toBe(false);
});

test(`${generator.name} rejects inconsistent public-input metadata before writing`, async () => {
  const key = syntheticKey();
  key.nPublic += 1;
  writeFileSync(keyPath, JSON.stringify(key));
  await expect(generator.load()).rejects.toMatchObject({ code: 1 });
  expect(existsSync(outputPath)).toBe(false);
});

test(`${generator.name} leaves existing output intact on malformed JSON`, async () => {
  writeFileSync(keyPath, '{invalid');
  writeFileSync(outputPath, 'preserve existing output');
  await expect(generator.load()).rejects.toBeInstanceOf(SyntaxError);
  expect(readFileSync(outputPath, 'utf8')).toBe('preserve existing output');
});
