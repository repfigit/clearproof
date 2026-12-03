import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runTwoVaspSandbox, sandboxCommand } from '../src/commands/sandbox.js';
import { verifyPackCommand } from '../src/commands/verify-pack.js';

describe('sandbox and verify-pack CLI commands', () => {
  let tmpDir: string;
  let logs: ReturnType<typeof vi.spyOn>;
  let errs: ReturnType<typeof vi.spyOn>;
  let savedExitCode: typeof process.exitCode;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearproof-cli-s4-'));
    logs = vi.spyOn(console, 'log').mockImplementation(() => {});
    errs = vi.spyOn(console, 'error').mockImplementation(() => {});
    savedExitCode = process.exitCode;
    process.exitCode = undefined;
  });

  afterEach(() => {
    process.exitCode = savedExitCode;
    vi.restoreAllMocks();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('runs the pure-Node two-VASP sandbox and writes verifiable artifacts', async () => {
    const outDir = path.join(tmpDir, 'sandbox-out');
    const summary = runTwoVaspSandbox({ outDir, now: 1760000000 });
    expect(summary.requestVerified).toBe(true);
    expect(summary.responseVerified).toBe(true);
    expect(summary.supervisorPackVerified).toBe(true);
    expect(summary.tamperDetected).toBe(true);
    expect(summary.tamperReasons).toContain('entry_hash_mismatch');
    expect(fs.existsSync(path.join(outDir, 'supervisor-pack.json'))).toBe(true);

    // Human-readable output without --out
    logs.mockClear();
    await sandboxCommand.parseAsync([], { from: 'user' });
    expect(process.exitCode).toBe(0);
    expect(logs.mock.calls.flat().join('\n')).not.toContain('Artifacts written to:');

    // Human-readable output with --out
    logs.mockClear();
    await sandboxCommand.parseAsync(['--out', outDir], { from: 'user' });
    expect(process.exitCode).toBe(0);
    expect(logs.mock.calls.flat().join('\n')).toContain('Two-VASP Bilateral & Supervision Sandbox');
    expect(logs.mock.calls.flat().join('\n')).toContain('Verify offline with:');

    // JSON output without --out
    logs.mockClear();
    await sandboxCommand.parseAsync(['--json'], { from: 'user' });
    expect(process.exitCode).toBe(0);
    const jsonOut = JSON.parse(String(logs.mock.calls[0][0]));
    expect(jsonOut.supervisorPackVerified).toBe(true);
    expect(jsonOut.outDir).toBeNull();
  });

  it('verifies valid and tampered supervisor packs offline via verify-pack', async () => {
    const outDir = path.join(tmpDir, 'pack-out');
    const summary = runTwoVaspSandbox({ outDir, now: 1760000100 });
    const packPath = path.join(outDir, 'supervisor-pack.json');

    // Valid human output
    await verifyPackCommand.parseAsync(['--pack', packPath, '--public-key', summary.checkpointPublicKeyHex], { from: 'user' });
    expect(process.exitCode).toBe(0);
    expect(logs.mock.calls.flat().join('\n')).toContain('VERIFIED');

    // Valid JSON output
    logs.mockClear();
    await verifyPackCommand.parseAsync(['--pack', packPath, '--public-key', summary.checkpointPublicKeyHex, '--json'], { from: 'user' });
    expect(process.exitCode).toBe(0);
    expect(JSON.parse(String(logs.mock.calls[0][0]))).toEqual({ valid: true, reasons: [] });

    // Tampered pack -> exitCode 1
    const tamperedPath = path.join(outDir, 'tampered.json');
    const pack = JSON.parse(fs.readFileSync(packPath, 'utf8'));
    pack.csv += 'injected\n';
    fs.writeFileSync(tamperedPath, JSON.stringify(pack));

    errs.mockClear();
    await verifyPackCommand.parseAsync(['--pack', tamperedPath, '--public-key', summary.checkpointPublicKeyHex], { from: 'user' });
    expect(process.exitCode).toBe(1);
    expect(errs.mock.calls.flat().join('\n')).toContain('csv_checksum_mismatch');

    // Missing/unparseable pack -> exitCode 2 (both human and JSON)
    const missingPath = path.join(tmpDir, 'missing.json');
    errs.mockClear();
    await verifyPackCommand.parseAsync(['--pack', missingPath, '--public-key', summary.checkpointPublicKeyHex], { from: 'user' });
    expect(process.exitCode).toBe(2);
    expect(errs.mock.calls.flat().join('\n')).toContain('Failed to read supervisor pack');

    logs.mockClear();
    await verifyPackCommand.parseAsync(['--pack', missingPath, '--public-key', summary.checkpointPublicKeyHex, '--json'], { from: 'user' });
    expect(process.exitCode).toBe(2);
    expect(JSON.parse(String(logs.mock.calls[0][0])).reasons).toEqual(['pack_read_or_parse_failed']);

    // Non-Error throw path on fs.readFileSync
    vi.spyOn(fs, 'readFileSync').mockImplementationOnce(() => {
      throw 'raw-string-error';
    });
    logs.mockClear();
    await verifyPackCommand.parseAsync(['--pack', packPath, '--public-key', summary.checkpointPublicKeyHex, '--json'], { from: 'user' });
    expect(process.exitCode).toBe(2);
    expect(JSON.parse(String(logs.mock.calls[0][0])).error).toBe('raw-string-error');
  });
});
