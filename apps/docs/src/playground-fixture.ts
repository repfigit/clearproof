import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export const EXPECTED_LEGACY_VKEY_SHA256 =
  'ea86c1d6cc973745d4ff691f277abb0f39ba8ed34e69ac3331189179f736c7d6';

export interface PlaygroundFixture {
  proof: Record<string, unknown>;
  publicSignals: string[];
  vkey: Record<string, unknown>;
  vkeySha256: string;
}

let cachedFixture: PlaygroundFixture | null = null;

function resolveFixtureDir(): string {
  // Next.js builds run with cwd at apps/docs (or repo root in some test setups).
  const candidates = [
    path.resolve(process.cwd(), '../../tests/vectors/compliance'),
    path.resolve(process.cwd(), 'tests/vectors/compliance'),
  ];
  for (const dir of candidates) {
    try {
      readFileSync(path.join(dir, 'verification_key.json'));
      return dir;
    } catch {
      // Try next candidate.
    }
  }
  throw new Error('Unable to locate tests/vectors/compliance fixture directory');
}

/** Load and SHA-256-pin the committed historical legacy 16-signal fixture. */
export function loadLegacyPlaygroundFixture(): PlaygroundFixture {
  if (cachedFixture !== null) return cachedFixture;
  const fixtureDir = resolveFixtureDir();
  const keyBytes = readFileSync(path.join(fixtureDir, 'verification_key.json'));
  const vkeySha256 = createHash('sha256').update(keyBytes).digest('hex');
  if (vkeySha256 !== EXPECTED_LEGACY_VKEY_SHA256) {
    throw new Error('Unexpected historical verification key digest');
  }
  const proof = JSON.parse(readFileSync(path.join(fixtureDir, 'proof.json'), 'utf8')) as Record<string, unknown>;
  const publicSignals = JSON.parse(readFileSync(path.join(fixtureDir, 'public.json'), 'utf8')) as string[];
  const vkey = JSON.parse(keyBytes.toString('utf8')) as Record<string, unknown>;
  cachedFixture = { proof, publicSignals, vkey, vkeySha256 };
  return cachedFixture;
}
